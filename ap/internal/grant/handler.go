package grant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/nft"
	"github.com/openwrt-appgate/appgate/internal/policy"
)

const (
	maxSingleBodyBytes = 4096
	maxBatchBodyBytes  = 32768
	maxBatchItems      = 64
)

var dottedQuadRe = regexp.MustCompile(`^([0-9]{1,3}\.){3}[0-9]{1,3}$`)

// FlexPort accepts either a JSON integer or a numeric string (matching docs/API.md).
type FlexPort struct {
	Set    bool
	Value  int
	NotInt bool
}

func (p *FlexPort) UnmarshalJSON(data []byte) error {
	p.Set = true
	s := strings.TrimSpace(string(data))
	if s == "null" || s == "" {
		p.Set = false
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		inner := s[1 : len(s)-1]
		if inner == "" {
			p.Set = false
			return nil
		}
		v, err := strconv.Atoi(inner)
		if err != nil {
			p.NotInt = true
			return nil
		}
		p.Value = v
		return nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		p.NotInt = true
		return nil
	}
	p.Value = v
	return nil
}

// GrantRequest represents a single 4-tuple or 5-tuple grant request.
type GrantRequest struct {
	Dst     string   `json:"dst"`
	DstHost string   `json:"dst_host,omitempty"`
	DPort   FlexPort `json:"dport"`
	SPort   FlexPort `json:"sport"`
	Proto   string   `json:"proto"`
}

// GrantResponse represents a successful single grant response.
type GrantResponse struct {
	OK        bool   `json:"ok"`
	Client    string `json:"client"`
	Elements  int    `json:"elements"`
	ExpiresIn int    `json:"expires_in"`
	Tuple     string `json:"tuple"`
}

// BatchRequest wraps up to maxBatchItems grant requests.
type BatchRequest struct {
	Grants []GrantRequest `json:"grants"`
}

// BatchItemResult reports the outcome of one item in a batch grant request.
type BatchItemResult struct {
	Index     int    `json:"index"`
	OK        bool   `json:"ok"`
	Elements  int    `json:"elements,omitempty"`
	ExpiresIn int    `json:"expires_in,omitempty"`
	Tuple     string `json:"tuple,omitempty"`
	Error     string `json:"error,omitempty"`
}

// BatchResponse summarizes a batch grant request.
type BatchResponse struct {
	OK       bool              `json:"ok"`
	Client   string            `json:"client"`
	Elements int               `json:"elements"`
	Results  []BatchItemResult `json:"results"`
}

// ElementStore abstracts the nft manager for testing.
type ElementStore interface {
	AddElements(ctx context.Context, elems []nft.Element) (int, int, error)
}

// Handler serves the AppGate Grant HTTP API.
type Handler struct {
	cfg      *config.Config
	store    ElementStore
	resolver *Resolver
	limiter  *RateLimiter
	policy   *policy.Engine
	logger   *log.Logger
	mux      *http.ServeMux
}

// NewHandler constructs the Grant API HTTP handler.
func NewHandler(cfg *config.Config, store ElementStore, resolver *Resolver, limiter *RateLimiter, eng *policy.Engine, logger *log.Logger) *Handler {
	if resolver == nil {
		resolver = NewResolver(time.Duration(cfg.DNSCacheTTLSec)*time.Second, nil)
	}
	if limiter == nil {
		limiter = NewRateLimiter(cfg.MaxGrantsPerSec, cfg.MaxGrantBurst)
	}
	if eng == nil {
		eng, _ = policy.NewEngine(cfg, resolver.LookupIPv4)
	}
	if eng != nil {
		resolver.SetOnResolve(eng.RecordDNS)
	}
	if logger == nil {
		logger = log.Default()
	}
	h := &Handler{
		cfg:      cfg,
		store:    store,
		resolver: resolver,
		limiter:  limiter,
		policy:   eng,
		logger:   logger,
		mux:      http.NewServeMux(),
	}
	h.mux.HandleFunc("/", h.handleRoot)
	h.mux.HandleFunc("/health", h.handleHealth)
	h.mux.HandleFunc("/api/v1/health", h.handleHealth)
	h.mux.HandleFunc("/cgi-bin/grant", h.handleGrant)
	h.mux.HandleFunc("/api/v1/grant", h.handleGrant)
	h.mux.HandleFunc("/api/v1/grants/batch", h.handleBatch)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writePolicyDenied(w http.ResponseWriter, detail string) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":  "policy_denied",
		"detail": detail,
	})
}

func (h *Handler) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"service":    "appgate",
		"status":     "ok",
		"tuple_mode": h.cfg.TupleMode,
	})
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service":            "appgate",
		"status":             "ok",
		"tuple_mode":         h.cfg.TupleMode,
		"grant_enabled":      h.cfg.GrantEnabled,
		"socks5_enabled":     h.cfg.SOCKS5Enabled,
		"http_proxy_enabled": h.cfg.HTTPProxyEnabled,
		"profiles_enabled":   len(h.cfg.Profiles) > 0 || len(h.cfg.Accounts) > 0,
	})
}

func parseBasicAuthHeader(r *http.Request) (string, string, bool) {
	auth := r.Header.Get("Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(auth, prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	idx := strings.IndexByte(string(decoded), ':')
	if idx < 0 {
		return "", "", false
	}
	return string(decoded[:idx]), string(decoded[idx+1:]), true
}

func clientIPv4(remoteAddr string) (string, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	host = strings.TrimPrefix(host, "::ffff:")
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", false
	}
	return v4.String(), true
}

func (h *Handler) authenticateRequest(w http.ResponseWriter, r *http.Request) (*policy.AccountEntry, string, bool) {
	if len(h.cfg.EffectiveAccounts()) == 0 || h.policy == nil {
		writeError(w, http.StatusServiceUnavailable, "not configured")
		return nil, "", false
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return nil, "", false
	}

	user, pass, hasHdr := parseBasicAuthHeader(r)
	clientIP, ipOK := clientIPv4(r.RemoteAddr)
	if !hasHdr {
		h.logger.Printf("grant auth failure from %s", r.RemoteAddr)
		// Deliberately omit WWW-Authenticate so browsers do not pop up login dialogs.
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, "", false
	}

	acc, err := h.policy.AuthAccount(user, pass, clientIP)
	if err != nil {
		if errors.Is(err, policy.ErrClientNotAllowed) {
			h.logger.Printf("grant bind_clients denied user=%q from %s", user, r.RemoteAddr)
			writePolicyDenied(w, "client ip not allowed")
			return nil, "", false
		}
		h.logger.Printf("grant auth failure from %s", r.RemoteAddr)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, "", false
	}

	if !ipOK {
		writeError(w, http.StatusBadRequest, "cannot determine client address")
		return nil, "", false
	}
	return acc, clientIP, true
}

func readBoundedBody(r *http.Request, limit int64) ([]byte, int, string) {
	if r.ContentLength > limit {
		return nil, http.StatusBadRequest, "body too large"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, http.StatusBadRequest, "invalid body"
	}
	if int64(len(body)) > limit {
		return nil, http.StatusBadRequest, "body too large"
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, http.StatusBadRequest, "empty body"
	}
	return body, 0, ""
}

type validatedGrant struct {
	targets    []string
	dport      uint16
	sport      uint16
	proto      string
	timeoutSec int
	tupleLabel string
}

func (h *Handler) validateAndResolve(ctx context.Context, acc *policy.AccountEntry, req GrantRequest) (*validatedGrant, int, string, string) {
	dst := strings.TrimSpace(req.Dst)
	if dst == "" {
		return nil, http.StatusBadRequest, "dst required", ""
	}
	if !req.DPort.Set {
		return nil, http.StatusBadRequest, "dport required", ""
	}
	if req.DPort.NotInt {
		return nil, http.StatusBadRequest, "dport must be an integer", ""
	}
	if req.DPort.Value < 1 || req.DPort.Value > 65535 {
		return nil, http.StatusBadRequest, "dport out of range", ""
	}

	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return nil, http.StatusBadRequest, "proto must be tcp or udp", ""
	}

	var sport uint16
	if req.SPort.Set {
		if req.SPort.NotInt {
			return nil, http.StatusBadRequest, "sport must be an integer", ""
		}
		if req.SPort.Value < 1 || req.SPort.Value > 65535 {
			return nil, http.StatusBadRequest, "sport out of range", ""
		}
		sport = uint16(req.SPort.Value)
	}

	switch h.cfg.TupleMode {
	case config.TupleMode5Tuple:
		if sport == 0 {
			return nil, http.StatusBadRequest, "sport required", ""
		}
	case config.TupleMode4Tuple:
		if sport > 0 {
			return nil, http.StatusBadRequest, "sport not allowed in 4tuple mode", ""
		}
	}

	if proto == "udp" && sport == 0 && !h.cfg.AllowUDP4Tuple {
		return nil, http.StatusBadRequest, "udp requires 5-tuple sport", ""
	}

	dport := uint16(req.DPort.Value)
	if h.cfg.BlockQUIC && proto == "udp" && (dport == 80 || dport == 443) {
		return nil, http.StatusForbidden, "policy_denied", "quic udp 80/443 blocked"
	}

	// Validate IPv4 syntax before policy evaluation so malformed dotted-quads get 400.
	isIP := false
	if dottedQuadRe.MatchString(dst) {
		ip := net.ParseIP(dst)
		if ip == nil || ip.To4() == nil {
			return nil, http.StatusBadRequest, "invalid ipv4", ""
		}
		dst = ip.To4().String()
		isIP = true
	}

	if ok, reason := h.policy.Authorize(ctx, acc, policy.DataplaneGrant, dst, req.DstHost, dport, proto); !ok {
		return nil, http.StatusForbidden, "policy_denied", reason
	}

	var targets []string
	if isIP {
		targets = []string{dst}
	} else {
		var err error
		targets, err = h.resolver.LookupIPv4(ctx, dst)
		if err != nil || len(targets) == 0 {
			return nil, http.StatusUnprocessableEntity, "cannot resolve dst", ""
		}
	}

	timeout := h.cfg.GrantTimeoutSec
	tupleLabel := "4tuple"
	if sport > 0 {
		timeout = h.cfg.GrantTimeout5TupleSec
		tupleLabel = "5tuple"
	}

	return &validatedGrant{
		targets:    targets,
		dport:      dport,
		sport:      sport,
		proto:      proto,
		timeoutSec: timeout,
		tupleLabel: tupleLabel,
	}, 0, "", ""
}

func (h *Handler) handleGrant(w http.ResponseWriter, r *http.Request) {
	acc, clientIP, ok := h.authenticateRequest(w, r)
	if !ok {
		return
	}

	if !h.limiter.Allow(clientIP, 1) {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	body, code, msg := readBoundedBody(r, maxSingleBodyBytes)
	if code != 0 {
		writeError(w, code, msg)
		return
	}

	var req GrantRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	vg, code, msg, detail := h.validateAndResolve(r.Context(), acc, req)
	if code != 0 {
		if code == http.StatusForbidden && msg == "policy_denied" {
			h.logger.Printf("grant policy-denied %s user=%q profile=%q -> %s:%d/%s (%s)",
				clientIP, acc.Username, acc.ProfileName, req.Dst, req.DPort.Value, req.Proto, detail)
			writePolicyDenied(w, detail)
			return
		}
		writeError(w, code, msg)
		return
	}

	elems := make([]nft.Element, 0, len(vg.targets))
	for _, tgt := range vg.targets {
		elems = append(elems, nft.Element{
			ClientIP:   clientIP,
			DstIP:      tgt,
			Proto:      vg.proto,
			DPort:      vg.dport,
			SPort:      vg.sport,
			TimeoutSec: vg.timeoutSec,
		})
	}

	count, expiresIn, err := h.store.AddElements(r.Context(), elems)
	if err != nil || count == 0 {
		h.logger.Printf("grant FAILED %s -> %s:%d/%s sport=%d err=%v", clientIP, req.Dst, vg.dport, vg.proto, vg.sport, err)
		writeError(w, http.StatusInternalServerError, "nft add element failed")
		return
	}
	if expiresIn <= 0 {
		expiresIn = vg.timeoutSec
	}

	h.logger.Printf("grant ok %s user=%q profile=%q -> %s:%d/%s sport=%d elements=%d timeout=%ds",
		clientIP, acc.Username, acc.ProfileName, req.Dst, vg.dport, vg.proto, vg.sport, count, expiresIn)
	writeJSON(w, http.StatusOK, GrantResponse{
		OK:        true,
		Client:    clientIP,
		Elements:  count,
		ExpiresIn: expiresIn,
		Tuple:     vg.tupleLabel,
	})
}

func (h *Handler) handleBatch(w http.ResponseWriter, r *http.Request) {
	acc, clientIP, ok := h.authenticateRequest(w, r)
	if !ok {
		return
	}

	body, code, msg := readBoundedBody(r, maxBatchBodyBytes)
	if code != 0 {
		writeError(w, code, msg)
		return
	}

	var batchReq BatchRequest
	if err := json.Unmarshal(body, &batchReq); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(batchReq.Grants) == 0 {
		writeError(w, http.StatusBadRequest, "grants array required")
		return
	}
	if len(batchReq.Grants) > maxBatchItems {
		writeError(w, http.StatusBadRequest, "too many grants in batch")
		return
	}

	if !h.limiter.Allow(clientIP, len(batchReq.Grants)) {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	results := make([]BatchItemResult, len(batchReq.Grants))
	var allElems []nft.Element
	itemIndices := make([]int, 0, len(batchReq.Grants))
	itemSpan := make([]int, len(batchReq.Grants))
	itemMeta := make([]*validatedGrant, len(batchReq.Grants))

	for i, item := range batchReq.Grants {
		vg, c, m, detail := h.validateAndResolve(r.Context(), acc, item)
		if c != 0 {
			errMsg := m
			if detail != "" {
				errMsg = m + ": " + detail
			}
			results[i] = BatchItemResult{Index: i, OK: false, Error: errMsg}
			continue
		}
		itemMeta[i] = vg
		itemSpan[i] = len(vg.targets)
		itemIndices = append(itemIndices, i)
		for _, tgt := range vg.targets {
			allElems = append(allElems, nft.Element{
				ClientIP:   clientIP,
				DstIP:      tgt,
				Proto:      vg.proto,
				DPort:      vg.dport,
				SPort:      vg.sport,
				TimeoutSec: vg.timeoutSec,
			})
		}
	}

	if len(allElems) == 0 {
		writeJSON(w, http.StatusBadRequest, BatchResponse{
			OK:       false,
			Client:   clientIP,
			Elements: 0,
			Results:  results,
		})
		return
	}

	totalCount, _, err := h.store.AddElements(r.Context(), allElems)
	if err != nil && errors.Is(err, context.Canceled) {
		writeError(w, http.StatusRequestTimeout, "request cancelled")
		return
	}
	if totalCount == 0 {
		writeError(w, http.StatusInternalServerError, "nft add element failed")
		return
	}

	for _, i := range itemIndices {
		vg := itemMeta[i]
		results[i] = BatchItemResult{
			Index:     i,
			OK:        true,
			Elements:  itemSpan[i],
			ExpiresIn: vg.timeoutSec,
			Tuple:     vg.tupleLabel,
		}
	}

	writeJSON(w, http.StatusOK, BatchResponse{
		OK:       true,
		Client:   clientIP,
		Elements: totalCount,
		Results:  results,
	})
}

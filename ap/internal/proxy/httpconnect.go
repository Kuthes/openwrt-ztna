package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/policy"
)

// hopByHopHeaders are stripped when forwarding plain HTTP requests.
var hopByHopHeaders = []string{
	"Proxy-Authorization",
	"Proxy-Connection",
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"TE",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// HTTPConnectServer implements an authenticated HTTP CONNECT & HTTP forwarding proxy
// compatible with Chromium MV3 chrome.proxy.settings + chrome.webRequest.onAuthRequired.
type HTTPConnectServer struct {
	cfg       *config.Config
	dialer    *SafeDialer
	policy    *policy.Engine
	transport *http.Transport
	logger    *log.Logger
}

// NewHTTPConnectServer constructs an authenticated HTTP proxy handler.
func NewHTTPConnectServer(cfg *config.Config, dialer *SafeDialer, eng *policy.Engine, logger *log.Logger) *HTTPConnectServer {
	if dialer == nil {
		dialer = NewSafeDialer(cfg)
	}
	if eng == nil {
		eng, _ = policy.NewEngine(cfg, nil)
	}
	if eng != nil {
		dialer.SetOnResolve(eng.RecordDNS)
	}
	if logger == nil {
		logger = log.Default()
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.Atoi(portStr)
			if err != nil || p < 1 || p > 65535 {
				return nil, errors.New("invalid port")
			}
			conn, _, err := dialer.DialContext(ctx, host, uint16(p))
			return conn, err
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          128,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &HTTPConnectServer{
		cfg:       cfg,
		dialer:    dialer,
		policy:    eng,
		transport: tr,
		logger:    logger,
	}
}

func parseProxyAuth(r *http.Request) (string, string, bool) {
	auth := r.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(auth, prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	idx := strings.IndexByte(string(raw), ':')
	if idx < 0 {
		return "", "", false
	}
	return string(raw[:idx]), string(raw[idx+1:]), true
}

func write407(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="AppGate"`)
	w.Header().Set("Connection", "close")
	http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
}

func (s *HTTPConnectServer) authenticate(w http.ResponseWriter, r *http.Request) (*policy.AccountEntry, bool) {
	if s.policy == nil {
		write407(w)
		return nil, false
	}
	user, pass, ok := parseProxyAuth(r)
	if !ok {
		if s.cfg.LogProxy {
			s.logger.Printf("http-proxy auth-missing %s %s %s", r.RemoteAddr, r.Method, r.Host)
		}
		write407(w)
		return nil, false
	}
	clientHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientHost = r.RemoteAddr
	}
	clientHost = strings.TrimPrefix(clientHost, "::ffff:")

	acc, err := s.policy.AuthAccount(user, pass, clientHost)
	if err != nil {
		if errors.Is(err, policy.ErrClientNotAllowed) {
			if s.cfg.LogProxy {
				s.logger.Printf("http-proxy bind_clients denied %s user=%q", r.RemoteAddr, user)
			}
			http.Error(w, "policy_denied: client ip not allowed", http.StatusForbidden)
			return nil, false
		}
		if s.cfg.LogProxy {
			s.logger.Printf("http-proxy auth-fail %s %s %s", r.RemoteAddr, r.Method, r.Host)
		}
		write407(w)
		return nil, false
	}
	return acc, true
}

// ServeHTTP handles both CONNECT tunnels and absolute-URI HTTP forwarding requests.
func (s *HTTPConnectServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.authenticate(w, r)
	if !ok {
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r, acc)
		return
	}
	s.handlePlainHTTP(w, r, acc)
}

func (s *HTTPConnectServer) handleConnect(w http.ResponseWriter, r *http.Request, acc *policy.AccountEntry) {
	target := r.Host
	if target == "" {
		target = r.RequestURI
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		if !strings.Contains(target, ":") {
			host = target
			portStr = "443"
		} else {
			http.Error(w, "Bad CONNECT target", http.StatusBadRequest)
			return
		}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		http.Error(w, "Invalid port", http.StatusBadRequest)
		return
	}

	if ok, reason := s.policy.Authorize(r.Context(), acc, policy.DataplaneHTTPProxy, host, "", uint16(portNum), "tcp"); !ok {
		if s.cfg.LogProxy {
			s.logger.Printf("http-connect policy-denied %s user=%q profile=%q -> %s:%d (%s)",
				r.RemoteAddr, acc.Username, acc.ProfileName, host, portNum, reason)
		}
		http.Error(w, "policy_denied: "+reason, http.StatusForbidden)
		return
	}

	upstream, _, err := s.dialer.DialContext(r.Context(), host, uint16(portNum))
	if err != nil {
		if errors.Is(err, ErrTargetBlocked) {
			if s.cfg.LogProxy {
				s.logger.Printf("http-connect blocked %s -> %s:%d", r.RemoteAddr, host, portNum)
			}
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if s.cfg.LogProxy {
			s.logger.Printf("http-connect fail %s -> %s:%d err=%v", r.RemoteAddr, host, portNum, err)
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	defer clientConn.Close()
	defer upstream.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	if s.cfg.LogProxy {
		s.logger.Printf("http-connect %s user=%q -> %s:%d ok", r.RemoteAddr, acc.Username, host, portNum)
	}

	wrapped := &bufferedConn{Conn: clientConn, r: bufrw.Reader}
	RelayWithUsage(wrapped, upstream, r.RemoteAddr, host)
}

func (s *HTTPConnectServer) handlePlainHTTP(w http.ResponseWriter, r *http.Request, acc *policy.AccountEntry) {
	if r.URL == nil || !r.URL.IsAbs() {
		http.Error(w, "Absolute URL required for HTTP proxy", http.StatusBadRequest)
		return
	}
	if r.URL.Scheme != "http" {
		http.Error(w, "Unsupported scheme", http.StatusBadRequest)
		return
	}

	host := r.URL.Hostname()
	portNum := 80
	if ps := r.URL.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			http.Error(w, "Invalid port", http.StatusBadRequest)
			return
		}
		portNum = p
	}
	if ok, reason := s.policy.Authorize(r.Context(), acc, policy.DataplaneHTTPProxy, host, "", uint16(portNum), "tcp"); !ok {
		if s.cfg.LogProxy {
			s.logger.Printf("http-proxy policy-denied %s user=%q profile=%q -> %s:%d (%s)",
				r.RemoteAddr, acc.Username, acc.ProfileName, host, portNum, reason)
		}
		http.Error(w, "policy_denied: "+reason, http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	for _, h := range hopByHopHeaders {
		outReq.Header.Del(h)
	}

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		if errors.Is(err, ErrTargetBlocked) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	if s.cfg.LogProxy {
		s.logger.Printf("http-proxy %s user=%q -> %s %d", r.RemoteAddr, acc.Username, r.URL.Host, resp.StatusCode)
	}
}

// NewHTTPServer builds an *http.Server tuned for CONNECT hijacking (HTTP/2 disabled).
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r != nil && c.r.Buffered() > 0 {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}

// CloseWrite delegates half-close to the underlying TCPConn so Relay() preserves
// bidirectional FIN propagation after HTTP Hijack().
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

package grant

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/nft"
	"github.com/openwrt-appgate/appgate/internal/policy"
)

type fakeStore struct {
	added []nft.Element
	err   error
}

func (f *fakeStore) AddElements(_ context.Context, elems []nft.Element) (int, int, error) {
	if f.err != nil {
		return 0, 0, f.err
	}
	f.added = append(f.added, elems...)
	ttl := 0
	if len(elems) > 0 {
		ttl = elems[0].TimeoutSec
	}
	return len(elems), ttl, nil
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func newTestHandler(t *testing.T, tupleMode string) (*Handler, *fakeStore) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Username = "appgate"
	cfg.Password = "appgate123"
	cfg.TupleMode = tupleMode
	cfg.MaxGrantsPerSec = 100
	cfg.MaxGrantBurst = 5
	cfg.Accounts = []config.AccountConfig{
		{
			Name:        "teams-pc",
			Username:    "teams-user",
			Password:    "teams-pw",
			Profile:     "m365",
			BindClients: []string{"192.168.1.70"},
		},
	}

	store := &fakeStore{}
	res := NewResolver(30*time.Second, func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "example.com":
			return []string{"93.184.216.34", "93.184.216.35"}, nil
		case "teams.microsoft.com":
			return []string{"52.113.194.132"}, nil
		default:
			return nil, nil
		}
	})
	lim := NewRateLimiter(cfg.MaxGrantsPerSec, cfg.MaxGrantBurst)
	eng, err := policy.NewEngine(&cfg, res.LookupIPv4)
	if err != nil {
		t.Fatal(err)
	}
	return NewHandler(&cfg, store, res, lim, eng, nil), store
}

func TestProbeEndpointsUnauthenticated(t *testing.T) {
	h, _ := newTestHandler(t, config.TupleModeBoth)
	for _, path := range []string{"/", "/api/v1/health"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
	}
}

func TestGrantAuthAndHeaders(t *testing.T) {
	h, _ := newTestHandler(t, config.TupleModeBoth)
	req := httptest.NewRequest(http.MethodPost, "/cgi-bin/grant", strings.NewReader(`{"dst":"1.1.1.1","dport":443}`))
	req.RemoteAddr = "192.168.1.40:55123"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("must NOT emit WWW-Authenticate")
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("must NOT emit CORS headers")
	}
}

func TestGrant4TupleAnd5TupleModes(t *testing.T) {
	h, store := newTestHandler(t, config.TupleModeBoth)

	// 4-tuple hostname with string dport
	req4 := httptest.NewRequest(http.MethodPost, "/cgi-bin/grant", strings.NewReader(`{"dst":"example.com","dport":"443","proto":"tcp"}`))
	req4.RemoteAddr = "192.168.1.40:40000"
	req4.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec4.Code, rec4.Body.String())
	}
	var resp4 GrantResponse
	if err := json.Unmarshal(rec4.Body.Bytes(), &resp4); err != nil {
		t.Fatal(err)
	}
	if !resp4.OK || resp4.Elements != 2 || resp4.ExpiresIn != 300 || resp4.Tuple != "4tuple" || resp4.Client != "192.168.1.40" {
		t.Fatalf("unexpected 4-tuple response: %+v", resp4)
	}

	// 5-tuple IP literal
	req5 := httptest.NewRequest(http.MethodPost, "/api/v1/grant", strings.NewReader(`{"dst":"1.1.1.1","dport":443,"sport":51234,"proto":"tcp"}`))
	req5.RemoteAddr = "192.168.1.40:40001"
	req5.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec5.Code, rec5.Body.String())
	}
	var resp5 GrantResponse
	_ = json.Unmarshal(rec5.Body.Bytes(), &resp5)
	if resp5.ExpiresIn != 30 || resp5.Tuple != "5tuple" || store.added[2].SPort != 51234 {
		t.Fatalf("unexpected 5-tuple response/element: %+v / %+v", resp5, store.added[2])
	}

	// Strict 5tuple mode rejects missing sport
	hStrict, _ := newTestHandler(t, config.TupleMode5Tuple)
	reqMissing := httptest.NewRequest(http.MethodPost, "/cgi-bin/grant", strings.NewReader(`{"dst":"1.1.1.1","dport":443}`))
	reqMissing.RemoteAddr = "192.168.1.40:40002"
	reqMissing.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
	recMissing := httptest.NewRecorder()
	hStrict.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusBadRequest || !strings.Contains(recMissing.Body.String(), "sport required") {
		t.Fatalf("expected 400 sport required, got %d %s", recMissing.Code, recMissing.Body.String())
	}
}

func TestPolicyProfilesAndTeamsUDP(t *testing.T) {
	h, store := newTestHandler(t, config.TupleModeBoth)

	// 1. bind_clients mismatch -> 403 policy_denied
	reqBind := httptest.NewRequest(http.MethodPost, "/api/v1/grant", strings.NewReader(`{"dst":"teams.microsoft.com","dport":443,"sport":51000}`))
	reqBind.RemoteAddr = "192.168.1.99:40000"
	reqBind.Header.Set("Authorization", basicAuth("teams-user", "teams-pw"))
	recBind := httptest.NewRecorder()
	h.ServeHTTP(recBind, reqBind)
	if recBind.Code != http.StatusForbidden || !strings.Contains(recBind.Body.String(), "policy_denied") {
		t.Fatalf("expected 403 policy_denied for bind_clients, got %d %s", recBind.Code, recBind.Body.String())
	}

	// 2. Disallowed domain under teams profile -> 403 policy_denied
	reqDeny := httptest.NewRequest(http.MethodPost, "/api/v1/grant", strings.NewReader(`{"dst":"example.com","dport":443,"sport":51001}`))
	reqDeny.RemoteAddr = "192.168.1.70:40000"
	reqDeny.Header.Set("Authorization", basicAuth("teams-user", "teams-pw"))
	recDeny := httptest.NewRecorder()
	h.ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden || !strings.Contains(recDeny.Body.String(), "policy_denied") {
		t.Fatalf("expected 403 policy_denied for example.com, got %d %s", recDeny.Code, recDeny.Body.String())
	}

	// 3. Teams UDP 3478 5-tuple -> 200 OK
	reqUDP := httptest.NewRequest(http.MethodPost, "/api/v1/grant", strings.NewReader(`{"dst":"52.112.1.2","dport":3478,"sport":51002,"proto":"udp"}`))
	reqUDP.RemoteAddr = "192.168.1.70:40001"
	reqUDP.Header.Set("Authorization", basicAuth("teams-user", "teams-pw"))
	recUDP := httptest.NewRecorder()
	h.ServeHTTP(recUDP, reqUDP)
	if recUDP.Code != http.StatusOK || len(store.added) != 1 || store.added[0].Proto != "udp" || store.added[0].SPort != 51002 {
		t.Fatalf("expected 200 OK for Teams UDP 5-tuple, got %d %s", recUDP.Code, recUDP.Body.String())
	}

	// 4. UDP 4-tuple (without sport) must be rejected by default
	reqUDP4 := httptest.NewRequest(http.MethodPost, "/api/v1/grant", strings.NewReader(`{"dst":"52.112.1.2","dport":3478,"proto":"udp"}`))
	reqUDP4.RemoteAddr = "192.168.1.70:40002"
	reqUDP4.Header.Set("Authorization", basicAuth("teams-user", "teams-pw"))
	recUDP4 := httptest.NewRecorder()
	h.ServeHTTP(recUDP4, reqUDP4)
	if recUDP4.Code != http.StatusBadRequest || !strings.Contains(recUDP4.Body.String(), "udp requires 5-tuple sport") {
		t.Fatalf("expected 400 udp requires 5-tuple sport, got %d %s", recUDP4.Code, recUDP4.Body.String())
	}

	// 5. QUIC UDP 443 must fail fast with 403 policy_denied
	reqQUIC := httptest.NewRequest(http.MethodPost, "/api/v1/grant", strings.NewReader(`{"dst":"52.112.1.2","dport":443,"sport":51003,"proto":"udp"}`))
	reqQUIC.RemoteAddr = "192.168.1.70:40003"
	reqQUIC.Header.Set("Authorization", basicAuth("teams-user", "teams-pw"))
	recQUIC := httptest.NewRecorder()
	h.ServeHTTP(recQUIC, reqQUIC)
	if recQUIC.Code != http.StatusForbidden || !strings.Contains(recQUIC.Body.String(), "policy_denied") {
		t.Fatalf("expected 403 policy_denied for QUIC UDP 443, got %d %s", recQUIC.Code, recQUIC.Body.String())
	}
}

func TestGrantValidationErrorsAndRateLimit(t *testing.T) {
	h, _ := newTestHandler(t, config.TupleModeBoth)
	cases := []struct {
		body string
		code int
		err  string
	}{
		{`{"dst":"999.1.1.1","dport":443}`, http.StatusBadRequest, "invalid ipv4"},
		{`{"dst":"nonexistent.invalid","dport":443}`, http.StatusUnprocessableEntity, "cannot resolve dst"},
		{`{"dst":"1.1.1.1","dport":70000}`, http.StatusBadRequest, "dport out of range"},
		{`{"dst":"1.1.1.1","dport":443,"proto":"icmp"}`, http.StatusBadRequest, "proto must be tcp or udp"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/cgi-bin/grant", strings.NewReader(tc.body))
		req.RemoteAddr = "192.168.1.41:12345"
		req.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.err) {
			t.Fatalf("body=%s expected %d/%s, got %d/%s", tc.body, tc.code, tc.err, rec.Code, rec.Body.String())
		}
	}

	// Exhaust burst (5) on 192.168.1.41 -> 6th should return 429
	req := httptest.NewRequest(http.MethodPost, "/cgi-bin/grant", strings.NewReader(`{"dst":"1.1.1.1","dport":443}`))
	req.RemoteAddr = "192.168.1.41:12345"
	req.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/cgi-bin/grant", strings.NewReader(`{"dst":"1.1.1.1","dport":443}`))
	req2.RemoteAddr = "192.168.1.41:12345"
	req2.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst exhaustion, got %d", rec2.Code)
	}
}

func TestBatchGrantEndpoint(t *testing.T) {
	h, store := newTestHandler(t, config.TupleModeBoth)
	payload, _ := json.Marshal(map[string]any{
		"grants": []map[string]any{
			{"dst": "1.1.1.1", "dport": 443, "proto": "tcp"},
			{"dst": "example.com", "dport": 443, "sport": 55000},
			{"dst": "bad.invalid", "dport": 443},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/grants/batch", bytes.NewReader(payload))
	req.RemoteAddr = "192.168.1.60:44444"
	req.Header.Set("Authorization", basicAuth("appgate", "appgate123"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var resp BatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Elements != 3 || len(store.added) != 3 {
		t.Fatalf("unexpected batch response: %+v", resp)
	}
	if resp.Results[2].OK || resp.Results[2].Error != "cannot resolve dst" {
		t.Fatalf("expected item 2 to fail DNS cleanly: %+v", resp.Results[2])
	}
}

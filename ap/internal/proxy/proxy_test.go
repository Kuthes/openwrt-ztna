package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/policy"
)

func startEchoServer(t *testing.T) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func TestSafeDialerSSRFGuard(t *testing.T) {
	cfg := config.Defaults()
	cfg.Password = "pw"
	cfg.ProxyAllowPrivate = false
	d := NewSafeDialer(&cfg)

	for _, target := range []string{"127.0.0.1", "192.168.1.1", "10.0.0.5", "169.254.169.254", "::1"} {
		_, _, err := d.DialContext(context.Background(), target, 80)
		if !errors.Is(err, ErrTargetBlocked) {
			t.Fatalf("expected ErrTargetBlocked for %s, got %v", target, err)
		}
	}
}

func TestSOCKS5AuthPolicyAndConnectRelay(t *testing.T) {
	echoIP, echoPort := startEchoServer(t)

	cfg := config.Defaults()
	cfg.Username = "appgate"
	cfg.Password = "appgate123"
	cfg.ProxyAllowPrivate = true
	cfg.Accounts = []config.AccountConfig{
		{Name: "tally", Username: "tally-user", Password: "tally-pw", Profile: "tally"},
	}

	eng, err := policy.NewEngine(&cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewSOCKS5Server(&cfg, NewSafeDialer(&cfg), eng, nil)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	// 1. Wrong credentials must fail RFC 1929 auth
	cBad, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cBad.Write([]byte{0x05, 0x01, 0x02})
	var m [2]byte
	_, _ = io.ReadFull(cBad, m[:])
	if m != [2]byte{0x05, 0x02} {
		t.Fatalf("unexpected method reply: %v", m)
	}
	_, _ = cBad.Write([]byte{0x01, 7, 'a', 'p', 'p', 'g', 'a', 't', 'e', 5, 'w', 'r', 'o', 'n', 'g'})
	var a [2]byte
	_, _ = io.ReadFull(cBad, a[:])
	if a != [2]byte{0x01, 0x01} {
		t.Fatalf("expected auth failure 01 01, got %v", a)
	}
	_ = cBad.Close()

	// 2. Tally account blocked on disallowed domain -> REP 0x02
	cPol, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cPol.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(cPol, m[:])
	_, _ = cPol.Write([]byte{0x01, 10, 't', 'a', 'l', 'l', 'y', '-', 'u', 's', 'e', 'r', 8, 't', 'a', 'l', 'l', 'y', '-', 'p', 'w'})
	_, _ = io.ReadFull(cPol, a[:])
	if a != [2]byte{0x01, 0x00} {
		t.Fatalf("expected tally auth ok, got %v", a)
	}
	badDom := "google.com"
	reqPol := []byte{0x05, 0x01, 0x00, 0x03, byte(len(badDom))}
	reqPol = append(reqPol, badDom...)
	reqPol = append(reqPol, 0x01, 0xbb)
	_, _ = cPol.Write(reqPol)
	var repPol [10]byte
	_, _ = io.ReadFull(cPol, repPol[:])
	if repPol[1] != repNotAllowed {
		t.Fatalf("expected REP=0x02 for disallowed domain, got 0x%02x", repPol[1])
	}
	_ = cPol.Close()

	// 3. Valid full credentials + domain ATYP=0x03 CONNECT -> echo relay
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(c, m[:])
	authReq := []byte{0x01, byte(len(cfg.Username))}
	authReq = append(authReq, cfg.Username...)
	authReq = append(authReq, byte(len(cfg.Password)))
	authReq = append(authReq, cfg.Password...)
	_, _ = c.Write(authReq)
	_, _ = io.ReadFull(c, a[:])
	if a != [2]byte{0x01, 0x00} {
		t.Fatalf("expected auth ok, got %v", a)
	}

	_ = echoIP
	host := "localhost"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], echoPort)
	req = append(req, pbuf[:]...)
	_, _ = c.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("expected SOCKS5 connect success, got rep=0x%02x", rep[1])
	}

	_, _ = c.Write([]byte("hello-socks5"))
	buf := make([]byte, 12)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello-socks5" {
		t.Fatalf("unexpected relay data: %q", string(buf))
	}
}

func TestHTTPConnectAuthPolicyAndPlainHTTP(t *testing.T) {
	echoIP, echoPort := startEchoServer(t)

	upHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked upstream")
		}
		_, _ = w.Write([]byte("upstream-ok"))
	}))
	defer upHTTP.Close()

	cfg := config.Defaults()
	cfg.Username = "appgate"
	cfg.Password = "appgate123"
	cfg.ProxyAllowPrivate = true
	cfg.Accounts = []config.AccountConfig{
		{Name: "outlook", Username: "outlook-user", Password: "outlook-pw", Profile: "outlook"},
	}

	eng, err := policy.NewEngine(&cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyHandler := NewHTTPConnectServer(&cfg, NewSafeDialer(&cfg), eng, nil)
	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewHTTPServer(proxyLn.Addr().String(), proxyHandler)
	go func() { _ = srv.Serve(proxyLn) }()
	defer srv.Close()

	// 1. Missing Proxy-Authorization returns 407 with Proxy-Authenticate: Basic
	c407, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c407.Write([]byte("CONNECT " + net.JoinHostPort(echoIP, strconv.Itoa(int(echoPort))) + " HTTP/1.1\r\nHost: x\r\n\r\n"))
	br := bufio.NewReader(c407)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusProxyAuthRequired || !strings.Contains(resp.Header.Get("Proxy-Authenticate"), "Basic") {
		t.Fatalf("expected 407 Basic challenge, got %d %v", resp.StatusCode, resp.Header)
	}
	_ = c407.Close()

	// 2. Outlook account attempting CONNECT to google.com:443 -> 403 Forbidden
	c403, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	outlookCreds := base64.StdEncoding.EncodeToString([]byte("outlook-user:outlook-pw"))
	_, _ = c403.Write([]byte("CONNECT google.com:443 HTTP/1.1\r\nHost: google.com:443\r\nProxy-Authorization: Basic " + outlookCreds + "\r\n\r\n"))
	resp403, err := http.ReadResponse(bufio.NewReader(c403), &http.Request{Method: http.MethodConnect})
	if err != nil || resp403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 policy_denied for outlook->google.com, got err=%v resp=%v", err, resp403)
	}
	_ = c403.Close()

	// 3. Authenticated full CONNECT with pipelined payload
	cTun, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cTun.Close()
	_ = cTun.SetDeadline(time.Now().Add(5 * time.Second))
	creds := base64.StdEncoding.EncodeToString([]byte("appgate:appgate123"))
	target := net.JoinHostPort(echoIP, strconv.Itoa(int(echoPort)))
	_, _ = cTun.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: Basic " + creds + "\r\n\r\npipelined"))
	brTun := bufio.NewReader(cTun)
	respTun, err := http.ReadResponse(brTun, &http.Request{Method: http.MethodConnect})
	if err != nil || respTun.StatusCode != 200 {
		t.Fatalf("CONNECT failed: err=%v resp=%v", err, respTun)
	}
	out := make([]byte, 9)
	if _, err := io.ReadFull(brTun, out); err != nil {
		t.Fatal(err)
	}
	if string(out) != "pipelined" {
		t.Fatalf("expected pipelined echo, got %q", string(out))
	}

	// 4. Plain HTTP absolute-URI request through HTTP proxy
	reqPlain, _ := http.NewRequest(http.MethodGet, upHTTP.URL+"/test", nil)
	reqPlain.Header.Set("Proxy-Authorization", "Basic "+creds)
	cPlain, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cPlain.Close()
	_ = reqPlain.WriteProxy(cPlain)
	respPlain, err := http.ReadResponse(bufio.NewReader(cPlain), reqPlain)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(respPlain.Body)
	_ = respPlain.Body.Close()
	if respPlain.StatusCode != 200 || string(body) != "upstream-ok" {
		t.Fatalf("plain HTTP proxy failed: %d %q", respPlain.StatusCode, string(body))
	}
}

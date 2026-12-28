package nft

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
)

type mockRunner struct {
	mu      sync.Mutex
	scripts []string
	failOn  func(script string) error
}

func (r *mockRunner) Exec(script string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scripts = append(r.scripts, script)
	if r.failOn != nil {
		return r.failOn(script)
	}
	return nil
}

func (r *mockRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.scripts)
}

func TestBuildTableScriptOrderingAndIPv6Policies(t *testing.T) {
	cfg := config.Defaults()
	cfg.Password = "pw"
	cfg.ForwardIfaces = []string{"br-guest"}

	script := BuildTableScript(&cfg)
	for _, mustHave := range []string{
		"table inet appgate\ndelete table inet appgate\ntable inet appgate {",
		"type ipv4_addr . ipv4_addr . inet_proto . inet_service",
		"type ipv4_addr . inet_service . ipv4_addr . inet_proto . inet_service",
		`iifname != { "br-guest" } accept`,
		"ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept",
		"meta nfproto ipv6 counter reject with icmpv6 admin-prohibited",
		"udp dport { 80, 443 } reject",
		"@allow4 accept",
		"@allow5 accept",
		"ct state established,related accept",
		`limit rate 5/second log prefix "appgate-drop "`,
		"counter drop",
	} {
		if !strings.Contains(script, mustHave) {
			t.Fatalf("expected script to contain %q\nscript:\n%s", mustHave, script)
		}
	}

	// Ensure IPv6 local pre-allow appears BEFORE IPv6 reject.
	idxLocal := strings.Index(script, "ip6 daddr { fc00::/7")
	idxReject := strings.Index(script, "meta nfproto ipv6 counter reject")
	if idxLocal == -1 || idxReject == -1 || idxLocal >= idxReject {
		t.Fatalf("expected IPv6 local accept before IPv6 reject (%d vs %d)", idxLocal, idxReject)
	}

	// 5tuple-only omits allow4
	cfg.TupleMode = config.TupleMode5Tuple
	s5 := BuildTableScript(&cfg)
	if strings.Contains(s5, "allow4") {
		t.Fatalf("5tuple mode must not include allow4:\n%s", s5)
	}

	// ignore IPv6 policy places ipv6 accept at top and no ipv6 reject
	cfg.IPv6Policy = config.IPv6Ignore
	sIgn := BuildTableScript(&cfg)
	if !strings.Contains(sIgn, "meta nfproto ipv6 accept") || strings.Contains(sIgn, "admin-prohibited") {
		t.Fatalf("unexpected script for ipv6_policy=ignore:\n%s", sIgn)
	}
}

func TestMicroBatchingAnd4TupleCacheShortCircuit(t *testing.T) {
	cfg := config.Defaults()
	cfg.Password = "pw"
	runner := &mockRunner{}
	mgr := NewManager(&cfg, runner)
	defer mgr.Close()

	now := time.Unix(1000, 0)
	mgr.nowFn = func() time.Time { return now }

	// Send 3 concurrent grants; micro-batcher should coalesce them into 1-2 calls max.
	ctx := context.Background()
	n, ttl, err := mgr.AddElements(ctx, []Element{
		{ClientIP: "192.168.1.50", DstIP: "1.1.1.1", Proto: "tcp", DPort: 443, TimeoutSec: 300},
		{ClientIP: "192.168.1.50", DstIP: "1.0.0.1", Proto: "tcp", DPort: 443, TimeoutSec: 300},
		{ClientIP: "192.168.1.50", DstIP: "93.184.216.34", Proto: "tcp", DPort: 443, SPort: 54321, TimeoutSec: 30},
	})
	if err != nil || n != 3 || ttl != 30 {
		t.Fatalf("unexpected AddElements result: n=%d ttl=%d err=%v", n, ttl, err)
	}
	if runner.count() != 1 {
		t.Fatalf("expected 1 batched nft exec, got %d", runner.count())
	}

	// Repeat 4-tuple grant should short-circuit via active4 mirror without calling runner.
	before := runner.count()
	n2, ttl2, err := mgr.AddElements(ctx, []Element{
		{ClientIP: "192.168.1.50", DstIP: "1.1.1.1", Proto: "tcp", DPort: 443, TimeoutSec: 300},
	})
	if err != nil || n2 != 1 || ttl2 <= 0 {
		t.Fatalf("expected cached hit, got n=%d ttl=%d err=%v", n2, ttl2, err)
	}
	if runner.count() != before {
		t.Fatalf("expected 4-tuple cache hit to skip nft exec")
	}

	// Batch fallback: if batch fails, failing element is isolated and valid element still succeeds.
	runner.failOn = func(script string) error {
		if strings.Contains(script, "8.8.4.4") {
			return errors.New("simulated failure")
		}
		return nil
	}
	n3, _, err := mgr.AddElements(ctx, []Element{
		{ClientIP: "192.168.1.50", DstIP: "8.8.8.8", Proto: "tcp", DPort: 443, SPort: 50001, TimeoutSec: 30},
		{ClientIP: "192.168.1.50", DstIP: "8.8.4.4", Proto: "tcp", DPort: 443, SPort: 50002, TimeoutSec: 30},
	})
	if err != nil || n3 != 1 {
		t.Fatalf("expected 1 partial success on fallback, got n=%d err=%v", n3, err)
	}

	// Verify Teams UDP 5-tuple element generation (allow5 with udp proto and sport)
	elUDP := Element{ClientIP: "192.168.1.50", DstIP: "52.112.1.2", Proto: "udp", DPort: 3478, SPort: 54321, TimeoutSec: 30}
	wantLine := "add element inet appgate allow5 { 192.168.1.50 . 54321 . 52.112.1.2 . udp . 3478 timeout 30s }\n"
	if got := elUDP.nftLine("appgate"); got != wantLine {
		t.Fatalf("unexpected UDP 5-tuple nftLine: got %q, want %q", got, wantLine)
	}
}

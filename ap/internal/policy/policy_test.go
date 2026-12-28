package policy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
)

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		dom  string
		pat  string
		want bool
	}{
		{"teams.microsoft.com", "teams.microsoft.com", true},
		{"TEAMS.MICROSOFT.COM.", "teams.microsoft.com", true},
		{"sub.teams.microsoft.com", "*.teams.microsoft.com", true},
		{"a.b.teams.microsoft.com", "*.teams.microsoft.com", true},
		{"teams.microsoft.com", "*.teams.microsoft.com", false},
		{"badteams.microsoft.com", "*.teams.microsoft.com", false},
		{"example.com", "*", false},
	}
	for _, tc := range cases {
		if got := MatchDomain(tc.dom, tc.pat); got != tc.want {
			t.Fatalf("MatchDomain(%q, %q) = %v, want %v", tc.dom, tc.pat, got, tc.want)
		}
	}
}

func TestAuthBindClientsAndPresets(t *testing.T) {
	cfg := config.Defaults()
	cfg.Username = "appgate"
	cfg.Password = "appgate123"
	cfg.Accounts = []config.AccountConfig{
		{
			Name:        "tally-pc",
			Username:    "tally-user",
			Password:    "tally-pw",
			Profile:     "tally",
			BindClients: []string{"192.168.1.50"},
		},
		{
			Name:     "teams-pc",
			Username: "teams-user",
			Password: "teams-pw",
			Profile:  "m365",
		},
	}

	lookup := func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "license.tallysolutions.com":
			return []string{"203.0.113.10"}, nil
		case "evil.example.com":
			return []string{"198.51.100.77"}, nil
		default:
			return nil, nil
		}
	}

	eng, err := NewEngine(&cfg, lookup)
	if err != nil {
		t.Fatal(err)
	}

	// Legacy default account maps to full
	accFull, err := eng.AuthAccount("appgate", "appgate123", "192.168.1.99")
	if err != nil || accFull.ProfileName != "full" {
		t.Fatalf("expected full profile, got acc=%+v err=%v", accFull, err)
	}
	if ok, _ := eng.Authorize(context.Background(), accFull, DataplaneSOCKS5, "google.com", "", 443, "tcp"); !ok {
		t.Fatal("expected full profile to allow arbitrary domain")
	}

	// bind_clients mismatch must return ErrClientNotAllowed
	if _, err := eng.AuthAccount("tally-user", "tally-pw", "192.168.1.51"); !errors.Is(err, ErrClientNotAllowed) {
		t.Fatalf("expected ErrClientNotAllowed, got %v", err)
	}
	accTally, err := eng.AuthAccount("tally-user", "tally-pw", "192.168.1.50")
	if err != nil {
		t.Fatal(err)
	}

	// Tally allows tallysolutions.com on 443/tcp, blocks google.com & UDP
	if ok, reason := eng.Authorize(context.Background(), accTally, DataplaneSOCKS5, "license.tallysolutions.com", "", 443, "tcp"); !ok {
		t.Fatalf("expected tally domain allowed, got %s", reason)
	}
	if ok, _ := eng.Authorize(context.Background(), accTally, DataplaneSOCKS5, "google.com", "", 443, "tcp"); ok {
		t.Fatal("expected google.com denied under tally profile")
	}
	if ok, _ := eng.Authorize(context.Background(), accTally, DataplaneGrant, "license.tallysolutions.com", "", 3478, "udp"); ok {
		t.Fatal("expected UDP denied under tally profile")
	}

	// Raw IP denied unless learned or AP-verified dst_host matches
	if ok, _ := eng.Authorize(context.Background(), accTally, DataplaneGrant, "203.0.113.10", "", 443, "tcp"); ok {
		t.Fatal("expected unlearned raw IP denied")
	}
	// Spoofed dst_host pointing to wrong IP must fail!
	if ok, _ := eng.Authorize(context.Background(), accTally, DataplaneGrant, "198.51.100.77", "license.tallysolutions.com", 443, "tcp"); ok {
		t.Fatal("expected spoofed dst_host IP mismatch denied")
	}
	// Valid AP-verified dst_host allows and caches IP
	if ok, reason := eng.Authorize(context.Background(), accTally, DataplaneGrant, "203.0.113.10", "license.tallysolutions.com", 443, "tcp"); !ok {
		t.Fatalf("expected AP-verified dst_host allowed, got %s", reason)
	}
	if ok, reason := eng.Authorize(context.Background(), accTally, DataplaneGrant, "203.0.113.10", "", 443, "tcp"); !ok {
		t.Fatalf("expected dns_learn cached IP allowed, got %s", reason)
	}

	// Teams preset: allows media CIDR UDP 3478-3481, rejects UDP 3482 & UDP 443
	accTeams, err := eng.AuthAccount("teams-user", "teams-pw", "192.168.1.60")
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := eng.Authorize(context.Background(), accTeams, DataplaneGrant, "52.112.1.2", "", 3478, "udp"); !ok {
		t.Fatalf("expected Teams media CIDR UDP 3478 allowed, got %s", reason)
	}
	if ok, _ := eng.Authorize(context.Background(), accTeams, DataplaneGrant, "52.112.1.2", "", 3482, "udp"); ok {
		t.Fatal("expected UDP 3482 denied under teams profile")
	}
}

func TestEmptyCustomProfileFailClosedAndDNSMasqLine(t *testing.T) {
	cfg := config.Defaults()
	cfg.Profiles = map[string]config.ProfileConfig{
		"empty": {
			AllowedPorts: []string{"443"},
		},
	}
	cfg.Accounts = []config.AccountConfig{
		{Name: "a", Username: "u", Password: "p", Profile: "empty"},
		{Name: "b", Username: "u2", Password: "p2", Profile: "missing_profile"},
	}

	eng, err := NewEngine(&cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	acc1, _ := eng.AuthAccount("u", "p", "192.168.1.10")
	if ok, _ := eng.Authorize(context.Background(), acc1, DataplaneSOCKS5, "example.com", "", 443, "tcp"); ok {
		t.Fatal("expected empty profile with allow_wildcard_all=false to fail closed")
	}
	acc2, _ := eng.AuthAccount("u2", "p2", "192.168.1.10")
	if ok, _ := eng.Authorize(context.Background(), acc2, DataplaneSOCKS5, "example.com", "", 443, "tcp"); ok {
		t.Fatal("expected missing profile to fail closed")
	}

	// Verify dnsmasq line parser + expiry
	eng.parseDNSMasqReplyLine("Dec 11 10:00:00 OpenWrt dnsmasq[1234]: reply outlook.office365.com is 52.96.165.130")
	if !eng.ipMatchesAllowedDomain("52.96.165.130", []string{"*.office365.com"}) {
		t.Fatal("expected parsed dnsmasq reply to populate ipToDomains")
	}

	now := time.Now().Add(20 * time.Minute)
	eng.nowFn = func() time.Time { return now }
	if eng.ipMatchesAllowedDomain("52.96.165.130", []string{"*.office365.com"}) {
		t.Fatal("expected expired dns_learn entry not to match")
	}
}

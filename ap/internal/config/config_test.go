package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultsAndValidateFailClosed(t *testing.T) {
	cfg := Defaults()
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Validate() to fail when password is empty")
	}
	cfg.Password = "secret123"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	if cfg.ProxyDialNetwork() != "tcp4" {
		t.Fatalf("expected tcp4 for default ipv6_policy=reject, got %s", cfg.ProxyDialNetwork())
	}
	cfg.IPv6Policy = IPv6ProxyOnly
	if cfg.ProxyDialNetwork() != "tcp" {
		t.Fatalf("expected tcp for ipv6_policy=proxy_only, got %s", cfg.ProxyDialNetwork())
	}
}

func TestLoadFileAndValidationErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"username": "appgate",
		"password": "pw:with:colons",
		"tuple_mode": "5tuple",
		"ipv6_policy": "drop",
		"grant_port": 8080,
		"socks5_port": 1080,
		"http_proxy_port": 3128
	}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if cfg.TupleMode != TupleMode5Tuple || cfg.IPv6Policy != IPv6Drop {
		t.Fatalf("unexpected parsed modes: %+v", cfg)
	}
	if cfg.GrantTimeoutSec != 300 || cfg.GrantTimeout5TupleSec != 30 {
		t.Fatalf("unexpected default timeouts: %d / %d", cfg.GrantTimeoutSec, cfg.GrantTimeout5TupleSec)
	}
	eff := cfg.EffectiveAccounts()
	if len(eff) != 1 || eff[0].Profile != "full" {
		t.Fatalf("expected legacy account synthesized with full profile, got %+v", eff)
	}

	// Username with ':' must be rejected
	cfg.Username = "bad:user"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for username containing ':'")
	}
}

func TestProfilesAndAccountsValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"username": "",
		"password": "",
		"profiles": {
			"teams_custom": {
				"allowed_domains": ["*.teams.microsoft.com"],
				"allowed_cidrs": ["52.112.0.0/14", "192.168.1.10"],
				"allowed_ports": ["443", "3478-3481"],
				"allowed_protos": ["tcp", "udp"],
				"allow_grant": true,
				"allow_socks5": true,
				"allow_http_proxy": false
			}
		},
		"accounts": [
			{
				"name": "laptop1",
				"username": "teams-user",
				"password": "pw1",
				"profile": "teams_custom",
				"bind_clients": ["192.168.1.50", "10.0.0.0/8"]
			}
		]
	}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("expected valid profiles/accounts config, got %v", err)
	}
	eff := cfg.EffectiveAccounts()
	if len(eff) != 1 || eff[0].Username != "teams-user" || eff[0].Profile != "teams_custom" {
		t.Fatalf("unexpected effective accounts: %+v", eff)
	}

	cfg.Profiles["bad_cidr"] = ProfileConfig{AllowedCIDRs: []string{"not-a-cidr"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
	delete(cfg.Profiles, "bad_cidr")

	cfg.Profiles["bad_port"] = ProfileConfig{AllowedPorts: []string{"500-400"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid port range error")
	}
}

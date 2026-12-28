package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	TupleModeBoth   = "both"
	TupleMode4Tuple = "4tuple"
	TupleMode5Tuple = "5tuple"

	IPv6Reject    = "reject"
	IPv6Drop      = "drop"
	IPv6ProxyOnly = "proxy_only"
	IPv6Ignore    = "ignore"
)

// ProfileConfig defines destination, port, protocol, and dataplane permissions for an account group.
type ProfileConfig struct {
	AllowedDomains   []string `json:"allowed_domains,omitempty"`
	AllowedCIDRs     []string `json:"allowed_cidrs,omitempty"`
	AllowedPorts     []string `json:"allowed_ports,omitempty"`
	AllowedProtos    []string `json:"allowed_protos,omitempty"`
	AllowGrant       *bool    `json:"allow_grant,omitempty"`
	AllowSOCKS5      *bool    `json:"allow_socks5,omitempty"`
	AllowHTTPProxy   *bool    `json:"allow_http_proxy,omitempty"`
	AllowWildcardAll bool     `json:"allow_wildcard_all,omitempty"`
}

// AccountConfig maps a set of credentials (and optional client IPs) to a policy profile.
type AccountConfig struct {
	Name        string   `json:"name,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
	Username    string   `json:"username"`
	Password    string   `json:"password"`
	Profile     string   `json:"profile"`
	BindClients []string `json:"bind_clients,omitempty"`
}

// DeviceRule maps a client IP, CIDR, or MAC address directly to one or more policy profiles
// without requiring an extension or proxy login.
type DeviceRule struct {
	Name           string   `json:"name,omitempty"`
	Enabled        *bool    `json:"enabled,omitempty"`
	Client         string   `json:"client"`
	Profile        string   `json:"profile,omitempty"`
	Profiles       []string `json:"profiles,omitempty"`
	BlockedDomains []string `json:"blocked_domains,omitempty"`
}

// EffectiveProfiles returns the deduplicated list of profile names assigned to this device rule.
func (d DeviceRule) EffectiveProfiles() []string {
	seen := make(map[string]struct{}, len(d.Profiles)+1)
	out := make([]string, 0, len(d.Profiles)+1)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, p := range d.Profiles {
		add(p)
	}
	add(d.Profile)
	return out
}

// IsEnabled reports whether the device rule is enabled (defaults to true if omitted).
func (d DeviceRule) IsEnabled() bool {
	return d.Enabled == nil || *d.Enabled
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool { return &b }

// IsEnabled reports whether the account is enabled (defaults to true if omitted).
func (a AccountConfig) IsEnabled() bool {
	return a.Enabled == nil || *a.Enabled
}

// Config holds runtime configuration for appgated (generated from OpenWrt UCI or JSON).
type Config struct {
	Enabled               bool                     `json:"enabled"`
	TupleMode             string                   `json:"tuple_mode"`
	GrantEnabled          bool                     `json:"grant_enabled"`
	GrantPort             int                      `json:"grant_port"`
	GrantTimeoutSec       int                      `json:"grant_timeout"`
	GrantTimeout5TupleSec int                      `json:"grant_timeout_5tuple"`
	AllowUDP4Tuple        bool                     `json:"allow_udp_4tuple"`
	DNSLearn              bool                     `json:"dns_learn"`
	DNSMasqLogPath        string                   `json:"dnsmasq_log_path,omitempty"`
	SOCKS5Enabled         bool                     `json:"socks5_enabled"`
	SOCKS5Port            int                      `json:"socks5_port"`
	HTTPProxyEnabled      bool                     `json:"http_proxy_enabled"`
	HTTPProxyPort         int                      `json:"http_proxy_port"`
	HTTPProxyTLS          bool                     `json:"http_proxy_tls"`
	HTTPProxyCert         string                   `json:"http_proxy_cert"`
	HTTPProxyKey          string                   `json:"http_proxy_key"`
	Username              string                   `json:"username"`
	Password              string                   `json:"password"`
	IPv6Policy            string                   `json:"ipv6_policy"`
	BlockQUIC             bool                     `json:"block_quic"`
	BlockDoT              bool                     `json:"block_dot"`
	AllowDNS              bool                     `json:"allow_dns"`
	AllowNTP              bool                     `json:"allow_ntp"`
	AllowLAN              bool                     `json:"allow_lan"`
	LogDrops              bool                     `json:"log_drops"`
	LogProxy              bool                     `json:"log_proxy"`
	ProxyAllowPrivate     bool                     `json:"proxy_allow_private"`
	MaxGrantsPerSec       float64                  `json:"max_grants_per_sec"`
	MaxGrantBurst         int                      `json:"max_grant_burst"`
	NFTTable              string                   `json:"nft_table"`
	NFTBackend            string                   `json:"nft_backend"`
	ExtraNFT              string                   `json:"extra_nft"`
	ForwardZones          []string                 `json:"forward_zones"`
	ForwardIfaces         []string                 `json:"forward_ifaces"`
	DNSCacheTTLSec        int                      `json:"dns_cache_ttl"`
	ApplyNFTOnStart       bool                     `json:"apply_nft_on_start"`
	Profiles              map[string]ProfileConfig `json:"profiles,omitempty"`
	Accounts              []AccountConfig          `json:"accounts,omitempty"`
	DeviceRules           []DeviceRule             `json:"device_rules,omitempty"`
	BlockedDomains        []string                 `json:"blocked_domains,omitempty"`
}

// Defaults returns a Config populated with safe community defaults.
// Password is intentionally empty so callers must configure it explicitly (fail-closed).
func Defaults() Config {
	return Config{
		Enabled:               true,
		TupleMode:             TupleModeBoth,
		GrantEnabled:          true,
		GrantPort:             8080,
		GrantTimeoutSec:       300,
		GrantTimeout5TupleSec: 30,
		AllowUDP4Tuple:        false,
		DNSLearn:              true,
		SOCKS5Enabled:         true,
		SOCKS5Port:            1080,
		HTTPProxyEnabled:      true,
		HTTPProxyPort:         3128,
		Username:              "appgate",
		IPv6Policy:            IPv6Reject,
		BlockQUIC:             true,
		BlockDoT:              true,
		AllowDNS:              true,
		AllowNTP:              true,
		AllowLAN:              true,
		LogDrops:              true,
		LogProxy:              true,
		ProxyAllowPrivate:     false,
		MaxGrantsPerSec:       50,
		MaxGrantBurst:         100,
		NFTTable:              "appgate",
		NFTBackend:            "cli",
		ExtraNFT:              "/etc/appgate-allow.nft",
		DNSCacheTTLSec:        30,
		ApplyNFTOnStart:       false,
	}
}

// LoadFile reads a JSON configuration file and validates it.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := Defaults()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Normalize applies fallback defaults for zero-valued optional fields.
func (c *Config) Normalize() {
	if c.TupleMode == "" {
		c.TupleMode = TupleModeBoth
	}
	if c.IPv6Policy == "" {
		c.IPv6Policy = IPv6Reject
	}
	if c.GrantPort == 0 {
		c.GrantPort = 8080
	}
	if c.GrantTimeoutSec == 0 {
		c.GrantTimeoutSec = 300
	}
	if c.GrantTimeout5TupleSec == 0 {
		c.GrantTimeout5TupleSec = 30
	}
	if c.SOCKS5Port == 0 {
		c.SOCKS5Port = 1080
	}
	if c.HTTPProxyPort == 0 {
		c.HTTPProxyPort = 3128
	}
	if c.NFTTable == "" {
		c.NFTTable = "appgate"
	}
	if c.NFTBackend == "" {
		c.NFTBackend = "cli"
	}
	if c.MaxGrantsPerSec <= 0 {
		c.MaxGrantsPerSec = 50
	}
	if c.MaxGrantBurst <= 0 {
		c.MaxGrantBurst = 100
	}
	if c.DNSCacheTTLSec <= 0 {
		c.DNSCacheTTLSec = 30
	}
}

// EffectiveAccounts returns all enabled accounts, synthesizing the legacy top-level
// username/password account mapped to "full" when not shadowed by an explicit account.
func (c *Config) EffectiveAccounts() []AccountConfig {
	out := make([]AccountConfig, 0, len(c.Accounts)+1)
	seenUsers := make(map[string]struct{}, len(c.Accounts))
	for _, acc := range c.Accounts {
		if !acc.IsEnabled() {
			continue
		}
		if acc.Profile == "" {
			acc.Profile = "full"
		}
		seenUsers[acc.Username] = struct{}{}
		out = append(out, acc)
	}
	if c.Username != "" && c.Password != "" {
		if _, exists := seenUsers[c.Username]; !exists {
			out = append(out, AccountConfig{
				Name:     "default",
				Username: c.Username,
				Password: c.Password,
				Profile:  "full",
			})
		}
	}
	return out
}

// Validate checks configuration invariants and fails closed on missing credentials or invalid enums.
func (c *Config) Validate() error {
	switch c.TupleMode {
	case TupleModeBoth, TupleMode4Tuple, TupleMode5Tuple:
	default:
		return fmt.Errorf("invalid tuple_mode %q (want both|4tuple|5tuple)", c.TupleMode)
	}
	switch c.IPv6Policy {
	case IPv6Reject, IPv6Drop, IPv6ProxyOnly, IPv6Ignore:
	default:
		return fmt.Errorf("invalid ipv6_policy %q (want reject|drop|proxy_only|ignore)", c.IPv6Policy)
	}
	if c.NFTBackend != "cli" && c.NFTBackend != "netlink" {
		return fmt.Errorf("invalid nft_backend %q (want cli|netlink)", c.NFTBackend)
	}

	if c.Username != "" && strings.Contains(c.Username, ":") {
		return errors.New("username cannot contain ':'")
	}

	validAccountCount := 0
	for _, acc := range c.Accounts {
		if !acc.IsEnabled() {
			continue
		}
		if acc.Username == "" || acc.Password == "" {
			return fmt.Errorf("account %q must configure username and password", acc.Name)
		}
		if strings.Contains(acc.Username, ":") {
			return fmt.Errorf("account %q username cannot contain ':'", acc.Name)
		}
		for _, bc := range acc.BindClients {
			if _, err := ParsePrefixOrIP(bc); err != nil {
				return fmt.Errorf("account %q invalid bind_clients %q: %w", acc.Name, bc, err)
			}
		}
		validAccountCount++
	}
	if c.Username != "" && c.Password != "" {
		validAccountCount++
	}

	validDeviceCount := 0
	for _, dr := range c.DeviceRules {
		if !dr.IsEnabled() {
			continue
		}
		if _, isMAC, err := ParseClientSelector(dr.Client); err != nil {
			return fmt.Errorf("device_rule %q invalid client %q: %w", dr.Name, dr.Client, err)
		} else if !isMAC && strings.TrimSpace(dr.Client) == "" {
			return fmt.Errorf("device_rule %q client cannot be empty", dr.Name)
		}
		if len(dr.EffectiveProfiles()) == 0 {
			return fmt.Errorf("device_rule %q must assign at least one profile", dr.Name)
		}
		validDeviceCount++
	}

	if validAccountCount == 0 && validDeviceCount == 0 {
		return errors.New("at least one account or device_rule must be configured (fail-closed)")
	}

	for pname, p := range c.Profiles {
		for _, cidr := range p.AllowedCIDRs {
			if _, err := ParsePrefixOrIP(cidr); err != nil {
				return fmt.Errorf("profile %q invalid allowed_cidr %q: %w", pname, cidr, err)
			}
		}
		for _, ps := range p.AllowedPorts {
			if _, _, err := ParsePortRange(ps); err != nil {
				return fmt.Errorf("profile %q invalid allowed_port %q: %w", pname, ps, err)
			}
		}
		for _, pr := range p.AllowedProtos {
			lp := strings.ToLower(strings.TrimSpace(pr))
			if lp != "tcp" && lp != "udp" {
				return fmt.Errorf("profile %q invalid allowed_proto %q", pname, pr)
			}
		}
	}

	if c.GrantEnabled && (c.GrantPort < 1 || c.GrantPort > 65535) {
		return fmt.Errorf("grant_port out of range: %d", c.GrantPort)
	}
	if c.SOCKS5Enabled && (c.SOCKS5Port < 1 || c.SOCKS5Port > 65535) {
		return fmt.Errorf("socks5_port out of range: %d", c.SOCKS5Port)
	}
	if c.HTTPProxyEnabled && (c.HTTPProxyPort < 1 || c.HTTPProxyPort > 65535) {
		return fmt.Errorf("http_proxy_port out of range: %d", c.HTTPProxyPort)
	}
	if c.HTTPProxyEnabled && c.HTTPProxyTLS && (c.HTTPProxyCert == "" || c.HTTPProxyKey == "") {
		return errors.New("http_proxy_cert and http_proxy_key required when http_proxy_tls is enabled")
	}
	if c.GrantTimeoutSec < 1 || c.GrantTimeout5TupleSec < 1 {
		return errors.New("grant timeouts must be >= 1 second")
	}
	return nil
}

// ParseClientSelector parses either a MAC address or an IP/CIDR selector.
// It returns the normalized string, whether it is a MAC address, and any error.
func ParseClientSelector(s string) (string, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false, errors.New("empty client selector")
	}
	if hw, err := net.ParseMAC(s); err == nil {
		return hw.String(), true, nil
	}
	pref, err := ParsePrefixOrIP(s)
	if err != nil {
		return "", false, fmt.Errorf("must be IP, CIDR, or MAC: %w", err)
	}
	if pref.Bits() == pref.Addr().BitLen() {
		return pref.Addr().Unmap().String(), false, nil
	}
	return pref.String(), false, nil
}

// ParsePrefixOrIP parses either a CIDR prefix or a single IP address into a netip.Prefix.
func ParsePrefixOrIP(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ParsePortRange parses "443" or "3478-3481".
func ParsePortRange(s string) (uint16, uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, errors.New("empty port")
	}
	if !strings.Contains(s, "-") {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 || v > 65535 {
			return 0, 0, fmt.Errorf("port out of range: %q", s)
		}
		return uint16(v), uint16(v), nil
	}
	parts := strings.SplitN(s, "-", 2)
	a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
		return 0, 0, fmt.Errorf("invalid port range: %q", s)
	}
	return uint16(a), uint16(b), nil
}

// ProxyDialNetwork returns the Go network family ("tcp4" or "tcp") used by outbound proxy dials.
func (c *Config) ProxyDialNetwork() string {
	if c.IPv6Policy == IPv6ProxyOnly || c.IPv6Policy == IPv6Ignore {
		return "tcp"
	}
	return "tcp4"
}

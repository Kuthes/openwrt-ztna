package policy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
)

const (
	DataplaneGrant     = "grant"
	DataplaneSOCKS5    = "socks5"
	DataplaneHTTPProxy = "http_proxy"

	maxLearnedIPs = 4096
)

var (
	ErrUnauthorized     = errors.New("unauthorized")
	ErrClientNotAllowed = errors.New("client ip not allowed")
)

// LookupFunc resolves a hostname to IPv4 addresses on the AP.
type LookupFunc func(ctx context.Context, host string) ([]string, error)

type portRange struct {
	min uint16
	max uint16
}

// CompiledProfile holds pre-parsed matchers for fast per-request enforcement.
type CompiledProfile struct {
	Name             string
	AllowedDomains   []string
	AllowedCIDRs     []netip.Prefix
	AllowedPorts     []portRange
	AllowedProtos    map[string]bool
	AllowGrant       bool
	AllowSOCKS5      bool
	AllowHTTPProxy   bool
	AllowWildcardAll bool
}

// AccountEntry binds credentials and optional client IP constraints to a CompiledProfile.
type AccountEntry struct {
	Name        string
	Username    string
	Password    string
	ProfileName string
	BindClients []netip.Prefix
	Profile     *CompiledProfile
}

// Engine authenticates accounts and evaluates destination policies across all dataplanes.
type Engine struct {
	cfg      *config.Config
	lookup   LookupFunc
	nowFn    func() time.Time
	accounts []AccountEntry
	profiles map[string]*CompiledProfile

	mu                sync.RWMutex
	ipToDomains       map[string]map[string]time.Time
	onDeviceIP        func(profileName string, ips []string, ttlSec int)
	onBlockedIP       func(ips []string, ttlSec int)
	onDeviceBlockedIP func(setName string, ips []string, ttlSec int)
	deviceProfs       map[string]*CompiledProfile
	deviceBlockSets   map[string][]string
	blockedDoms       []string
	cnameParents      map[string]string
	lastCNAME         string
}

// SetOnDeviceBlockedIP registers a callback invoked when DNS resolution learns an IP
// matching a device rule's per-client blocked web filter domains.
func (e *Engine) SetOnDeviceBlockedIP(fn func(setName string, ips []string, ttlSec int)) {
	e.mu.Lock()
	e.onDeviceBlockedIP = fn
	e.mu.Unlock()
}

// SetOnBlockedIP registers a callback invoked when DNS resolution learns an IP matching
// any domain in cfg.BlockedDomains (from Web Filter Categories).
func (e *Engine) SetOnBlockedIP(fn func(ips []string, ttlSec int)) {
	e.mu.Lock()
	e.onBlockedIP = fn
	e.mu.Unlock()
}

// SetOnDeviceIP registers a callback invoked when DNS resolution learns an IP matching
// a restricted profile referenced by an enabled device_rule.
func (e *Engine) SetOnDeviceIP(fn func(profileName string, ips []string, ttlSec int)) {
	e.mu.Lock()
	e.onDeviceIP = fn
	e.mu.Unlock()
}

// NewEngine compiles built-in presets, custom UCI profiles, and active accounts.
func NewEngine(cfg *config.Config, lookup LookupFunc) (*Engine, error) {
	rawProfiles := BuiltinPresets()
	for name, p := range cfg.Profiles {
		rawProfiles[name] = p
	}

	compiledProfiles := make(map[string]*CompiledProfile, len(rawProfiles))
	for name, p := range rawProfiles {
		cp, err := compileProfile(name, p)
		if err != nil {
			return nil, err
		}
		compiledProfiles[name] = cp
	}

	effAccounts := cfg.EffectiveAccounts()
	entries := make([]AccountEntry, 0, len(effAccounts))
	for _, acc := range effAccounts {
		binds := make([]netip.Prefix, 0, len(acc.BindClients))
		for _, bc := range acc.BindClients {
			pref, err := config.ParsePrefixOrIP(bc)
			if err != nil {
				return nil, err
			}
			binds = append(binds, pref)
		}
		prof, ok := compiledProfiles[acc.Profile]
		if !ok {
			// Fail closed if an account references an undefined profile.
			prof = &CompiledProfile{
				Name:          acc.Profile,
				AllowedProtos: map[string]bool{},
			}
		}
		entries = append(entries, AccountEntry{
			Name:        acc.Name,
			Username:    acc.Username,
			Password:    acc.Password,
			ProfileName: acc.Profile,
			BindClients: binds,
			Profile:     prof,
		})
	}

	devProfs := make(map[string]*CompiledProfile)
	for _, dr := range cfg.DeviceRules {
		if !dr.IsEnabled() {
			continue
		}
		for _, pname := range dr.EffectiveProfiles() {
			if prof, ok := compiledProfiles[pname]; ok && !prof.AllowWildcardAll && len(prof.AllowedDomains) > 0 {
				devProfs[pname] = prof
			}
		}
	}

	blockedDoms := make([]string, 0, len(cfg.BlockedDomains))
	for _, d := range cfg.BlockedDomains {
		nd := normalizeDomain(d)
		if nd != "" {
			blockedDoms = append(blockedDoms, nd)
		}
	}

	deviceBlockSets := make(map[string][]string)
	for _, dr := range cfg.DeviceRules {
		if !dr.IsEnabled() || len(dr.BlockedDomains) == 0 {
			continue
		}
		normClient, _, err := config.ParseClientSelector(dr.Client)
		if err != nil {
			continue
		}
		var b strings.Builder
		b.WriteString("dev_blk_")
		for _, r := range strings.ToLower(strings.TrimSpace(normClient)) {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		doms := make([]string, 0, len(dr.BlockedDomains))
		for _, d := range dr.BlockedDomains {
			nd := normalizeDomain(d)
			if nd != "" {
				doms = append(doms, nd)
			}
		}
		if len(doms) > 0 {
			deviceBlockSets[b.String()] = doms
		}
	}

	return &Engine{
		cfg:             cfg,
		lookup:          lookup,
		nowFn:           time.Now,
		accounts:        entries,
		profiles:        compiledProfiles,
		ipToDomains:     make(map[string]map[string]time.Time),
		deviceProfs:     devProfs,
		deviceBlockSets: deviceBlockSets,
		blockedDoms:     blockedDoms,
		cnameParents:    make(map[string]string),
	}, nil
}

func compileProfile(name string, p config.ProfileConfig) (*CompiledProfile, error) {
	cp := &CompiledProfile{
		Name:             name,
		AllowedDomains:   make([]string, 0, len(p.AllowedDomains)),
		AllowedCIDRs:     make([]netip.Prefix, 0, len(p.AllowedCIDRs)),
		AllowedPorts:     make([]portRange, 0, len(p.AllowedPorts)),
		AllowedProtos:    make(map[string]bool, 2),
		AllowGrant:       p.AllowGrant == nil || *p.AllowGrant,
		AllowSOCKS5:      p.AllowSOCKS5 == nil || *p.AllowSOCKS5,
		AllowHTTPProxy:   p.AllowHTTPProxy == nil || *p.AllowHTTPProxy,
		AllowWildcardAll: p.AllowWildcardAll,
	}

	for _, d := range p.AllowedDomains {
		nd := normalizeDomain(d)
		if nd != "" {
			cp.AllowedDomains = append(cp.AllowedDomains, nd)
		}
	}
	for _, c := range p.AllowedCIDRs {
		pref, err := config.ParsePrefixOrIP(c)
		if err != nil {
			return nil, err
		}
		cp.AllowedCIDRs = append(cp.AllowedCIDRs, pref)
	}
	for _, ps := range p.AllowedPorts {
		minP, maxP, err := config.ParsePortRange(ps)
		if err != nil {
			return nil, err
		}
		cp.AllowedPorts = append(cp.AllowedPorts, portRange{min: minP, max: maxP})
	}
	if len(p.AllowedProtos) == 0 {
		cp.AllowedProtos["tcp"] = true
	} else {
		for _, pr := range p.AllowedProtos {
			lp := strings.ToLower(strings.TrimSpace(pr))
			if lp == "tcp" || lp == "udp" {
				cp.AllowedProtos[lp] = true
			}
		}
	}
	return cp, nil
}

// AuthAccount verifies credentials against configured accounts in constant time and checks bind_clients.
func (e *Engine) AuthAccount(user, pass, clientIP string) (*AccountEntry, error) {
	if user == "" || pass == "" {
		return nil, ErrUnauthorized
	}

	var matched *AccountEntry
	for i := range e.accounts {
		acc := &e.accounts[i]
		uOK := subtle.ConstantTimeCompare([]byte(user), []byte(acc.Username)) == 1
		pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(acc.Password)) == 1
		if uOK && pOK && matched == nil {
			matched = acc
		}
	}
	if matched == nil {
		return nil, ErrUnauthorized
	}

	if len(matched.BindClients) > 0 {
		addr, err := netip.ParseAddr(strings.TrimPrefix(clientIP, "::ffff:"))
		if err != nil {
			return nil, ErrClientNotAllowed
		}
		addr = addr.Unmap()
		allowed := false
		for _, pref := range matched.BindClients {
			if pref.Contains(addr) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, ErrClientNotAllowed
		}
	}
	return matched, nil
}

// RecordDNS records AP-resolved IP -> hostname mappings into the dns_learn cache.
func (e *Engine) RecordDNS(host string, ips []string, ttl time.Duration) {
	if !e.cfg.DNSLearn || len(ips) == 0 {
		return
	}
	nh := normalizeDomain(host)
	if nh == "" || strings.HasPrefix(nh, "*.") {
		return
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	exp := e.nowFn().Add(ttl)

	e.mu.Lock()

	if len(e.ipToDomains) > maxLearnedIPs {
		e.evictExpiredLocked(e.nowFn())
		if len(e.ipToDomains) > maxLearnedIPs {
			e.ipToDomains = make(map[string]map[string]time.Time)
		}
	}

	for _, rawIP := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			continue
		}
		key := addr.Unmap().String()
		doms := e.ipToDomains[key]
		if doms == nil {
			doms = make(map[string]time.Time, 2)
			e.ipToDomains[key] = doms
		}
		doms[nh] = exp
	}

	var matchedProfiles []string
	for pname, prof := range e.deviceProfs {
		if matchAnyDomain(nh, prof.AllowedDomains) {
			matchedProfiles = append(matchedProfiles, pname)
		}
	}
	var matchedBlockSets []string
	for sname, doms := range e.deviceBlockSets {
		if matchAnyDomain(nh, doms) {
			matchedBlockSets = append(matchedBlockSets, sname)
		}
	}
	isBlocked := len(e.blockedDoms) > 0 && matchAnyDomain(nh, e.blockedDoms)
	cb := e.onDeviceIP
	bcb := e.onBlockedIP
	dbcb := e.onDeviceBlockedIP
	e.mu.Unlock()

	if bcb != nil && isBlocked {
		ttlSec := int(ttl.Seconds())
		if ttlSec <= 0 {
			ttlSec = 600
		}
		bcb(ips, ttlSec)
	}
	if dbcb != nil && len(matchedBlockSets) > 0 {
		ttlSec := int(ttl.Seconds())
		if ttlSec <= 0 {
			ttlSec = 600
		}
		for _, sname := range matchedBlockSets {
			dbcb(sname, ips, ttlSec)
		}
	}
	if cb != nil && len(matchedProfiles) > 0 {
		ttlSec := int(ttl.Seconds())
		if ttlSec <= 0 {
			ttlSec = 300
		}
		for _, pname := range matchedProfiles {
			cb(pname, ips, ttlSec)
		}
	}
}

func (e *Engine) evictExpiredLocked(now time.Time) {
	for ip, doms := range e.ipToDomains {
		for d, exp := range doms {
			if !exp.After(now) {
				delete(doms, d)
			}
		}
		if len(doms) == 0 {
			delete(e.ipToDomains, ip)
		}
	}
}

// PreResolveExactDomains warms the dns_learn cache on startup for non-wildcard profile domains.
func (e *Engine) PreResolveExactDomains(ctx context.Context) {
	if !e.cfg.DNSLearn || e.lookup == nil {
		return
	}
	seen := make(map[string]struct{})
	for _, acc := range e.accounts {
		if acc.Profile == nil || acc.Profile.AllowWildcardAll {
			continue
		}
		for _, dom := range acc.Profile.AllowedDomains {
			if strings.HasPrefix(dom, "*.") {
				continue
			}
			if _, ok := seen[dom]; ok {
				continue
			}
			seen[dom] = struct{}{}
			if ips, err := e.lookup(ctx, dom); err == nil && len(ips) > 0 {
				e.RecordDNS(dom, ips, 5*time.Minute)
			}
		}
	}
	for _, prof := range e.deviceProfs {
		for _, dom := range prof.AllowedDomains {
			if strings.HasPrefix(dom, "*.") {
				continue
			}
			if _, ok := seen[dom]; ok {
				continue
			}
			seen[dom] = struct{}{}
			if ips, err := e.lookup(ctx, dom); err == nil && len(ips) > 0 {
				e.RecordDNS(dom, ips, 5*time.Minute)
			}
		}
	}
}

// StartDNSMasqTailer optionally tails a user-configured dnsmasq query log (`reply <dom> is <ip>`).
func (e *Engine) StartDNSMasqTailer(ctx context.Context, path string) {
	if path == "" || !e.cfg.DNSLearn {
		return
	}
	go func() {
		var offset int64
		if st, err := os.Stat(path); err == nil {
			offset = st.Size()
		}
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				f, err := os.Open(path)
				if err != nil {
					continue
				}
				if st, err := f.Stat(); err == nil && st.Size() < offset {
					offset = 0
				}
				_, _ = f.Seek(offset, io.SeekStart)
				scanner := bufio.NewScanner(f)
				for scanner.Scan() {
					e.parseDNSMasqReplyLine(scanner.Text())
				}
				if pos, err := f.Seek(0, io.SeekCurrent); err == nil {
					offset = pos
				}
				_ = f.Close()
			}
		}
	}()
}

func (e *Engine) parseDNSMasqReplyLine(line string) {
	// Typical dnsmasq log-queries lines:
	//   "... reply www.youtube.com is <CNAME>"
	//   "... reply youtube-ui.l.google.com is 142.250.193.78"
	//   "... cached github.com is 20.207.73.82"
	//   "... reply foo.example.com is bar.cdn.net"
	var rest string
	if idx := strings.Index(line, " reply "); idx >= 0 {
		rest = line[idx+len(" reply "):]
	} else if idx := strings.Index(line, " cached "); idx >= 0 {
		rest = line[idx+len(" cached "):]
	} else {
		return
	}
	fields := strings.Fields(rest)
	if len(fields) < 3 || fields[1] != "is" {
		return
	}
	name := normalizeDomain(fields[0])
	target := strings.TrimSpace(fields[2])
	if name == "" || target == "" {
		return
	}

	if target == "<CNAME>" {
		e.mu.Lock()
		e.lastCNAME = name
		e.mu.Unlock()
		return
	}

	if addr, err := netip.ParseAddr(target); err == nil && addr.Is4() {
		ip := addr.String()
		origins := []string{name}

		e.mu.Lock()
		if e.lastCNAME != "" && e.lastCNAME != name {
			if e.cnameParents == nil {
				e.cnameParents = make(map[string]string)
			}
			if len(e.cnameParents) > maxLearnedIPs {
				e.cnameParents = make(map[string]string)
			}
			e.cnameParents[name] = e.lastCNAME
			e.lastCNAME = ""
		}
		cur := name
		for hop := 0; hop < 5; hop++ {
			parent, ok := e.cnameParents[cur]
			if !ok || parent == "" || parent == cur {
				break
			}
			origins = append(origins, parent)
			cur = parent
		}
		e.mu.Unlock()

		for _, orig := range origins {
			e.RecordDNS(orig, []string{ip}, 10*time.Minute)
		}
		return
	}

	// Target is another hostname (explicit CNAME chain)
	nt := normalizeDomain(target)
	if nt != "" && nt != name && !strings.HasPrefix(nt, "<") {
		e.mu.Lock()
		if e.cnameParents == nil {
			e.cnameParents = make(map[string]string)
		}
		if len(e.cnameParents) > maxLearnedIPs {
			e.cnameParents = make(map[string]string)
		}
		e.cnameParents[nt] = name
		e.lastCNAME = ""
		e.mu.Unlock()
	}
}

// Authorize checks whether acc's profile permits the requested dataplane, destination, port, and protocol.
func (e *Engine) Authorize(ctx context.Context, acc *AccountEntry, dataplane, dst, dstHostHint string, port uint16, proto string) (bool, string) {
	if acc == nil || acc.Profile == nil {
		return false, "no profile assigned"
	}
	p := acc.Profile

	switch dataplane {
	case DataplaneGrant:
		if !p.AllowGrant {
			return false, "grant dataplane not allowed"
		}
	case DataplaneSOCKS5:
		if !p.AllowSOCKS5 {
			return false, "socks5 dataplane not allowed"
		}
	case DataplaneHTTPProxy:
		if !p.AllowHTTPProxy {
			return false, "http proxy dataplane not allowed"
		}
	default:
		return false, "unknown dataplane"
	}

	lp := strings.ToLower(strings.TrimSpace(proto))
	if !p.AllowedProtos[lp] {
		return false, "protocol not allowed by profile"
	}

	// Enforce Web Filter Category blocklist before allow rules (even for "full").
	if len(e.blockedDoms) > 0 {
		if dstHostHint != "" && matchAnyDomain(normalizeDomain(dstHostHint), e.blockedDoms) {
			return false, "domain blocked by web filter category"
		}
		dstCheck := normalizeDomain(dst)
		if _, err := netip.ParseAddr(dstCheck); err != nil && matchAnyDomain(dstCheck, e.blockedDoms) {
			return false, "domain blocked by web filter category"
		}
	}

	if len(p.AllowedPorts) > 0 {
		portOK := false
		for _, pr := range p.AllowedPorts {
			if port >= pr.min && port <= pr.max {
				portOK = true
				break
			}
		}
		if !portOK {
			return false, "port not allowed by profile"
		}
	}

	if p.AllowWildcardAll {
		return true, ""
	}

	// Fail-closed if neither domains nor CIDRs are configured.
	if len(p.AllowedDomains) == 0 && len(p.AllowedCIDRs) == 0 {
		return false, "profile has empty allowlist"
	}

	dstTrim := strings.TrimSpace(dst)
	if addr, err := netip.ParseAddr(strings.Trim(dstTrim, "[]")); err == nil {
		addr = addr.Unmap()
		for _, pref := range p.AllowedCIDRs {
			if pref.Contains(addr) {
				return true, ""
			}
		}

		// Layer 2: check AP's trusted dns_learn cache
		if e.cfg.DNSLearn && e.ipMatchesAllowedDomain(addr.String(), p.AllowedDomains) {
			return true, ""
		}

		// Layer 3: AP-verified dst_host hint (must match allowed_domains AND resolve to dst)
		if dstHostHint != "" && e.lookup != nil {
			hint := normalizeDomain(dstHostHint)
			if matchAnyDomain(hint, p.AllowedDomains) {
				ips, err := e.lookup(ctx, hint)
				if err == nil {
					targetStr := addr.String()
					for _, rip := range ips {
						if rip == targetStr {
							e.RecordDNS(hint, ips, 5*time.Minute)
							return true, ""
						}
					}
				}
			}
		}
		return false, "destination ip not allowed by profile"
	}

	normDst := normalizeDomain(dstTrim)
	if normDst == "" {
		return false, "empty destination"
	}
	if matchAnyDomain(normDst, p.AllowedDomains) {
		return true, ""
	}

	// If hostname isn't in allowed_domains, allow only if allowed_cidrs covers all resolved IPs.
	if len(p.AllowedCIDRs) > 0 && e.lookup != nil {
		ips, err := e.lookup(ctx, normDst)
		if err == nil && len(ips) > 0 {
			allMatch := true
			for _, rawIP := range ips {
				addr, err := netip.ParseAddr(rawIP)
				if err != nil {
					allMatch = false
					break
				}
				matched := false
				for _, pref := range p.AllowedCIDRs {
					if pref.Contains(addr.Unmap()) {
						matched = true
						break
					}
				}
				if !matched {
					allMatch = false
					break
				}
			}
			if allMatch {
				return true, ""
			}
		}
	}

	return false, "domain not allowed by profile"
}

func (e *Engine) ipMatchesAllowedDomain(ip string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	now := e.nowFn()
	e.mu.RLock()
	doms := e.ipToDomains[ip]
	if len(doms) == 0 {
		e.mu.RUnlock()
		return false
	}
	for dom, exp := range doms {
		if exp.After(now) && matchAnyDomain(dom, patterns) {
			e.mu.RUnlock()
			return true
		}
	}
	e.mu.RUnlock()
	return false
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.Trim(d, "[]")
	return d
}

func matchAnyDomain(domain string, patterns []string) bool {
	for _, pat := range patterns {
		if MatchDomain(domain, pat) {
			return true
		}
	}
	return false
}

// MatchDomain checks exact or wildcard (`*.domain.tld`) domain matching.
func MatchDomain(domain, pattern string) bool {
	d := normalizeDomain(domain)
	p := normalizeDomain(pattern)
	if d == "" || p == "" || p == "*" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".domain.tld"
		return len(d) > len(suffix) && strings.HasSuffix(d, suffix)
	}
	return d == p
}

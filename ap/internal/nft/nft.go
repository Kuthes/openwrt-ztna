package nft

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/policy"
)

const (
	defaultBatchWindow = 5 * time.Millisecond
	defaultMaxBatch    = 128
)

// Runner executes an nftables script (via `nft -f -` or a test mock).
type Runner interface {
	Exec(script string) error
}

// CLIRunner runs `nft -f -` with the provided script on stdin.
type CLIRunner struct{}

// Exec pipes script to `nft -f -`.
func (CLIRunner) Exec(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("nft: %w (%s)", err, msg)
		}
		return fmt.Errorf("nft: %w", err)
	}
	return nil
}

// Element represents a single allow4 (SPort == 0) or allow5 (SPort > 0) nft set entry.
type Element struct {
	ClientIP   string
	DstIP      string
	Proto      string
	DPort      uint16
	SPort      uint16
	TimeoutSec int
}

// Is5Tuple reports whether this element targets the 5-tuple set.
func (e Element) Is5Tuple() bool {
	return e.SPort > 0
}

func (e Element) key() string {
	return fmt.Sprintf("%s|%d|%s|%s|%d", e.ClientIP, e.SPort, e.DstIP, e.Proto, e.DPort)
}

func (e Element) nftLine(table string) string {
	if e.Is5Tuple() {
		return fmt.Sprintf("add element inet %s allow5 { %s . %d . %s . %s . %d timeout %ds }\n",
			table, e.ClientIP, e.SPort, e.DstIP, e.Proto, e.DPort, e.TimeoutSec)
	}
	return fmt.Sprintf("add element inet %s allow4 { %s . %s . %s . %d timeout %ds }\n",
		table, e.ClientIP, e.DstIP, e.Proto, e.DPort, e.TimeoutSec)
}

type tuple4Key struct {
	clientIP string
	dstIP    string
	proto    string
	dport    uint16
}

type batchItem struct {
	elem Element
	done chan error
}

// Manager owns the table inet <name> lifecycle and micro-batches nft element updates.
type Manager struct {
	cfg         *config.Config
	runner      Runner
	batchWindow time.Duration
	maxBatch    int
	nowFn       func() time.Time

	mu      sync.Mutex
	active4 map[tuple4Key]time.Time

	queue  chan batchItem
	stopCh chan struct{}
	doneCh chan struct{}
	closed bool
}

// NewManager creates a Manager and starts its micro-batching nft writer goroutine.
func NewManager(cfg *config.Config, runner Runner) *Manager {
	if runner == nil {
		runner = CLIRunner{}
	}
	m := &Manager{
		cfg:         cfg,
		runner:      runner,
		batchWindow: defaultBatchWindow,
		maxBatch:    defaultMaxBatch,
		nowFn:       time.Now,
		active4:     make(map[tuple4Key]time.Time),
		queue:       make(chan batchItem, 1024),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
	go m.writerLoop()
	return m
}

// Close flushes pending items and stops the writer goroutine.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.stopCh)
	m.mu.Unlock()
	<-m.doneCh
}

// DeviceBlockSetName returns the sanitized nftables drop set name for a device rule's blocked domains.
func DeviceBlockSetName(client string) string {
	var b strings.Builder
	b.WriteString("dev_blk_")
	for _, r := range strings.ToLower(strings.TrimSpace(client)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// DeviceSetName returns the sanitized nftables set name for a device-rule profile.
func DeviceSetName(profileName string) string {
	var b strings.Builder
	b.WriteString("dev_allow_")
	for _, r := range strings.ToLower(strings.TrimSpace(profileName)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == len("dev_allow_") {
		b.WriteString("default")
	}
	return b.String()
}

func resolveProfileConfig(cfg *config.Config, name string) (config.ProfileConfig, bool) {
	if cfg.Profiles != nil {
		if p, ok := cfg.Profiles[name]; ok {
			return p, true
		}
	}
	builtins := policy.BuiltinPresets()
	p, ok := builtins[name]
	return p, ok
}

func profilePortMatch(p config.ProfileConfig) string {
	if len(p.AllowedPorts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(p.AllowedPorts))
	for _, ps := range p.AllowedPorts {
		a, b, err := config.ParsePortRange(ps)
		if err != nil {
			continue
		}
		if a == b {
			parts = append(parts, fmt.Sprintf("%d", a))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", a, b))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 {
		return fmt.Sprintf("th dport %s", parts[0])
	}
	return fmt.Sprintf("th dport { %s }", strings.Join(parts, ", "))
}

func profileProtoList(p config.ProfileConfig) []string {
	if len(p.AllowedProtos) == 0 {
		return []string{"tcp"}
	}
	out := make([]string, 0, 2)
	seen := make(map[string]bool)
	for _, pr := range p.AllowedProtos {
		lp := strings.ToLower(strings.TrimSpace(pr))
		if (lp == "tcp" || lp == "udp") && !seen[lp] {
			seen[lp] = true
			out = append(out, lp)
		}
	}
	if len(out) == 0 {
		return []string{"tcp"}
	}
	return out
}

// BuildTableScript constructs the atomic `nft -f -` script for table inet <name>.
func BuildTableScript(cfg *config.Config) string {
	var b strings.Builder
	t := cfg.NFTTable
	// Create-if-missing before delete makes `nft -f -` idempotent in one transaction.
	fmt.Fprintf(&b, "table inet %s\n", t)
	fmt.Fprintf(&b, "delete table inet %s\n", t)
	fmt.Fprintf(&b, "table inet %s {\n", t)

	if cfg.TupleMode == config.TupleMode4Tuple || cfg.TupleMode == config.TupleModeBoth {
		b.WriteString("\tset allow4 {\n")
		b.WriteString("\t\ttype ipv4_addr . ipv4_addr . inet_proto . inet_service\n")
		b.WriteString("\t\tflags timeout\n")
		b.WriteString("\t}\n")
	}
	if cfg.TupleMode == config.TupleMode5Tuple || cfg.TupleMode == config.TupleModeBoth {
		b.WriteString("\tset allow5 {\n")
		b.WriteString("\t\ttype ipv4_addr . inet_service . ipv4_addr . inet_proto . inet_service\n")
		b.WriteString("\t\tflags timeout\n")
		b.WriteString("\t}\n")
	}

	if len(cfg.BlockedDomains) > 0 {
		b.WriteString("\tset web_block4 {\n")
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags timeout\n")
		b.WriteString("\t}\n")
	}

	// Declare per-profile dynamic IP sets for restricted device rules.
	devSetProfiles := make(map[string]config.ProfileConfig)
	for _, dr := range cfg.DeviceRules {
		if !dr.IsEnabled() {
			continue
		}
		for _, pname := range dr.EffectiveProfiles() {
			p, ok := resolveProfileConfig(cfg, pname)
			if !ok || p.AllowWildcardAll {
				continue
			}
			devSetProfiles[pname] = p
		}
	}
	for pname, p := range devSetProfiles {
		if len(p.AllowedDomains) == 0 && len(p.AllowedCIDRs) == 0 {
			continue
		}
		setName := DeviceSetName(pname)
		fmt.Fprintf(&b, "\tset %s {\n", setName)
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags timeout\n")
		b.WriteString("\t}\n")
	}

	// Declare per-device blocked-category IP sets.
	for _, dr := range cfg.DeviceRules {
		if !dr.IsEnabled() || len(dr.BlockedDomains) == 0 {
			continue
		}
		normClient, _, err := config.ParseClientSelector(dr.Client)
		if err != nil {
			continue
		}
		setName := DeviceBlockSetName(normClient)
		fmt.Fprintf(&b, "\tset %s {\n", setName)
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags timeout\n")
		b.WriteString("\t}\n")
	}

	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority -10; policy accept;\n")

	if len(cfg.ForwardIfaces) > 0 {
		quoted := make([]string, 0, len(cfg.ForwardIfaces))
		for _, ifn := range cfg.ForwardIfaces {
			ifn = strings.TrimSpace(ifn)
			if ifn != "" {
				quoted = append(quoted, fmt.Sprintf("%q", ifn))
			}
		}
		if len(quoted) > 0 {
			fmt.Fprintf(&b, "\t\tiifname != { %s } accept\n", strings.Join(quoted, ", "))
		}
	}

	if cfg.IPv6Policy == config.IPv6Ignore {
		b.WriteString("\t\tmeta nfproto ipv6 accept\n")
	}

	b.WriteString("\t\ticmp type { destination-unreachable, time-exceeded, echo-request, echo-reply } accept\n")
	if cfg.IPv6Policy != config.IPv6Ignore {
		b.WriteString("\t\ticmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	}

	if cfg.AllowDNS {
		b.WriteString("\t\tudp dport 53 accept\n")
		b.WriteString("\t\ttcp dport 53 accept\n")
	}
	if cfg.AllowNTP {
		b.WriteString("\t\tudp dport 123 accept\n")
	}
	if cfg.AllowLAN {
		b.WriteString("\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept\n")
		b.WriteString("\t\tudp dport { 67, 68, 137, 138, 1900, 5353 } accept\n")
		if cfg.IPv6Policy != config.IPv6Ignore {
			b.WriteString("\t\tip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept\n")
			b.WriteString("\t\tudp dport { 546, 547 } accept\n")
		}
	}

	if cfg.ExtraNFT != "" {
		fmt.Fprintf(&b, "\t\tinclude %q\n", cfg.ExtraNFT)
	}

	switch cfg.IPv6Policy {
	case config.IPv6Reject, config.IPv6ProxyOnly:
		b.WriteString("\t\tmeta nfproto ipv6 counter reject with icmpv6 admin-prohibited\n")
	case config.IPv6Drop:
		b.WriteString("\t\tmeta nfproto ipv6 counter drop\n")
	}

	if cfg.BlockQUIC {
		b.WriteString("\t\tudp dport { 80, 443 } reject\n")
	}
	if cfg.BlockDoT {
		b.WriteString("\t\ttcp dport 853 reject\n")
		b.WriteString("\t\tudp dport 853 reject\n")
	}

	if len(cfg.BlockedDomains) > 0 {
		if cfg.LogDrops {
			b.WriteString("\t\tip daddr @web_block4 limit rate 10/second log prefix \"appgate-block-web \" counter drop\n")
		} else {
			b.WriteString("\t\tip daddr @web_block4 counter drop\n")
		}
	}

	// Zero-extension, zero-proxy device rules (MAC / IP / CIDR -> one or more profiles).
	for _, dr := range cfg.DeviceRules {
		if !dr.IsEnabled() {
			continue
		}
		normClient, isMAC, err := config.ParseClientSelector(dr.Client)
		if err != nil {
			continue
		}
		srcExpr := fmt.Sprintf("ip saddr %s", normClient)
		if isMAC {
			srcExpr = fmt.Sprintf("ether saddr %s", normClient)
		}
		if len(dr.BlockedDomains) > 0 {
			if cfg.LogDrops {
				fmt.Fprintf(&b, "\t\t%s ip daddr @%s limit rate 10/second log prefix \"appgate-block-dev \" counter drop\n", srcExpr, DeviceBlockSetName(normClient))
			} else {
				fmt.Fprintf(&b, "\t\t%s ip daddr @%s counter drop\n", srcExpr, DeviceBlockSetName(normClient))
			}
		}
		for _, pname := range dr.EffectiveProfiles() {
			p, ok := resolveProfileConfig(cfg, pname)
			if !ok {
				// Fail closed for unknown profiles.
				continue
			}
			allowLog := ""
			if cfg.LogDrops {
				allowLog = fmt.Sprintf("ct state new limit rate 10/second log prefix \"appgate-allow-%s \" ", DeviceSetName(pname))
			}
			if p.AllowWildcardAll {
				if cfg.LogDrops {
					fmt.Fprintf(&b, "\t\t%s %s\n", srcExpr, strings.TrimSpace(allowLog)+"counter accept")
				} else {
					fmt.Fprintf(&b, "\t\t%s accept\n", srcExpr)
				}
				continue
			}
			portExpr := profilePortMatch(p)
			protos := profileProtoList(p)
			protoExpr := fmt.Sprintf("meta l4proto %s", protos[0])
			if len(protos) > 1 {
				protoExpr = fmt.Sprintf("meta l4proto { %s }", strings.Join(protos, ", "))
			}
			if len(p.AllowedCIDRs) > 0 {
				cidrs := strings.Join(p.AllowedCIDRs, ", ")
				if portExpr != "" {
					if cfg.LogDrops {
						fmt.Fprintf(&b, "\t\t%s %s %s ip daddr { %s } %saccept\n", srcExpr, protoExpr, portExpr, cidrs, allowLog)
					} else {
						fmt.Fprintf(&b, "\t\t%s %s %s ip daddr { %s } accept\n", srcExpr, protoExpr, portExpr, cidrs)
					}
				} else {
					if cfg.LogDrops {
						fmt.Fprintf(&b, "\t\t%s %s ip daddr { %s } %saccept\n", srcExpr, protoExpr, cidrs, allowLog)
					} else {
						fmt.Fprintf(&b, "\t\t%s %s ip daddr { %s } accept\n", srcExpr, protoExpr, cidrs)
					}
				}
			}
			if len(p.AllowedDomains) > 0 {
				setName := DeviceSetName(pname)
				if portExpr != "" {
					if cfg.LogDrops {
						fmt.Fprintf(&b, "\t\t%s %s %s ip daddr @%s %saccept\n", srcExpr, protoExpr, portExpr, setName, allowLog)
					} else {
						fmt.Fprintf(&b, "\t\t%s %s %s ip daddr @%s accept\n", srcExpr, protoExpr, portExpr, setName)
					}
				} else {
					if cfg.LogDrops {
						fmt.Fprintf(&b, "\t\t%s %s ip daddr @%s %saccept\n", srcExpr, protoExpr, setName, allowLog)
					} else {
						fmt.Fprintf(&b, "\t\t%s %s ip daddr @%s accept\n", srcExpr, protoExpr, setName)
					}
				}
			}
		}
	}

	if cfg.TupleMode == config.TupleMode4Tuple || cfg.TupleMode == config.TupleModeBoth {
		b.WriteString("\t\tip saddr . ip daddr . meta l4proto . th dport @allow4 accept\n")
	}
	if cfg.TupleMode == config.TupleMode5Tuple || cfg.TupleMode == config.TupleModeBoth {
		b.WriteString("\t\tip saddr . th sport . ip daddr . meta l4proto . th dport @allow5 accept\n")
	}

	b.WriteString("\t\tct state established,related accept\n")
	if cfg.LogDrops {
		b.WriteString("\t\tlimit rate 5/second log prefix \"appgate-drop \"\n")
	}
	b.WriteString("\t\tcounter drop\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// ApplyTable creates or replaces table inet <name> atomically.
func (m *Manager) ApplyTable() error {
	if m.cfg.ExtraNFT != "" {
		if _, err := os.Stat(m.cfg.ExtraNFT); os.IsNotExist(err) {
			// Ensure include target exists when running standalone.
			_ = os.WriteFile(m.cfg.ExtraNFT, []byte("# AppGate extra allow rules\n"), 0644)
		}
	}
	m.mu.Lock()
	m.active4 = make(map[tuple4Key]time.Time)
	m.mu.Unlock()
	return m.runner.Exec(BuildTableScript(m.cfg))
}

// AddNamedBlockedIPs inserts IPv4 addresses into a named per-device block set.
func (m *Manager) AddNamedBlockedIPs(setName string, ips []string, ttlSec int) error {
	if len(ips) == 0 || setName == "" {
		return nil
	}
	if ttlSec <= 0 {
		ttlSec = 600
	}
	var sb strings.Builder
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || strings.Contains(ip, ":") {
			continue
		}
		fmt.Fprintf(&sb, "add element inet %s %s { %s timeout %ds }\n", m.cfg.NFTTable, setName, ip, ttlSec)
	}
	if sb.Len() == 0 {
		return nil
	}
	return m.runner.Exec(sb.String())
}

// AddBlockedIPs inserts IPv4 addresses matching blocked web filter categories into web_block4.
func (m *Manager) AddBlockedIPs(ips []string, ttlSec int) error {
	if len(ips) == 0 || len(m.cfg.BlockedDomains) == 0 {
		return nil
	}
	if ttlSec <= 0 {
		ttlSec = 600
	}
	var sb strings.Builder
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || strings.Contains(ip, ":") {
			continue
		}
		fmt.Fprintf(&sb, "add element inet %s web_block4 { %s timeout %ds }\n", m.cfg.NFTTable, ip, ttlSec)
	}
	if sb.Len() == 0 {
		return nil
	}
	return m.runner.Exec(sb.String())
}

// AddDeviceIPs inserts dynamically learned IPv4 addresses into a device-rule profile set.
func (m *Manager) AddDeviceIPs(profileName string, ips []string, ttlSec int) error {
	if len(ips) == 0 {
		return nil
	}
	if ttlSec <= 0 {
		ttlSec = 300
	}
	setName := DeviceSetName(profileName)
	var sb strings.Builder
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || strings.Contains(ip, ":") {
			continue
		}
		fmt.Fprintf(&sb, "add element inet %s %s { %s timeout %ds }\n", m.cfg.NFTTable, setName, ip, ttlSec)
	}
	if sb.Len() == 0 {
		return nil
	}
	return m.runner.Exec(sb.String())
}

// RemoveTable deletes table inet <name> if present.
func (m *Manager) RemoveTable() error {
	script := fmt.Sprintf("table inet %s\ndelete table inet %s\n", m.cfg.NFTTable, m.cfg.NFTTable)
	return m.runner.Exec(script)
}

// AddElements installs a slice of elements via the micro-batching writer and returns
// the count of elements that succeeded (newly installed or active in the 4-tuple cache)
// and the effective remaining TTL (seconds) for the first/common grant.
func (m *Manager) AddElements(ctx context.Context, elems []Element) (int, int, error) {
	if len(elems) == 0 {
		return 0, 0, nil
	}

	now := m.nowFn()
	var toQueue []Element
	var cachedCount int
	minTTL := elems[0].TimeoutSec

	m.mu.Lock()
	closed := m.closed
	for _, el := range elems {
		if !el.Is5Tuple() {
			k := tuple4Key{el.ClientIP, el.DstIP, el.Proto, el.DPort}
			if exp, ok := m.active4[k]; ok && exp.After(now.Add(2*time.Second)) {
				cachedCount++
				rem := int(exp.Sub(now).Seconds())
				if rem < minTTL {
					minTTL = rem
				}
				continue
			}
		}
		if el.TimeoutSec < minTTL {
			minTTL = el.TimeoutSec
		}
		toQueue = append(toQueue, el)
	}
	m.mu.Unlock()

	if closed && len(toQueue) > 0 {
		return cachedCount, minTTL, fmt.Errorf("nft manager closed")
	}

	if len(toQueue) == 0 {
		return cachedCount, minTTL, nil
	}

	chans := make([]chan error, len(toQueue))
	for i, el := range toQueue {
		ch := make(chan error, 1)
		chans[i] = ch
		select {
		case m.queue <- batchItem{elem: el, done: ch}:
		case <-ctx.Done():
			return cachedCount, minTTL, ctx.Err()
		case <-m.stopCh:
			return cachedCount, minTTL, fmt.Errorf("nft manager stopped")
		}
	}

	added := 0
	var firstErr error
	nowAfter := m.nowFn()
	for i, ch := range chans {
		select {
		case err := <-ch:
			if err == nil {
				added++
				el := toQueue[i]
				if !el.Is5Tuple() {
					m.mu.Lock()
					m.active4[tuple4Key{el.ClientIP, el.DstIP, el.Proto, el.DPort}] = nowAfter.Add(time.Duration(el.TimeoutSec) * time.Second)
					m.mu.Unlock()
				}
			} else if firstErr == nil {
				firstErr = err
			}
		case <-ctx.Done():
			return cachedCount + added, minTTL, ctx.Err()
		}
	}

	total := cachedCount + added
	if total == 0 && firstErr != nil {
		return 0, 0, firstErr
	}
	return total, minTTL, nil
}

func (m *Manager) writerLoop() {
	defer close(m.doneCh)
	for {
		var first batchItem
		select {
		case first = <-m.queue:
		case <-m.stopCh:
			m.drainAndFlush()
			return
		}

		batch := make([]batchItem, 1, m.maxBatch)
		batch[0] = first
		timer := time.NewTimer(m.batchWindow)

	collect:
		for len(batch) < m.maxBatch {
			select {
			case item := <-m.queue:
				batch = append(batch, item)
			case <-timer.C:
				break collect
			case <-m.stopCh:
				break collect
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}

		m.flushBatch(batch)
	}
}

func (m *Manager) drainAndFlush() {
	var batch []batchItem
	for {
		select {
		case item := <-m.queue:
			batch = append(batch, item)
			if len(batch) >= m.maxBatch {
				m.flushBatch(batch)
				batch = nil
			}
		default:
			if len(batch) > 0 {
				m.flushBatch(batch)
			}
			return
		}
	}
}

func (m *Manager) flushBatch(batch []batchItem) {
	if len(batch) == 0 {
		return
	}

	// Deduplicate identical elements within the same batch.
	seen := make(map[string]struct{}, len(batch))
	var sb strings.Builder
	for _, item := range batch {
		k := item.elem.key()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		sb.WriteString(item.elem.nftLine(m.cfg.NFTTable))
	}

	if err := m.runner.Exec(sb.String()); err == nil {
		for _, item := range batch {
			item.done <- nil
		}
		return
	}

	// Partial fallback: isolate any failing/conflicting element per item.
	for _, item := range batch {
		err := m.runner.Exec(item.elem.nftLine(m.cfg.NFTTable))
		item.done <- err
	}
}

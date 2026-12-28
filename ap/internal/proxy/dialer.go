package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
)

// ErrTargetBlocked is returned when a proxy destination is blocked by policy (SSRF / IPv6 disabled).
var ErrTargetBlocked = errors.New("destination blocked by policy")

// SafeDialer resolves targets on the AP and enforces SSRF / IPv6 egress policies.
type SafeDialer struct {
	cfg       *config.Config
	dialer    net.Dialer
	resolver  *net.Resolver
	localIPs  map[string]struct{}
	onResolve func(host string, ips []string, ttl time.Duration)
}

// SetOnResolve registers a callback invoked when a hostname resolves via the proxy dialer.
func (d *SafeDialer) SetOnResolve(fn func(host string, ips []string, ttl time.Duration)) {
	d.onResolve = fn
}

// NewSafeDialer constructs a dialer configured from cfg.
func NewSafeDialer(cfg *config.Config) *SafeDialer {
	localIPs := make(map[string]struct{})
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				localIPs[ipnet.IP.String()] = struct{}{}
			}
		}
	}
	return &SafeDialer{
		cfg:      cfg,
		dialer:   net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		resolver: &net.Resolver{},
		localIPs: localIPs,
	}
}

func (d *SafeDialer) isIPAllowed(ip net.IP) bool {
	if d.cfg.ProxyDialNetwork() == "tcp4" && ip.To4() == nil {
		return false
	}
	if d.cfg.ProxyAllowPrivate {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsPrivate() {
		return false
	}
	if _, own := d.localIPs[ip.String()]; own {
		return false
	}
	return true
}

// DialContext resolves host (if not an IP literal), validates policy, and connects.
func (d *SafeDialer) DialContext(ctx context.Context, host string, port uint16) (net.Conn, net.IP, error) {
	if port == 0 {
		return nil, nil, fmt.Errorf("invalid port 0")
	}

	var candidates []net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		if !d.isIPAllowed(parsed) {
			return nil, nil, fmt.Errorf("%w: %s", ErrTargetBlocked, host)
		}
		candidates = []net.IP{parsed}
	} else {
		lookupNet := "ip4"
		if d.cfg.ProxyDialNetwork() == "tcp" {
			lookupNet = "ip"
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, err := d.resolver.LookupIP(rctx, lookupNet, host)
		cancel()
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = errors.New("no addresses")
			}
			return nil, nil, err
		}
		ipStrs := make([]string, 0, len(ips))
		for _, ip := range ips {
			if d.isIPAllowed(ip) {
				candidates = append(candidates, ip)
			}
			ipStrs = append(ipStrs, ip.String())
		}
		if d.onResolve != nil && len(ipStrs) > 0 {
			d.onResolve(host, ipStrs, 5*time.Minute)
		}
		if len(candidates) == 0 {
			return nil, nil, fmt.Errorf("%w: %s", ErrTargetBlocked, host)
		}
	}

	portStr := strconv.Itoa(int(port))
	var lastErr error
	for _, ip := range candidates {
		addr := net.JoinHostPort(ip.String(), portStr)
		conn, err := d.dialer.DialContext(ctx, d.cfg.ProxyDialNetwork(), addr)
		if err == nil {
			return conn, ip, nil
		}
		lastErr = err
	}
	return nil, nil, lastErr
}

// Relay copies bytes bidirectionally between a and b, propagating half-close (CloseWrite).
func Relay(a, b net.Conn) {
	RelayWithUsage(a, b, "", "")
}

// RelayWithUsage copies bytes bidirectionally between client and upstream while recording usage.
func RelayWithUsage(client, upstream net.Conn, clientAddr, targetHost string) {
	var wg sync.WaitGroup
	var txBytes, rxBytes int64
	wg.Add(2)

	copyHalf := func(dst, src net.Conn, out *int64) {
		defer wg.Done()
		n, _ := io.Copy(dst, src)
		*out = n
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyHalf(upstream, client, &txBytes)
	go copyHalf(client, upstream, &rxBytes)
	wg.Wait()

	if clientAddr != "" && (rxBytes > 0 || txBytes > 0) {
		DefaultUsageTracker.Record(clientAddr, targetHost, uint64(rxBytes), uint64(txBytes))
	}
}

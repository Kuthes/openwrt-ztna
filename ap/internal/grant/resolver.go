package grant

import (
	"context"
	"net"
	"sync"
	"time"
)

// LookupFunc resolves a hostname to IPv4 addresses.
type LookupFunc func(ctx context.Context, host string) ([]string, error)

type dnsCacheEntry struct {
	ips     []string
	expires time.Time
}

type inflightLookup struct {
	done chan struct{}
	ips  []string
	err  error
}

// Resolver caches IPv4 DNS answers for a short TTL and deduplicates concurrent lookups.
type Resolver struct {
	ttl       time.Duration
	lookup    LookupFunc
	nowFn     func() time.Time
	onResolve func(host string, ips []string, ttl time.Duration)

	mu       sync.Mutex
	cache    map[string]dnsCacheEntry
	inflight map[string]*inflightLookup
}

// SetOnResolve registers a callback invoked when a hostname resolves successfully.
func (r *Resolver) SetOnResolve(fn func(host string, ips []string, ttl time.Duration)) {
	r.mu.Lock()
	r.onResolve = fn
	r.mu.Unlock()
}

// NewResolver creates a cached IPv4 resolver.
func NewResolver(ttl time.Duration, lookup LookupFunc) *Resolver {
	if lookup == nil {
		nr := &net.Resolver{}
		lookup = func(ctx context.Context, host string) ([]string, error) {
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			addrs, err := nr.LookupIP(cctx, "ip4", host)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(addrs))
			seen := make(map[string]struct{}, len(addrs))
			for _, ip := range addrs {
				v4 := ip.To4()
				if v4 == nil {
					continue
				}
				s := v4.String()
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					out = append(out, s)
				}
			}
			return out, nil
		}
	}
	return &Resolver{
		ttl:      ttl,
		lookup:   lookup,
		nowFn:    time.Now,
		cache:    make(map[string]dnsCacheEntry),
		inflight: make(map[string]*inflightLookup),
	}
}

// LookupIPv4 returns deduplicated IPv4 strings for host.
func (r *Resolver) LookupIPv4(ctx context.Context, host string) ([]string, error) {
	now := r.nowFn()
	r.mu.Lock()
	if ent, ok := r.cache[host]; ok && ent.expires.After(now) {
		ips := append([]string(nil), ent.ips...)
		r.mu.Unlock()
		return ips, nil
	}
	if call, ok := r.inflight[host]; ok {
		r.mu.Unlock()
		select {
		case <-call.done:
			return append([]string(nil), call.ips...), call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &inflightLookup{done: make(chan struct{})}
	r.inflight[host] = call
	r.mu.Unlock()

	ips, err := r.lookup(ctx, host)

	r.mu.Lock()
	call.ips = ips
	call.err = err
	close(call.done)
	delete(r.inflight, host)
	if err == nil && len(ips) > 0 {
		r.cache[host] = dnsCacheEntry{
			ips:     append([]string(nil), ips...),
			expires: r.nowFn().Add(r.ttl),
		}
	}
	cb := r.onResolve
	r.mu.Unlock()

	if err == nil && len(ips) > 0 && cb != nil {
		cb(host, ips, 5*time.Minute)
	}

	return append([]string(nil), ips...), err
}

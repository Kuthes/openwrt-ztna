package grant

import (
	"sync"
	"time"
)

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter implements a per-client-IP token bucket with lazy stale-entry cleanup.
type RateLimiter struct {
	rate  float64
	burst float64
	nowFn func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
	lastGC  time.Time
}

// NewRateLimiter creates a per-IP token bucket rate limiter.
func NewRateLimiter(rate float64, burst int) *RateLimiter {
	now := time.Now()
	return &RateLimiter{
		rate:    rate,
		burst:   float64(burst),
		nowFn:   time.Now,
		buckets: make(map[string]*bucket),
		lastGC:  now,
	}
}

// Allow consumes tokens for clientIP if available, returning false on limit exceeded.
func (rl *RateLimiter) Allow(clientIP string, cost int) bool {
	if cost <= 0 {
		cost = 1
	}
	now := rl.nowFn()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastGC) > 5*time.Minute {
		for k, b := range rl.buckets {
			if now.Sub(b.lastSeen) > 10*time.Minute {
				delete(rl.buckets, k)
			}
		}
		rl.lastGC = now
	}

	b, ok := rl.buckets[clientIP]
	if !ok {
		b = &bucket{tokens: rl.burst, lastSeen: now}
		rl.buckets[clientIP] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * rl.rate
			if b.tokens > rl.burst {
				b.tokens = rl.burst
			}
		}
		b.lastSeen = now
	}

	if b.tokens < float64(cost) {
		return false
	}
	b.tokens -= float64(cost)
	return true
}

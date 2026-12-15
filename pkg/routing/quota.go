package routing

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// QuotaHook approves or rejects resource usage for a flow.
type QuotaHook interface {
	Allow(ctx context.Context, flowType FlowType, peerID string, bytes int64) error
}

// QuotaFunc adapts a function to QuotaHook.
type QuotaFunc func(ctx context.Context, flowType FlowType, peerID string, bytes int64) error

// Allow implements QuotaHook.
func (f QuotaFunc) Allow(ctx context.Context, flowType FlowType, peerID string, bytes int64) error {
	return f(ctx, flowType, peerID, bytes)
}

// ErrQuotaExceeded is returned when a peer exceeds its byte/token budget.
var ErrQuotaExceeded = errors.New("routing: quota exceeded")

// DefaultRateLimiter is an in-memory per-peer token bucket byte limiter.
type DefaultRateLimiter struct {
	mu      sync.Mutex
	rate    float64 // bytes per second
	burst   float64
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewDefaultRateLimiter creates a token bucket limiter allowing rate bytes/s
// with burst capacity bytes per peer.
func NewDefaultRateLimiter(rate, burst float64) *DefaultRateLimiter {
	if rate <= 0 {
		rate = 1 << 20
	}
	if burst <= 0 {
		burst = rate * 2
	}
	return &DefaultRateLimiter{
		rate:    rate,
		burst:   burst,
		buckets: make(map[string]*bucket),
		now:     time.Now,
	}
}

// Allow consumes bytes from the peer bucket or returns ErrQuotaExceeded.
func (l *DefaultRateLimiter) Allow(ctx context.Context, flowType FlowType, peerID string, bytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bytes < 0 {
		return fmt.Errorf("routing: negative quota request %d", bytes)
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[peerID]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[peerID] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.last = now
	need := float64(bytes)
	if need > b.tokens {
		return fmt.Errorf("%w: peer=%s flow=%s need=%.0f available=%.0f", ErrQuotaExceeded, peerID, flowType, need, b.tokens)
	}
	b.tokens -= need
	return nil
}

// Refund returns tokens (for example after a failed transfer).
func (l *DefaultRateLimiter) Refund(peerID string, bytes int64) {
	if bytes <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.buckets[peerID]; b != nil {
		b.tokens += float64(bytes)
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
}

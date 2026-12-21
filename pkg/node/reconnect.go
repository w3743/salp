package node

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// ReconnectState describes the current connectivity recovery phase shown to the user.
type ReconnectState string

const (
	ReconnectIdle          ReconnectState = "idle"
	ReconnectConnecting    ReconnectState = "connecting"
	ReconnectConnected     ReconnectState = "connected"
	ReconnectWaiting       ReconnectState = "waiting"
	ReconnectRediscovering ReconnectState = "rediscovering"
	ReconnectFailed        ReconnectState = "failed"
)

const (
	defaultReconnectInitial = time.Second
	defaultReconnectMax     = 30 * time.Second
)

// ErrReconnectIdentityMismatch is returned when rediscovery yields a candidate
// whose authenticated peer identity does not match the trusted peer ID.
var ErrReconnectIdentityMismatch = errors.New("reconnect: discovered peer identity does not match trusted peer")

// ErrReconnectAlreadyRunning is returned when a reconnect attempt is triggered
// while another round is already executing.
var ErrReconnectAlreadyRunning = errors.New("reconnect: attempt already in progress")

// ReconnectCandidate is a candidate endpoint returned by LAN rediscovery.
type ReconnectCandidate struct {
	PeerID string
	Addr   string
}

// ReconnectCoordinator manages single-flight reconnection with bounded
// exponential backoff. It always tries the last authenticated address before
// triggering rediscovery and never rebinds to a different peer identity by name.
type ReconnectCoordinator struct {
	mu            sync.Mutex
	trustedPeerID string
	lastGoodAddr  string
	initialDelay  time.Duration
	maxDelay      time.Duration
	currentDelay  time.Duration
	state         ReconnectState
	inFlight      bool
	lastErr       string
}

// NewReconnectCoordinator creates a coordinator pinned to trustedPeerID.
func NewReconnectCoordinator(trustedPeerID, lastGoodAddr string) *ReconnectCoordinator {
	return &ReconnectCoordinator{
		trustedPeerID: strings.TrimSpace(trustedPeerID),
		lastGoodAddr:  strings.TrimSpace(lastGoodAddr),
		initialDelay:  defaultReconnectInitial,
		maxDelay:      defaultReconnectMax,
		currentDelay:  defaultReconnectInitial,
		state:         ReconnectIdle,
	}
}

// State returns the current state, last known good address, backoff delay, and last error.
func (c *ReconnectCoordinator) State() (ReconnectState, string, time.Duration, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state, c.lastGoodAddr, c.currentDelay, c.lastErr
}

// Attempt runs one single-flight reconnect cycle:
//  1. Probe lastGoodAddr with authenticated probeFn(ctx, addr, trustedPeerID).
//  2. If that fails and rediscoverFn is provided, rediscover once, reject any
//     candidate whose PeerID differs from trustedPeerID, and probe the new address.
//  3. On success, update lastGoodAddr and reset backoff; on failure, advance
//     exponential backoff up to maxDelay.
func (c *ReconnectCoordinator) Attempt(
	ctx context.Context,
	probeFn func(ctx context.Context, addr, expectedPeerID string) error,
	rediscoverFn func(ctx context.Context) (ReconnectCandidate, error),
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if probeFn == nil {
		return "", errors.New("reconnect: probe function required")
	}

	c.mu.Lock()
	if c.inFlight {
		c.mu.Unlock()
		return "", ErrReconnectAlreadyRunning
	}
	c.inFlight = true
	c.state = ReconnectConnecting
	peerID := c.trustedPeerID
	lastAddr := c.lastGoodAddr
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.inFlight = false
		c.mu.Unlock()
	}()

	var lastErr error
	if lastAddr != "" {
		if err := probeFn(ctx, lastAddr, peerID); err == nil {
			c.recordSuccess(lastAddr)
			return lastAddr, nil
		} else {
			lastErr = err
		}
	}
	if err := ctx.Err(); err != nil {
		c.recordFailure(ReconnectWaiting, err)
		return "", err
	}

	if rediscoverFn != nil {
		c.setState(ReconnectRediscovering)
		cand, err := rediscoverFn(ctx)
		if err != nil {
			lastErr = err
		} else {
			candID := strings.TrimSpace(cand.PeerID)
			candAddr := strings.TrimSpace(cand.Addr)
			if peerID != "" && candID != peerID {
				lastErr = ErrReconnectIdentityMismatch
				c.recordFailure(ReconnectFailed, lastErr)
				return "", lastErr
			}
			if candAddr == "" {
				lastErr = errors.New("reconnect: empty rediscovered address")
			} else if err := probeFn(ctx, candAddr, peerID); err == nil {
				c.recordSuccess(candAddr)
				return candAddr, nil
			} else {
				lastErr = err
			}
		}
	}

	if lastErr == nil {
		lastErr = errors.New("reconnect: no candidate address available")
	}
	c.recordFailure(ReconnectWaiting, lastErr)
	return "", lastErr
}

// NextBackoff returns the current bounded backoff delay and advances it for the
// next failure (capped at maxDelay).
func (c *ReconnectCoordinator) NextBackoff() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.currentDelay
	next := d * 2
	if next > c.maxDelay || next <= 0 {
		next = c.maxDelay
	}
	c.currentDelay = next
	return d
}

func (c *ReconnectCoordinator) setState(st ReconnectState) {
	c.mu.Lock()
	c.state = st
	c.mu.Unlock()
}

func (c *ReconnectCoordinator) recordSuccess(addr string) {
	c.mu.Lock()
	c.lastGoodAddr = addr
	c.currentDelay = c.initialDelay
	c.state = ReconnectConnected
	c.lastErr = ""
	c.mu.Unlock()
}

func (c *ReconnectCoordinator) recordFailure(st ReconnectState, err error) {
	c.mu.Lock()
	c.state = st
	if err != nil {
		c.lastErr = err.Error()
	}
	next := c.currentDelay * 2
	if next > c.maxDelay || next <= 0 {
		next = c.maxDelay
	}
	c.currentDelay = next
	c.mu.Unlock()
}

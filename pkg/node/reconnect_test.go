package node

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestReconnectCoordinatorHappyPathAndRediscovery(t *testing.T) {
	c := NewReconnectCoordinator("peer-A", "192.168.1.10:11010")

	// Last-known address works: rediscovery must not run.
	rediscoverCalled := false
	addr, err := c.Attempt(context.Background(),
		func(_ context.Context, a, id string) error {
			if a != "192.168.1.10:11010" || id != "peer-A" {
				t.Fatalf("unexpected probe target: %s (%s)", a, id)
			}
			return nil
		},
		func(context.Context) (ReconnectCandidate, error) {
			rediscoverCalled = true
			return ReconnectCandidate{}, nil
		},
	)
	if err != nil || addr != "192.168.1.10:11010" || rediscoverCalled {
		t.Fatalf("expected direct reconnect, addr=%s rediscover=%v err=%v", addr, rediscoverCalled, err)
	}
	st, lastAddr, delay, lastErr := c.State()
	if st != ReconnectConnected || lastAddr != "192.168.1.10:11010" || delay != defaultReconnectInitial || lastErr != "" {
		t.Fatalf("unexpected state after success: st=%s addr=%s delay=%v err=%q", st, lastAddr, delay, lastErr)
	}

	// Old address fails -> rediscover yields new port for same peer ID -> succeeds and updates lastGoodAddr.
	addr, err = c.Attempt(context.Background(),
		func(_ context.Context, a, id string) error {
			if a == "192.168.1.10:11010" {
				return errors.New("connection refused")
			}
			if a == "192.168.1.10:11011" && id == "peer-A" {
				return nil
			}
			return errors.New("unexpected")
		},
		func(context.Context) (ReconnectCandidate, error) {
			return ReconnectCandidate{PeerID: "peer-A", Addr: "192.168.1.10:11011"}, nil
		},
	)
	if err != nil || addr != "192.168.1.10:11011" {
		t.Fatalf("expected rediscovered reconnect to 11011, got addr=%s err=%v", addr, err)
	}
	st, lastAddr, _, _ = c.State()
	if st != ReconnectConnected || lastAddr != "192.168.1.10:11011" {
		t.Fatalf("expected lastGoodAddr updated to 11011, st=%s addr=%s", st, lastAddr)
	}
}

func TestReconnectCoordinatorRejectsImpostorAndSingleFlight(t *testing.T) {
	c := NewReconnectCoordinator("peer-A", "192.168.1.10:11010")

	// Spoofed identity reusing same address/label must be rejected.
	probeCalls := 0
	_, err := c.Attempt(context.Background(),
		func(_ context.Context, a, _ string) error {
			probeCalls++
			return errors.New("auth failed")
		},
		func(context.Context) (ReconnectCandidate, error) {
			return ReconnectCandidate{PeerID: "impostor-X", Addr: "192.168.1.10:11010"}, nil
		},
	)
	if !errors.Is(err, ErrReconnectIdentityMismatch) {
		t.Fatalf("expected ErrReconnectIdentityMismatch, got %v", err)
	}
	if probeCalls != 1 {
		t.Fatalf("impostor endpoint must not be probed, probeCalls=%d", probeCalls)
	}
	st, _, _, _ := c.State()
	if st != ReconnectFailed {
		t.Fatalf("expected state ReconnectFailed, got %s", st)
	}

	// Single-flight guard prevents concurrent reconnect rounds.
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = c.Attempt(context.Background(), func(_ context.Context, _, _ string) error {
			close(started)
			<-release
			return nil
		}, nil)
	}()
	<-started
	if _, err := c.Attempt(context.Background(), func(context.Context, string, string) error { return nil }, nil); !errors.Is(err, ErrReconnectAlreadyRunning) {
		t.Fatalf("expected ErrReconnectAlreadyRunning, got %v", err)
	}
	close(release)
	wg.Wait()
}

func TestReconnectCoordinatorBackoffCapAndCancel(t *testing.T) {
	c := NewReconnectCoordinator("peer-A", "192.168.1.10:11010")
	var last time.Duration
	for i := 0; i < 8; i++ {
		last = c.NextBackoff()
		if last > defaultReconnectMax {
			t.Fatalf("backoff exceeded cap: %v > %v", last, defaultReconnectMax)
		}
	}
	if last != defaultReconnectMax {
		t.Fatalf("expected backoff capped at %v, got %v", defaultReconnectMax, last)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Attempt(ctx, func(context.Context, string, string) error { return nil }, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

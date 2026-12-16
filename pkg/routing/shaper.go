package routing

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"
)

const (
	defaultRelayRatio          = 0.30
	defaultMeasuredUploadBps   = 4 * 1024 * 1024 // 4 MiB/s (~32 Mbps home upload baseline)
	keepaliveRelayFloorBps     = 16 * 1024       // 16 KiB/s keepalive floor when local user is active
	foregroundActiveWindow     = 200 * time.Millisecond
	foregroundBusyThresholdRat = 0.12 // foreground activity above 12% of uplink
	relayStepInterval          = 200 * time.Millisecond
	relaySteps                 = 8
)

// ShaperSnapshot reports live upload contribution and foreground yield metrics.
type ShaperSnapshot struct {
	MeasuredUploadBps   uint64  `json:"measured_upload_bps"`
	MaxRelayRatio       float64 `json:"max_relay_ratio"`
	ForegroundEgressBps uint64  `json:"foreground_egress_bps"`
	AllowedRelayBps     uint64  `json:"allowed_relay_bps"`
	ForegroundBusy      bool    `json:"foreground_busy"`
	TotalRelayedBytes   uint64  `json:"total_relayed_bytes"`
}

// IdleUploadShaper bounds how much upload bandwidth an EdgeRelay terminal
// contributes to third-party relay/CAS seeding. Quantized ramps reduce sharp
// transitions, but traffic timing can still reveal foreground activity.
type IdleUploadShaper struct {
	mu            sync.Mutex
	measuredUpBps uint64
	maxRelayRatio float64

	fgWindowStart time.Time
	fgWindowBytes int64
	lastFgBps     uint64
	stepAt        time.Time
	step          int

	tokens       float64
	lastRefill   time.Time
	totalRelayed uint64
	nowFn        func() time.Time
}

// NewIdleUploadShaper creates a shaper with a fixed idle contribution ratio (default 0.30).
func NewIdleUploadShaper(measuredUpBps uint64, maxRelayRatio float64) *IdleUploadShaper {
	if measuredUpBps == 0 {
		measuredUpBps = defaultMeasuredUploadBps
	}
	maxRelayRatio = clampRelayRatio(maxRelayRatio)
	now := time.Now()
	idleCap := float64(measuredUpBps) * maxRelayRatio
	return &IdleUploadShaper{
		measuredUpBps: measuredUpBps,
		maxRelayRatio: maxRelayRatio,
		fgWindowStart: now,
		step:          relaySteps,
		tokens:        math.Max(idleCap*0.25, float64(keepaliveRelayFloorBps)),
		lastRefill:    now,
		nowFn:         time.Now,
	}
}

func clampRelayRatio(r float64) float64 {
	if r <= 0 || math.IsNaN(r) || math.IsInf(r, 0) {
		return defaultRelayRatio
	}
	if r < 0.05 {
		return 0.05
	}
	if r > 0.80 {
		return 0.80
	}
	return r
}

// SetMaxRelayRatio adjusts the maximum idle upload share (0.05 to 0.80).
func (s *IdleUploadShaper) SetMaxRelayRatio(ratio float64) {
	s.mu.Lock()
	s.maxRelayRatio = clampRelayRatio(ratio)
	s.mu.Unlock()
}

// SetMeasuredUploadBps updates the measured physical uplink capacity in bytes/sec.
func (s *IdleUploadShaper) SetMeasuredUploadBps(bps uint64) {
	if bps == 0 {
		return
	}
	s.mu.Lock()
	s.measuredUpBps = bps
	s.mu.Unlock()
}

// RecordForegroundEgress records bytes sent by the local user's own foreground flows.
func (s *IdleUploadShaper) RecordForegroundEgress(bytes int64) {
	if bytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	s.rotateForegroundWindowLocked(now)
	s.fgWindowBytes += bytes

}

func (s *IdleUploadShaper) rotateForegroundWindowLocked(now time.Time) {
	elapsed := now.Sub(s.fgWindowStart)
	if elapsed >= foregroundActiveWindow {
		if elapsed < 2*foregroundActiveWindow && s.fgWindowBytes > 0 {
			s.lastFgBps = uint64(float64(s.fgWindowBytes) / elapsed.Seconds())
		} else {
			s.lastFgBps = 0
		}
		s.fgWindowStart = now
		s.fgWindowBytes = 0
	}
}

func (s *IdleUploadShaper) currentForegroundBpsLocked(now time.Time) uint64 {
	s.rotateForegroundWindowLocked(now)
	elapsed := now.Sub(s.fgWindowStart).Seconds()
	var live uint64
	if s.fgWindowBytes > 0 {
		// Floor window denominator to 50ms to prevent artificial division spikes on single tiny packets
		// while still reacting within milliseconds to real sustained foreground bursts.
		denom := math.Max(elapsed, 0.050)
		live = uint64(float64(s.fgWindowBytes) / denom)
	}
	if live > s.lastFgBps {
		return live
	}
	return s.lastFgBps
}

func (s *IdleUploadShaper) isForegroundBusyLocked(now time.Time) bool {
	fgBps := s.currentForegroundBpsLocked(now)
	threshold := uint64(float64(s.measuredUpBps) * foregroundBusyThresholdRat)
	return fgBps >= threshold && threshold > 0
}

func (s *IdleUploadShaper) allowedRelayBpsLocked(now time.Time) float64 {
	busy := s.isForegroundBusyLocked(now)
	if s.stepAt.IsZero() {
		s.stepAt = now
	}
	if now.Sub(s.stepAt) >= relayStepInterval {
		// Advance by only one level per observation: a short isolated burst
		// cannot be extrapolated over a long gap to cause an abrupt drop.
		s.stepAt = now
		if busy && s.step > 0 {
			s.step--
		} else if !busy && s.step < relaySteps {
			s.step++
		}
	}
	maxRate := float64(s.measuredUpBps) * s.maxRelayRatio
	floor := math.Min(maxRate, float64(keepaliveRelayFloorBps))
	return floor + (maxRate-floor)*float64(s.step)/relaySteps
}

// AcquireRelayQuota reserves bytes of third-party relay/CAS seeding bandwidth and
// returns the required pacing delay (0 if tokens are immediately available).
func (s *IdleUploadShaper) AcquireRelayQuota(bytes int) time.Duration {
	if bytes <= 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	rate := s.allowedRelayBpsLocked(now)
	burstCap := rate * 0.25

	elapsed := now.Sub(s.lastRefill).Seconds()
	if elapsed > 0 {
		s.tokens = math.Min(burstCap, s.tokens+elapsed*rate)
		s.lastRefill = now
	} else if s.tokens > burstCap {
		s.tokens = burstCap
	}

	need := float64(bytes)
	s.totalRelayed += uint64(bytes)
	if s.tokens >= need {
		s.tokens -= need
		return 0
	}
	deficit := need - s.tokens
	s.tokens -= need // queue concurrent reservations instead of giving each caller the same delay
	wait := deficit / rate * float64(time.Second)
	if wait >= float64(math.MaxInt64) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(math.Ceil(wait))
}

// Allow implements QuotaHook so IdleUploadShaper can be mounted directly onto Router.
// It paces relay transfers while respecting ctx cancellation.
func (s *IdleUploadShaper) Allow(ctx context.Context, _ FlowType, _ string, bytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bytes > int64(math.MaxInt) {
		return fmt.Errorf("relay reservation too large")
	}
	wait := s.AcquireRelayQuota(int(bytes))
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Snapshot returns live shaper telemetry for UI and CLI inspection.
func (s *IdleUploadShaper) Snapshot() ShaperSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	fgBps := s.currentForegroundBpsLocked(now)
	busy := s.isForegroundBusyLocked(now)
	allowed := uint64(s.allowedRelayBpsLocked(now))
	return ShaperSnapshot{
		MeasuredUploadBps:   s.measuredUpBps,
		MaxRelayRatio:       s.maxRelayRatio,
		ForegroundEgressBps: fgBps,
		AllowedRelayBps:     allowed,
		ForegroundBusy:      busy,
		TotalRelayedBytes:   s.totalRelayed,
	}
}

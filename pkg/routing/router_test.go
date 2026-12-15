package routing

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSelectRoutesMergesAndSorts(t *testing.T) {
	r := NewRouter(RoleLeaf)
	r.RecordProbe("direct", 20, time.Now())
	r.RecordProbe("relay", 30, time.Now())
	r.SetCandidates("target", []RouteCandidate{
		{PeerID: "relay", RelayID: "r1", LatencyMs: 5, Price: 1},
		{PeerID: "direct", IsDirect: true, LatencyMs: 100, Price: 3},
		{PeerID: "expensive", Price: 100, AdvertisedBps: 1 << 20},
	})
	got, err := r.SelectRoutes(context.Background(), FlowChat, "target", RoutePolicy{MaxPricePerMB: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 candidates (expensive filtered), got %d: %+v", len(got), got)
	}
	if got[0].PeerID != "direct" || got[1].PeerID != "relay" {
		t.Fatalf("unexpected order: %+v", got)
	}
}

func TestSelectRoutesHardFilters(t *testing.T) {
	r := NewRouter(RoleLeaf)
	r.RecordProbe("stale", 10, time.Now().Add(-10*time.Minute))
	r.RecordProbe("fresh", 50, time.Now())
	r.SetCandidates("target", []RouteCandidate{
		{PeerID: "stale", Price: 1, AdvertisedBps: 1 << 20},
		{PeerID: "fresh", Price: 2, AdvertisedBps: 1 << 20},
		{PeerID: "slow", Price: 2, LatencyMs: 10, AdvertisedBps: 1 << 20},
		{PeerID: "overloaded", Price: 2, LatencyMs: 10, AdvertisedBps: 1 << 20, LoadRatio: 1.0},
	})
	policy := RoutePolicy{MaxPricePerMB: 10, MaxLatencyMs: 100, MinBandwidthKbps: 100}
	got, err := r.SelectRoutes(context.Background(), FlowChat, "target", policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PeerID != "fresh" {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestUpdateFlowBypassesPriceCap(t *testing.T) {
	r := NewRouter(RoleRelay)
	r.SetCandidates("target", []RouteCandidate{{PeerID: "update-peer", Price: 999}})
	got, err := r.SelectRoutes(context.Background(), FlowUpdate, "target", RoutePolicy{MaxPricePerMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("update flow should bypass price cap, got %+v", got)
	}
}

func TestQuotaHookAndLimiter(t *testing.T) {
	r := NewRouter(RoleLeaf)
	lim := NewDefaultRateLimiter(10, 100)
	r.RegisterQuotaHook(lim)
	if err := r.CheckQuotas(context.Background(), FlowChat, "p1", 50); err != nil {
		t.Fatalf("first allowance: %v", err)
	}
	if err := r.CheckQuotas(context.Background(), FlowChat, "p1", 500); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected quota exceeded, got %v", err)
	}
	r.RegisterQuotaHook(QuotaFunc(func(context.Context, FlowType, string, int64) error {
		return errors.New("denied by policy")
	}))
	if err := r.CheckQuotas(context.Background(), FlowChat, "p1", 1); err == nil {
		t.Fatal("expected second hook to deny")
	}
}

func TestSelectRoutesPrefersIPv6AndEdgeRelayTerminalsOverCoreSeed(t *testing.T) {
	r := NewRouter(RoleEdgeRelay)
	now := time.Now()
	r.RecordProbe("seed", 12, now)
	r.RecordProbe("bridge", 25, now)
	r.RecordProbe("edge-v6", 28, now)
	r.RecordProbe("direct-v6", 18, now)

	r.SetCandidates("target", []RouteCandidate{
		{PeerID: "seed", RelayID: "seed-1", RelayRole: RoleCoreSeed, Price: 50},
		{PeerID: "bridge", RelayID: "edge-ds", RelayRole: RoleEdgeRelay, IsIPv6: false, Price: 3},
		{PeerID: "edge-v6", RelayID: "edge-v6", RelayRole: RoleEdgeRelay, IsIPv6: true, Price: 2},
		{PeerID: "direct-v6", IsDirect: true, IsIPv6: true, Price: 0},
	})

	got, err := r.SelectRoutes(context.Background(), FlowCloudDownload, "target", RoutePolicy{MaxPricePerMB: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 tiered candidates, got %d", len(got))
	}
	want := []string{"direct-v6", "edge-v6", "bridge", "seed"}
	for i, w := range want {
		if got[i].PeerID != w {
			t.Fatalf("rank %d: got %s, want %s (full=%+v)", i, got[i].PeerID, w, got)
		}
	}

	// ForbidCoreSeed strips public CoreSeed server for bulk data flows while keeping Join/Signaling untouched.
	noSeed, err := r.SelectRoutes(context.Background(), FlowCloudDownload, "target", RoutePolicy{ForbidCoreSeed: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(noSeed) != 3 {
		t.Fatalf("expected CoreSeed filtered out when ForbidCoreSeed=true, got %+v", noSeed)
	}
}

func TestIdleUploadShaperYieldsImmediatelyOnForegroundTraffic(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	shaper := NewIdleUploadShaper(10*1024*1024, 0.30) // 10 MiB/s uplink, 30% (3 MiB/s) idle cap
	shaper.nowFn = func() time.Time { return now }
	shaper.fgWindowStart = now
	shaper.lastRefill = now

	snapIdle := shaper.Snapshot()
	if snapIdle.ForegroundBusy {
		t.Fatal("expected idle state initially")
	}
	if snapIdle.AllowedRelayBps != uint64(3*1024*1024) {
		t.Fatalf("unexpected idle relay cap: got %d", snapIdle.AllowedRelayBps)
	}

	// Simulate local user initiating heavy foreground traffic (200 KiB within 50ms -> 4 MiB/s > 12% of 10 MiB/s).
	now = now.Add(50 * time.Millisecond)
	shaper.RecordForegroundEgress(200 * 1024)

	snapBusy := shaper.Snapshot()
	if !snapBusy.ForegroundBusy {
		t.Fatal("expected ForegroundBusy=true immediately after foreground burst")
	}
	if snapBusy.AllowedRelayBps != keepaliveRelayFloorBps {
		t.Fatalf("expected relay rate throttled to keepalive floor %d, got %d", keepaliveRelayFloorBps, snapBusy.AllowedRelayBps)
	}
	wait := shaper.AcquireRelayQuota(32 * 1024)
	if wait < 500*time.Millisecond {
		t.Fatalf("expected significant pacing delay while foreground is busy, got %v", wait)
	}

	// Once foreground stays quiet past the active window, full 30% idle contribution resumes automatically.
	now = now.Add(500 * time.Millisecond)
	snapRecovered := shaper.Snapshot()
	if snapRecovered.ForegroundBusy || snapRecovered.AllowedRelayBps != uint64(3*1024*1024) {
		t.Fatalf("expected automatic recovery after idle window, got %+v", snapRecovered)
	}
}

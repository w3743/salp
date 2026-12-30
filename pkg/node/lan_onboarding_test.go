package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

func TestLANOnboardBeaconValidation(t *testing.T) {
	now := time.Unix(1_766_000_000, 0)
	valid := LANOnboardBeacon{
		CandidateID: "host-a",
		Label:       "Home-AMD64",
		Port:        11011,
		SentAt:      now.Unix(),
	}
	raw, err := EncodeLANOnboardBeacon(valid)
	if err != nil {
		t.Fatalf("encode valid beacon: %v", err)
	}
	got, err := ParseLANOnboardBeacon(raw, now)
	if err != nil {
		t.Fatalf("parse valid beacon: %v", err)
	}
	if got.Kind != LANOnboardKind || got.Version != LANOnboardVersion || got.Port != 11011 || got.CandidateID != "host-a" {
		t.Fatalf("unexpected decoded beacon: %+v", got)
	}

	badCases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"oversized", []byte(strings.Repeat("x", lanOnboardMaxBytes+1))},
		{"malformed_json", []byte(`{"kind":`)},
		{"trailing_data", append(append([]byte{}, raw...), []byte(` {}`)...)},
		{"wrong_kind", []byte(fmt.Sprintf(`{"kind":"other","version":1,"candidate_id":"a","port":11010,"sent_at":%d}`, now.Unix()))},
		{"wrong_version", []byte(fmt.Sprintf(`{"kind":"%s","version":2,"candidate_id":"a","port":11010,"sent_at":%d}`, LANOnboardKind, now.Unix()))},
		{"unknown_target_field", []byte(fmt.Sprintf(`{"kind":"%s","version":1,"candidate_id":"a","port":11010,"sent_at":%d,"addr":"8.8.8.8:11010"}`, LANOnboardKind, now.Unix()))},
		{"secret_field_rejected", []byte(fmt.Sprintf(`{"kind":"%s","version":1,"candidate_id":"a","port":11010,"sent_at":%d,"invite":"secret"}`, LANOnboardKind, now.Unix()))},
		{"disallowed_port", []byte(fmt.Sprintf(`{"kind":"%s","version":1,"candidate_id":"a","port":22,"sent_at":%d}`, LANOnboardKind, now.Unix()))},
		{"expired", []byte(fmt.Sprintf(`{"kind":"%s","version":1,"candidate_id":"a","port":11010,"sent_at":%d}`, LANOnboardKind, now.Add(-lanOnboardTTL-time.Second).Unix()))},
		{"future_dated", []byte(fmt.Sprintf(`{"kind":"%s","version":1,"candidate_id":"a","port":11010,"sent_at":%d}`, LANOnboardKind, now.Add(lanOnboardMaxSkew+time.Second).Unix()))},
		{"empty_candidate_id", []byte(fmt.Sprintf(`{"kind":"%s","version":1,"candidate_id":"","port":11010,"sent_at":%d}`, LANOnboardKind, now.Unix()))},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseLANOnboardBeacon(tc.raw, now); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}
}

func TestLANOnboardRegistryLifecycle(t *testing.T) {
	now := time.Unix(1_766_000_000, 0)
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	src := netip.MustParseAddr("192.168.10.25")
	reg := NewLANOnboardRegistry("self-id")

	makeRaw := func(id string, port uint16, ts time.Time) []byte {
		b, err := EncodeLANOnboardBeacon(LANOnboardBeacon{CandidateID: id, Label: id, Port: port, SentAt: ts.Unix()})
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		return b
	}

	// Self-broadcast is ignored.
	if ok, err := reg.Ingest("eth0", subnet, src, makeRaw("self-id", 11010, now), now); err != nil || ok {
		t.Fatalf("self-broadcast should be ignored: ok=%v err=%v", ok, err)
	}

	// Cross-subnet source is rejected.
	if _, err := reg.Ingest("eth0", subnet, netip.MustParseAddr("192.168.20.25"), makeRaw("peer-x", 11010, now), now); err == nil {
		t.Fatal("expected cross-subnet source to be rejected")
	}

	// First valid candidate accepted; endpoint uses actual srcAddr.
	if ok, err := reg.Ingest("eth0", subnet, src, makeRaw("peer-a", 11011, now), now); err != nil || !ok {
		t.Fatalf("ingest peer-a failed: ok=%v err=%v", ok, err)
	}
	cands := reg.Candidates(now)
	if len(cands) != 1 || cands[0].Addr != "192.168.10.25:11011" {
		t.Fatalf("unexpected candidates: %+v", cands)
	}

	// Duplicate within rate limit window is dropped.
	if ok, err := reg.Ingest("eth0", subnet, src, makeRaw("peer-a", 11011, now), now.Add(100*time.Millisecond)); err != nil || ok {
		t.Fatalf("expected rate-limited duplicate to be ignored: ok=%v err=%v", ok, err)
	}

	// Updated port after rate limit replaces prior entry without duplicating.
	later := now.Add(time.Second)
	if ok, err := reg.Ingest("eth0", subnet, src, makeRaw("peer-a", 11012, later), later); err != nil || !ok {
		t.Fatalf("update peer-a failed: ok=%v err=%v", ok, err)
	}
	cands = reg.Candidates(later)
	if len(cands) != 1 || cands[0].Port != 11012 {
		t.Fatalf("expected single updated candidate on 11012: %+v", cands)
	}

	// Expires after TTL.
	if cands = reg.Candidates(later.Add(lanOnboardTTL + time.Second)); len(cands) != 0 {
		t.Fatalf("expected expired candidates to be pruned: %+v", cands)
	}

	// Bounded capacity check.
	base := later.Add(2 * time.Minute)
	for i := 0; i < lanOnboardMaxCandidates; i++ {
		if ok, err := reg.Ingest("eth0", subnet, src, makeRaw(fmt.Sprintf("p-%d", i), 11010, base), base); err != nil || !ok {
			t.Fatalf("ingest %d failed: ok=%v err=%v", i, ok, err)
		}
	}
	if _, err := reg.Ingest("eth0", subnet, src, makeRaw("overflow", 11010, base), base); err == nil {
		t.Fatal("expected candidate limit error")
	}

	reg.Clear()
	if len(reg.Candidates(base)) != 0 {
		t.Fatal("expected empty registry after Clear")
	}
}

func TestTryListenWithFallback(t *testing.T) {
	ctx := context.Background()

	// 11010 busy -> falls back to 11011.
	var tried []uint16
	port, err := tryListenWithFallback(ctx, DefaultAutoListenPorts, func(_ context.Context, p uint16) error {
		tried = append(tried, p)
		if p == 11010 {
			return fmt.Errorf("bind tcp 0.0.0.0:11010: %w", syscall.EADDRINUSE)
		}
		return nil
	})
	if err != nil || port != 11011 || len(tried) != 2 {
		t.Fatalf("expected fallback to 11011, got port=%d tried=%v err=%v", port, tried, err)
	}

	// Non-conflict error stops immediately without trying next port.
	tried = nil
	permErr := errors.New("permission denied")
	_, err = tryListenWithFallback(ctx, DefaultAutoListenPorts, func(_ context.Context, p uint16) error {
		tried = append(tried, p)
		return permErr
	})
	if !errors.Is(err, permErr) || len(tried) != 1 {
		t.Fatalf("expected immediate abort on non-conflict error, tried=%v err=%v", tried, err)
	}

	// All candidates busy -> ErrAutoListenExhausted.
	_, err = tryListenWithFallback(ctx, DefaultAutoListenPorts, func(_ context.Context, p uint16) error {
		return errors.New("Only one usage of each socket address (protocol/network address/port) is normally permitted")
	})
	if !errors.Is(err, ErrAutoListenExhausted) {
		t.Fatalf("expected ErrAutoListenExhausted, got %v", err)
	}
}

func TestSharedFabricConfigWithPort(t *testing.T) {
	cfg := Config{
		SharedFabricIPv4:   "100.64.10.2",
		SharedFabricListen: true,
	}
	def, err := cfg.sharedFabricConfig()
	if err != nil {
		t.Fatalf("sharedFabricConfig: %v", err)
	}
	if len(def.Listeners) != 1 || def.Listeners[0] != "tcp://0.0.0.0:11010" {
		t.Fatalf("expected default listener 11010, got %+v", def.Listeners)
	}
	alt, err := cfg.sharedFabricConfigWithPort(11011)
	if err != nil {
		t.Fatalf("sharedFabricConfigWithPort(11011): %v", err)
	}
	if len(alt.Listeners) != 1 || alt.Listeners[0] != "tcp://0.0.0.0:11011" {
		t.Fatalf("expected fallback listener 11011, got %+v", alt.Listeners)
	}
	if _, err := cfg.sharedFabricConfigWithPort(0); err == nil {
		t.Fatal("expected error for zero listen port")
	}
}

type mockAutoListenBackend struct {
	transport.OverlayBackend
	start func(ctx context.Context, cfg transport.GlobalMeshConfig) error
}

func (m mockAutoListenBackend) Start(ctx context.Context, cfg transport.GlobalMeshConfig) error {
	return m.start(ctx, cfg)
}
func (mockAutoListenBackend) Close() error { return nil }

func TestBootSharedFabricAutoListenAndNearbyAPI(t *testing.T) {
	orig := sharedFabricBackend
	t.Cleanup(func() { sharedFabricBackend = orig })

	// Fallback from 11010 (EADDRINUSE) to 11011.
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, cfg transport.GlobalMeshConfig) error {
			if len(cfg.Listeners) == 1 && cfg.Listeners[0] == "tcp://0.0.0.0:11010" {
				return fmt.Errorf("bind tcp 0.0.0.0:11010: %w", syscall.EADDRINUSE)
			}
			return nil
		}}
	}
	n := &Node{ident: testDevice(t)}
	port, err := n.bootSharedFabricAutoListen(context.Background(), Config{SharedFabricIPv4: "100.64.10.5"})
	if err != nil {
		t.Fatalf("bootSharedFabricAutoListen fallback failed: %v", err)
	}
	if port != 11011 || n.fabricListenPort != 11011 || n.fabricAuto {
		t.Fatalf("unexpected auto-listen state: port=%d nodePort=%d auto=%v", port, n.fabricListenPort, n.fabricAuto)
	}

	// Verify nearby API returns ingested candidates and listen_port.
	now := time.Now()
	raw, err := EncodeLANOnboardBeacon(LANOnboardBeacon{
		CandidateID: "peer-near",
		Label:       "LivingRoom-ARM64",
		Port:        11011,
		SentAt:      now.Unix(),
	})
	if err != nil {
		t.Fatalf("EncodeLANOnboardBeacon: %v", err)
	}
	if ok, err := n.ensureLANOnboardRegistry().Ingest("wlan0", netip.MustParsePrefix("192.168.1.0/24"), netip.MustParseAddr("192.168.1.42"), raw, now); err != nil || !ok {
		t.Fatalf("Ingest failed: ok=%v err=%v", ok, err)
	}
	rr := httptest.NewRecorder()
	n.handleNearbyCandidates(rr, httptest.NewRequest(http.MethodPost, "/api/network/nearby", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST nearby, got %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	n.handleNearbyCandidates(rr, httptest.NewRequest(http.MethodGet, "/api/network/nearby", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET nearby, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		ListenPort uint16                `json:"listen_port"`
		Candidates []LANOnboardCandidate `json:"candidates"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode nearby response: %v", err)
	}
	if resp.ListenPort != 11011 || len(resp.Candidates) != 1 || resp.Candidates[0].Addr != "192.168.1.42:11011" {
		t.Fatalf("unexpected nearby response: %+v", resp)
	}

	// Empty registry must carry an operator hint instead of a bare empty list.
	n.ensureLANOnboardRegistry().Clear()
	rr = httptest.NewRecorder()
	n.handleNearbyCandidates(rr, httptest.NewRequest(http.MethodGet, "/api/network/nearby", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty nearby, got %d", rr.Code)
	}
	var resp2 struct {
		ListenPort uint16                `json:"listen_port"`
		Candidates []LANOnboardCandidate `json:"candidates"`
		Hint       string                `json:"hint"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode empty nearby response: %v", err)
	}
	if len(resp2.Candidates) != 0 || resp2.Hint == "" {
		t.Fatalf("expected empty candidates with hint, got %q", rr.Body.String())
	}

	// Autolisten must stay configurable on a node whose private network was
	// restored eagerly at startup (the one-shot gate regression).
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, _ transport.GlobalMeshConfig) error { return nil }}
	}
	n3 := &Node{ident: testDevice(t)}
	n3.cfg.Mode = "desktop"
	n3.privateNet = &privateNetwork{}
	rr = httptest.NewRecorder()
	n3.configureDesktopAutoListen(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for autolisten atop restored private net, got %d body=%s", rr.Code, rr.Body.String())
	}
	if n3.fabricListenPort != DefaultAutoListenPorts[0] {
		t.Fatalf("expected port %d, got %d", DefaultAutoListenPorts[0], n3.fabricListenPort)
	}

	// Autolisten state persists across simulated restarts.
	persistDir := t.TempDir()
	pn := &Node{cfg: Config{Mode: "desktop", DataDir: persistDir}, ident: testDevice(t)}
	rr = httptest.NewRecorder()
	pn.configureDesktopAutoListen(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for persist autolisten, got %d body=%s", rr.Code, rr.Body.String())
	}
	rawState, err := os.ReadFile(autolistenStatePath(persistDir))
	if err != nil {
		t.Fatalf("autolisten state file: %v", err)
	}
	var st autolistenState
	if err := json.Unmarshal(rawState, &st); err != nil {
		t.Fatalf("decode autolisten state: %v", err)
	}
	if !st.Autolisten || st.Port != DefaultAutoListenPorts[0] {
		t.Fatalf("unexpected autolisten state: %+v", st)
	}
	rn := &Node{cfg: Config{Mode: "desktop", DataDir: persistDir}, ident: testDevice(t)}
	rn.restoreAutoListenIfPersisted(context.Background())
	if rn.fabricListenPort != DefaultAutoListenPorts[0] {
		t.Fatalf("expected restored port %d, got %d", DefaultAutoListenPorts[0], rn.fabricListenPort)
	}

	t.Setenv("SALP_DISABLE_LAN_DISCOVERY", "1")
	dn := &Node{cfg: Config{Mode: "desktop", DataDir: persistDir}, ident: testDevice(t)}
	dn.restoreAutoListenIfPersisted(context.Background())
	if dn.fabricListenPort != 0 {
		t.Fatalf("expected disable-env restore to stay 0, got %d", dn.fabricListenPort)
	}

	// Exhausted candidate range returns ErrAutoListenExhausted.
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, _ transport.GlobalMeshConfig) error {
			return fmt.Errorf("bind: %w", syscall.EADDRINUSE)
		}}
	}
	n2 := &Node{ident: testDevice(t)}
	if _, err := n2.bootSharedFabricAutoListen(context.Background(), Config{SharedFabricIPv4: "100.64.10.6"}); !errors.Is(err, ErrAutoListenExhausted) {
		t.Fatalf("expected ErrAutoListenExhausted, got %v", err)
	}
}

type countingCloseBackend struct {
	mockAutoListenBackend
	closes *int
}

func (c countingCloseBackend) Close() error { *c.closes++; return nil }

func TestBootSharedFabricAutoListenReplacesAutoInstance(t *testing.T) {
	orig := sharedFabricBackend
	t.Cleanup(func() { sharedFabricBackend = orig })
	closes := 0
	mk := func() transport.OverlayBackend {
		return countingCloseBackend{
			mockAutoListenBackend{start: func(_ context.Context, cfg transport.GlobalMeshConfig) error { return nil }},
			&closes,
		}
	}
	sharedFabricBackend = mk
	dir := t.TempDir()
	n := &Node{cfg: Config{Mode: "desktop", DataDir: dir}, ident: testDevice(t)}
	n.fabricAuto = true
	n.fabric = borrowedFabric{OverlayBackend: mk(), ctx: context.Background()}
	stopped := 0
	n.stopFabric = func() { stopped++ }
	port, err := n.bootSharedFabricAutoListen(context.Background(), n.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if stopped != 1 {
		t.Fatalf("auto instance not stopped: %d", stopped)
	}
	if n.fabric == nil {
		t.Fatal("fabric not re-booted")
	}
	if n.fabricAuto {
		t.Fatal("fabricAuto should be false after autolisten boot")
	}
	if port == 0 {
		t.Fatal("no port bound")
	}
}

// Pins issue #205 F4: every early return of restoreAutoListenIfPersisted
// logs why restoration was skipped instead of returning silently.
func TestRestoreAutoListenLogsEarlyReturns(t *testing.T) {
	dir := t.TempDir()
	state, err := json.Marshal(autolistenState{Autolisten: true, Port: DefaultAutoListenPorts[0]})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(autolistenStatePath(dir), state, 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	// Active persisted state, but a manual (non-auto) fabric blocks restore.
	blocked := &Node{cfg: Config{Mode: "desktop", DataDir: dir}, ident: testDevice(t)}
	blocked.fabric = mockAutoListenBackend{}
	blocked.restoreAutoListenIfPersisted(context.Background())
	if !strings.Contains(buf.String(), "autolisten restore skipped: manual fabric or overlay mux already up") {
		t.Fatalf("manual-fabric early return was silent: %q", buf.String())
	}

	// Env disable is logged too.
	buf.Reset()
	t.Setenv("SALP_DISABLE_LAN_DISCOVERY", "1")
	envNode := &Node{cfg: Config{Mode: "desktop", DataDir: dir}, ident: testDevice(t)}
	envNode.restoreAutoListenIfPersisted(context.Background())
	if !strings.Contains(buf.String(), "SALP_DISABLE_LAN_DISCOVERY=1") {
		t.Fatalf("env-disable early return was silent: %q", buf.String())
	}
	t.Setenv("SALP_DISABLE_LAN_DISCOVERY", "")

	// Missing state file is logged.
	buf.Reset()
	missing := &Node{cfg: Config{Mode: "desktop", DataDir: t.TempDir()}, ident: testDevice(t)}
	missing.restoreAutoListenIfPersisted(context.Background())
	if !strings.Contains(buf.String(), "no persisted autolisten state") {
		t.Fatalf("missing-state early return was silent: %q", buf.String())
	}

	// Inactive persisted state is logged.
	buf.Reset()
	inactiveDir := t.TempDir()
	inactive, err := json.Marshal(autolistenState{Autolisten: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(autolistenStatePath(inactiveDir), inactive, 0600); err != nil {
		t.Fatal(err)
	}
	inactiveNode := &Node{cfg: Config{Mode: "desktop", DataDir: inactiveDir}, ident: testDevice(t)}
	inactiveNode.restoreAutoListenIfPersisted(context.Background())
	if !strings.Contains(buf.String(), "persisted state inactive or corrupt") {
		t.Fatalf("inactive-state early return was silent: %q", buf.String())
	}

	// Non-desktop nodes skip with a log line as well.
	buf.Reset()
	serveNode := &Node{cfg: Config{Role: "leaf"}, ident: testDevice(t)}
	serveNode.restoreAutoListenIfPersisted(context.Background())
	if !strings.Contains(buf.String(), "not a desktop node") {
		t.Fatalf("non-desktop early return was silent: %q", buf.String())
	}
}

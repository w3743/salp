package node

// Pins the recover convention gap behind the #186 CI flake: the
// startUpdateCheck goroutine is the only background goroutine in this
// cluster that ran without recoverNodePanic, so one internal panic (the
// rare Go 1.26.0 regexp one-pass index panic in the startup update path)
// killed the whole test binary. The injected panic below makes the
// containment deterministic: survival of the test process IS the
// assertion — without the defer, the panic would fail the run loudly.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/updater"
)

func TestStartupUpdateCheckRecoversInjectedPanic(t *testing.T) {
	var roots []string
	for range 3 {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, base64.RawURLEncoding.EncodeToString(pub))
	}
	cfg := Config{Mode: "desktop", Role: "leaf", DataDir: tempDirNoFlake(t),
		RunningVersion: "v0.0.4", UpdateRootPublicKeys: roots}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close(context.Background()) })
	if d.startupUpdater == nil {
		t.Fatal("startupUpdater not configured")
	}
	// StartupStage reaches activePeerSources deterministically: parseable
	// version, supported GOOS/GOARCH, non-empty StageDir, 3 trust roots,
	// empty mirror list — so the injected panic fires before any network.
	d.startupUpdater.PeerSources = func() []updater.PeerUpdateSource {
		panic("injected startup-update panic")
	}
	d.startUpdateCheck(context.Background())

	// Wait for the goroutine to enter the staging section (Checking is set
	// before StartupStage; the panic unwinds past the post-section, so
	// Checking stays true and LastError stays empty).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if d.updateStatusSnapshot().Checking {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := d.updateStatusSnapshot()
	if !snap.Checking {
		t.Fatal("update-check goroutine never reached the staging section")
	}
	if snap.LastError != "" {
		t.Fatalf("the panic should have skipped the post-section, LastError=%q", snap.LastError)
	}
}

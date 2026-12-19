package node

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/w3743/salp/pkg/transport/discovery"
)

var scanNearby = discovery.ScanLAN
var serveNearby = discovery.ServeLAN

// The POST owns one bounded discovery window. Disconnecting cancels the socket.
// Do not hold privateMu while waiting for the network.
func (d *Node) handleNearby(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if onboardingJSON(w, r, &req) != nil || (req.Action != "scan" && req.Action != "announce") {
		http.Error(w, "invalid discovery action", 400)
		return
	}
	d.privateMu.Lock()
	announce := req.Action == "announce"
	ep, err := netip.ParseAddrPort(d.lanEndpoint)
	if d.cfg.Mode != "desktop" || d.closing || d.cancelDiscovery != nil || d.lanWaiting ||
		(announce && (d.fabric == nil || err != nil)) ||
		(!announce && (d.fabric != nil || d.privateNet != nil || d.mux != nil)) {
		d.privateMu.Unlock()
		http.Error(w, "discovery unavailable", 409)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	d.cancelDiscovery = cancel
	d.privateMu.Unlock()
	defer func() { cancel(); d.privateMu.Lock(); d.cancelDiscovery = nil; d.privateMu.Unlock() }()
	links, err := readDesktopLANLinks(ctx)
	choice, selectionErr := selectLANInterface(links)
	local := choice.prefix
	if err != nil || selectionErr != nil || (announce && ep.Addr() != local.Addr()) {
		http.Error(w, "no matching private LAN", 409)
		return
	}
	var peers []netip.AddrPort
	if announce {
		done := make(chan struct{})
		go func() {
			defer close(done)
			monitorLAN(ctx, cancel, choice, time.Second)
		}()
		err = serveNearby(ctx, local, ep)
		if err == nil {
			err = ctx.Err()
		}
		cancel()
		<-done
	} else {
		peers, err = scanNearby(ctx, local)
		if err == nil && !stillSelected(ctx, choice) {
			err = errLANUnavailable
		}
	}
	if err != nil {
		http.Error(w, "discovery stopped", 503)
		return
	}
	writeJSON(w, map[string]any{"candidates": peers})
}

// An address can remain unchanged when Windows switches the network category
// or another adapter takes over. Verify both profile eligibility and index.
func stillSelected(ctx context.Context, choice lanInterface) bool {
	links, err := readDesktopLANLinks(ctx)
	if err != nil {
		return false
	}
	current, err := selectLANInterface(links)
	return err == nil && current == choice && ctx.Err() == nil
}

func monitorLAN(ctx context.Context, cancel context.CancelFunc, choice lanInterface, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !stillSelected(ctx, choice) {
				cancel()
				return
			}
		}
	}
}

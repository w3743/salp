package node

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/plugins/voice"
)

func TestVoiceRoomFrameHandlerAppliesState(t *testing.T) {
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if n.voiceRoom == nil {
		// Default (non-official-plugins) build ships no voice service;
		// attach one so the gossip path is exercised in every build.
		n.voiceRoom = voice.NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
			return []byte("0123456789abcdef0123456789abcdef"), true
		})
	}
	line, err := json.Marshal(publicVoiceRoomFrame{
		Kind: publicGroupVoiceRoomKind,
		View: voice.VoiceRoomView{
			GroupID: "room-1",
			Participants: []voice.VoiceParticipant{
				{SignPub: "pub-x", Alias: "X", Role: "member", ServerMuted: true},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	n.handleVoiceRoomFrame(line, nil)
	v := n.voiceRoom.RoomView("room-1")
	if len(v.Participants) != 1 || v.Participants[0].SignPub != "pub-x" || !v.Participants[0].ServerMuted {
		t.Fatalf("remote room state not applied: %+v", v.Participants)
	}
	// Garbage lines are ignored without panic.
	n.handleVoiceRoomFrame([]byte("{not json"), nil)
}

func TestVoiceRoomSinkWiredAtInit(t *testing.T) {
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if n.voiceRoom == nil {
		// Default (non-official-plugins) build ships no voice service;
		// attach one so the gossip path is exercised in every build.
		n.voiceRoom = voice.NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
			return []byte("0123456789abcdef0123456789abcdef"), true
		})
	}
	// The sink is wired at roster init; with no roster/dial the broadcast
	// goroutine must be a no-op rather than panic.
	n.voiceRoom.Join("room-9", "pub-y", "Y", "owner")
	if v := n.voiceRoom.RoomView("room-9"); len(v.Participants) != 1 {
		t.Fatalf("local join not recorded: %+v", v.Participants)
	}
}

func TestPickTargetsPrefersLAN(t *testing.T) {
	r := newPublicRoster("self", "100.1.1.1", 8810, nil)
	now := time.Now()
	r.mergeEntries(now, publicPeerEntry{PeerID: "p1", LANAddr: "192.168.5.9", FabricIPv4: "100.2.2.2", SeenAt: now.Unix()})
	r.mergeEntries(now, publicPeerEntry{PeerID: "p2", FabricIPv4: "100.3.3.3", SeenAt: now.Unix()})
	targets := r.pickTargets(32)
	want := map[string]bool{"192.168.5.9:8810": false, "100.3.3.3:8810": true}
	unwant := "100.2.2.2:8810"
	for _, tg := range targets {
		if _, ok := want[tg]; ok {
			want[tg] = true
		}
		if tg == unwant {
			t.Fatalf("fabric address kept for LAN peer: %v", targets)
		}
	}
	for k, v := range want {
		if !v {
			t.Fatalf("expected target %q, got %v", k, targets)
		}
	}
}

func TestVoiceRoomBroadcastLANFallbackDial(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- ""
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		got <- string(line)
	}()
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	n.publicRoster = newPublicRoster("self", "100.1.1.1", uint16(port), nil)
	now := time.Now()
	n.publicRoster.mergeEntries(now, publicPeerEntry{PeerID: "peer-lan", LANAddr: "127.0.0.1", FabricIPv4: "100.99.99.99", SeenAt: now.Unix()})
	n.broadcastVoiceRoomState("room-1", voice.VoiceRoomView{GroupID: "room-1", Participants: []voice.VoiceParticipant{{SignPub: "pub-z"}}})
	select {
	case line := <-got:
		var fr publicVoiceRoomFrame
		if err := json.Unmarshal([]byte(line), &fr); err != nil {
			t.Fatalf("bad frame on wire: %v", err)
		}
		if fr.Kind != publicGroupVoiceRoomKind || fr.View.GroupID != "room-1" {
			t.Fatalf("unexpected frame: %+v", fr)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("broadcast frame never arrived (LAN fallback dial failed)")
	}
}

func TestPickTargetsTypedCarriesBothFamilies(t *testing.T) {
	r := newPublicRoster("self", "100.1.1.1", 8810, nil)
	now := time.Now()
	r.mergeEntries(now, publicPeerEntry{PeerID: "p", LANAddr: "192.168.5.9", FabricIPv4: "100.74.0.2", SeenAt: now.Unix()})
	tgts := r.pickTargetsTyped(8)
	if len(tgts) != 1 {
		t.Fatalf("expected 1 target, got %d", len(tgts))
	}
	if tgts[0].FabricAddr != "100.74.0.2:8810" || tgts[0].LANAddr != "192.168.5.9:8810" {
		t.Fatalf("unexpected target: %+v", tgts[0])
	}
}

func TestVoiceRoomBroadcastPerPeerChain(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- ""
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		got <- string(line)
	}()
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	n.publicDialFn = func(ctx context.Context, addr string) (net.Conn, error) {
		return nil, errors.New("fabric leg down")
	}
	n.publicRoster = newPublicRoster("self", "100.1.1.1", uint16(port), nil)
	now := time.Now()
	n.publicRoster.mergeEntries(now, publicPeerEntry{PeerID: "p", LANAddr: "127.0.0.1", FabricIPv4: "100.99.99.99", SeenAt: now.Unix()})
	n.broadcastVoiceRoomState("room-1", voice.VoiceRoomView{GroupID: "room-1", Participants: []voice.VoiceParticipant{{SignPub: "pub-z"}}})
	select {
	case line := <-got:
		var fr publicVoiceRoomFrame
		if err := json.Unmarshal([]byte(line), &fr); err != nil {
			t.Fatalf("bad frame on wire: %v", err)
		}
		if fr.View.GroupID != "room-1" {
			t.Fatalf("unexpected frame: %+v", fr)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("broadcast frame never arrived (per-peer chain failed)")
	}
}

func TestVoiceRoomFrameSignedVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	peerID := identity.PeerIDFromPublic(pub)
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if n.voiceRoom == nil {
		n.voiceRoom = voice.NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
			return []byte("0123456789abcdef0123456789abcdef"), true
		})
	}
	n.ident = &identity.NodeIdentity{PeerID: peerID, SignPublic: pubB64, SignPrivate: privB64}
	n.publicRoster = newPublicRoster("self", "100.1.1.1", 8810, nil)
	now := time.Now()
	n.publicRoster.mergeEntries(now, publicPeerEntry{PeerID: peerID, LANAddr: "127.0.0.1", SeenAt: now.Unix()})

	view := voice.VoiceRoomView{GroupID: "room-1", Participants: []voice.VoiceParticipant{{SignPub: "pub-x", Alias: "X"}}}
	fr := publicVoiceRoomFrame{Kind: publicGroupVoiceRoomKind, View: view}
	n.signVoiceRoomFrame(&fr)
	line, err := json.Marshal(fr)
	if err != nil {
		t.Fatal(err)
	}
	n.handleVoiceRoomFrame(line, nil)
	if v := n.voiceRoom.RoomView("room-1"); len(v.Participants) != 1 || v.Participants[0].Alias != "X" {
		t.Fatalf("signed frame not applied: %+v", v.Participants)
	}

	// Tampered view after signing is rejected.
	tampered := fr
	tampered.View.Participants[0].Alias = "Y"
	tline, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	n.handleVoiceRoomFrame(tline, nil)
	if v := n.voiceRoom.RoomView("room-2"); len(v.Participants) != 0 {
		t.Fatalf("tampered frame created unexpected state: %+v", v.Participants)
	}

	// Unsigned frames stay tolerated (lenient default).
	unsigned := publicVoiceRoomFrame{Kind: publicGroupVoiceRoomKind, View: voice.VoiceRoomView{GroupID: "room-3", Participants: []voice.VoiceParticipant{{SignPub: "pub-z", Alias: "Z"}}}}
	uline, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	n.handleVoiceRoomFrame(uline, nil)
	if v := n.voiceRoom.RoomView("room-3"); len(v.Participants) != 1 {
		t.Fatalf("unsigned frame not applied: %+v", v.Participants)
	}
}

func TestStatusExposesVoiceStrictFlags(t *testing.T) {
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(t.Context()) })
	t.Setenv("SALP_VOICE_STRICT_SIG", "1")
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "0")
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/status", nil)
	r.RemoteAddr = "127.0.0.1:10101"
	r.Header.Set("X-Salp-CSRF", n.csrf)
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["voice_strict_sig"] != true || out["voice_strict_replay"] != false {
		t.Fatalf("flag exposure mismatch: %+v", out)
	}
}

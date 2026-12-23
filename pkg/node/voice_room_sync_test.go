package node

import (
	"bufio"
	"encoding/json"
	"net"
	"strconv"
	"testing"
	"time"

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

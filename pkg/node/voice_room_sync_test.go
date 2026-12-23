package node

import (
	"encoding/json"
	"testing"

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

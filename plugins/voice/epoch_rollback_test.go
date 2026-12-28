package voice

// REPORT-4 F6 (voice strict-mode bundle): the group epoch is monotonic on
// every assignment path (MLS commit/rotation increments, group invites
// reject rollback, the production resolver serves only the current epoch),
// so under SALP_VOICE_STRICT_REPLAY=1 a frame carrying an older epoch than
// the sender's latest is a replay by a holder of the stale key — it must be
// refused instead of resetting the per-sender high-water. Lenient mode is
// unchanged.

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestVoiceStrictReplayEpochRollbackRejected(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	mk := func(epoch, seq uint64) VoiceFrame {
		ct, err := SealPayload(roomKey, "room-1", epoch, seq, senderPub, ts, padded)
		if err != nil {
			t.Fatal(err)
		}
		return VoiceFrame{Seq: seq, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice", KeyEpoch: epoch, CipherB64: ct, BucketSize: bucket, Timestamp: ts}
	}

	t.Setenv("SALP_VOICE_STRICT_REPLAY", "1")
	if _, err := svc.IngestFrame(mk(1, 5)); err != nil {
		t.Fatalf("first frame rejected: %v", err)
	}
	// Forward transition (legitimate key rotation) stays accepted.
	if _, err := svc.IngestFrame(mk(2, 0)); err != nil {
		t.Fatalf("forward epoch bump rejected: %v", err)
	}
	// The F6 case: an older epoch after a newer one, carrying a higher seq
	// that would have reset the high-water under the old behavior.
	if _, err := svc.IngestFrame(mk(1, 99)); err == nil {
		t.Fatal("stale-epoch frame with higher seq accepted (high-water reset bypass)")
	} else if !strings.Contains(err.Error(), "replayed epoch") {
		t.Fatalf("unexpected error for stale epoch: %v", err)
	}
	// The refused frame did not corrupt the epoch-2 state.
	if _, err := svc.IngestFrame(mk(2, 1)); err != nil {
		t.Fatalf("epoch-2 advance after refused rollback: %v", err)
	}
	if _, err := svc.IngestFrame(mk(2, 1)); err == nil {
		t.Fatal("duplicate seq within epoch 2 accepted")
	}

	// Lenient mode is unchanged: the rollback gate applies only under
	// strict replay.
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "0")
	if _, err := svc.IngestFrame(mk(1, 98)); err != nil {
		t.Fatalf("lenient mode rejected stale-epoch frame: %v", err)
	}
}

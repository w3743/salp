package mailbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSlotStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	token := bytes.Repeat([]byte{7}, 32)
	h := sha256.Sum256(token)
	slot := strings.Repeat("b", 64)
	e := SlotEnvelope{SlotID: slot, EnvelopeID: strings.Repeat("a", 32), Ciphertext: bytes.Repeat([]byte{32}, 4096), AckTokenHash: hex.EncodeToString(h[:]), CoarseExpireAt: (time.Now().Unix()/86400 + 1) * 86400}
	if err = s.Put(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if err = s.Put(t.Context(), e); err != nil {
		t.Fatal("idempotent put", err)
	}
	copy := e
	copy.Ciphertext = bytes.Clone(e.Ciphertext)
	copy.Ciphertext[0]++
	if err = s.Put(t.Context(), copy); !errors.Is(err, ErrInvalid) {
		t.Fatal("overwrite", err)
	}
	s, err = OpenSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Pull(t.Context(), slot, "", 1)
	if err != nil || len(v) != 1 || !bytes.Equal(v[0].Ciphertext, e.Ciphertext) {
		t.Fatal("lost sealed record", err)
	}
	if out, err := s.Pull(t.Context(), slot, e.EnvelopeID, 1); err != nil || len(out) != 0 {
		t.Fatal("cursor", err)
	}
	if err = s.Ack(t.Context(), slot, e.EnvelopeID, make([]byte, 32)); !errors.Is(err, ErrAckDenied) {
		t.Fatal("wrong token", err)
	}
	if err = s.Ack(t.Context(), slot, e.EnvelopeID, token); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.Pull(t.Context(), slot, "", 1); err != nil || len(out) != 0 {
		t.Fatal("ack did not persist", err)
	}
}

func TestSlotRPCFrame(t *testing.T) {
	var b bytes.Buffer
	input := slotRequest{Op: "pull", Slot: strings.Repeat("a", 64), Limit: 16}
	if err := writeSlotFrame(&b, rpcRequestMax, input); err != nil {
		t.Fatal(err)
	}
	var output slotRequest
	if err := readSlotFrame(&b, rpcRequestMax, &output); err != nil || input.Op != output.Op || input.Slot != output.Slot || input.Limit != output.Limit {
		t.Fatal(output, err)
	}
	if err := readSlotFrame(bytes.NewReader([]byte{0, 2, 0, 1}), rpcRequestMax, &output); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized frame", err)
	}
}

package node

// F9 (REPORT-4, save-state-first): a crash (or write failure) between the
// two persistence steps must leave a seq GAP — intent persisted, result
// lost — instead of a seq REUSE (result persisted, intent lost). Simulated
// deterministically with a sealer wrapper that fails the cert-file seal
// after the state flush already succeeded.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/sealer"
)

type f9FailCertSealer struct{ inner sealer.Sealer }

func (f f9FailCertSealer) Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error) {
	if label == accountCertLabel {
		return nil, errors.New("f9: simulated cert seal failure")
	}
	return f.inner.Seal(ctx, label, plaintext)
}

func (f f9FailCertSealer) Unseal(ctx context.Context, label string, ciphertext []byte) ([]byte, error) {
	return f.inner.Unseal(ctx, label, ciphertext)
}

func (f f9FailCertSealer) BackendName() string { return f.inner.BackendName() }

func TestNodeAccountF9CrashWindowNoSeqReuse(t *testing.T) {
	dir := t.TempDir()
	n := newSeqTestNode(t, dir)

	// Create root B via recover: its own device cert takes seq 1, counter 2.
	bAcc, err := identity.GenerateAccount("Bob")
	if err != nil {
		t.Fatal(err)
	}
	codeB, err := bAcc.RecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	seqTestReq(t, n, http.MethodPost, "/api/account/recover",
		`{"recovery_code":"`+codeB+`","display_name":"Bob"}`)
	st := seqTestAccountStatus(t, n)
	if st["account_id"] != bAcc.AccountID || seqTestNum(t, st["next_seq"], "after create B") != 2 {
		t.Fatalf("baseline B state wrong: %+v", st)
	}

	// Arm the cert-file seal failure (the state seal still succeeds).
	n.account.mu.Lock()
	n.account.seal = f9FailCertSealer{inner: n.account.seal}
	n.account.mu.Unlock()

	// Recover B again: the intent flush (B:3) succeeds, the cert write fails.
	seqTestReq(t, n, http.MethodPost, "/api/account/recover",
		`{"recovery_code":"`+codeB+`","display_name":"Bob","replace":true}`)

	// Crash-equivalent: reopen; the persisted counter must show the intent.
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	n2 := newSeqTestNode(t, dir)
	st = seqTestAccountStatus(t, n2)
	if seqTestNum(t, st["next_seq"], "after failed cert save") != 3 {
		t.Fatalf("counter must persist the intent (3), not reuse the seq (2): next_seq=%v", st["next_seq"])
	}

	// The next issued cert takes seq 3 — the failed save's seq 2 is a gap,
	// never reused.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := seqTestReq(t, n2, http.MethodPost, "/api/account/device/issue",
		`{"device_pubkey":"`+base64.RawURLEncoding.EncodeToString(pub)+`","device_name":"Phone"}`)
	secCert, _ := issued["cert"].(map[string]any)
	if seqTestNum(t, secCert["seq"], "issued cert seq") != 3 {
		t.Fatalf("issued cert reused a seq: %v", secCert["seq"])
	}
}

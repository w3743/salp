package node

// SALP-M8 item 4 (docs/audit/REPORT-2-修补方案.md §2.1): nextSeq is
// persisted per account root instead of per device slot. Switching roots on
// one device must resume each root's own seq space (no leak, no reset),
// legacy flat state files must migrate, and the per-root entry must win
// over the legacy flat counter on load.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/sealer"
)

func TestAccountStoreSeqPerRootSwitching(t *testing.T) {
	ctx := context.Background()
	s := &accountStore{}
	a := &identity.AccountIdentity{AccountID: "acct-a"}
	b := &identity.AccountIdentity{AccountID: "acct-b"}
	c := &identity.AccountIdentity{AccountID: "acct-c"}

	s.account = a
	s.nextSeq = 5
	if err := s.saveStateLocked(ctx); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	if s.seqByRoot["acct-a"] != 5 {
		t.Fatalf("save did not flush live counter to root: %+v", s.seqByRoot)
	}

	// Switching to an unseen root starts its own space at 1.
	s.setAccountLocked(b)
	if s.nextSeq != 1 {
		t.Fatalf("unseen root must start at 1, got %d", s.nextSeq)
	}
	s.nextSeq = 3
	if err := s.saveStateLocked(ctx); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	// Switching back resumes the previous root's counter.
	s.setAccountLocked(a)
	if s.nextSeq != 5 {
		t.Fatalf("root-a counter must resume at 5, got %d", s.nextSeq)
	}
	// A third root gets its own space; b's entry survives.
	s.setAccountLocked(c)
	if s.nextSeq != 1 {
		t.Fatalf("unseen root-c must start at 1, got %d", s.nextSeq)
	}
	if s.seqByRoot["acct-b"] != 3 {
		t.Fatalf("root-b entry lost: %+v", s.seqByRoot)
	}
}

func newSeqTestNode(t *testing.T, dir string) *Node {
	t.Helper()
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(context.Background()) })
	return n
}

func seqTestReq(t *testing.T, n *Node, method, path, body string) map[string]any {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
	}
	r.RemoteAddr = "127.0.0.1:10101"
	r.Header.Set("X-Salp-CSRF", n.csrf)
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%s %s: got %d want 200: %s", method, path, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return out
}

func seqTestAccountStatus(t *testing.T, n *Node) map[string]any {
	t.Helper()
	return seqTestReq(t, n, http.MethodGet, "/api/account", "")
}

func seqTestNum(t *testing.T, v any, what string) uint64 {
	t.Helper()
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("%s: not a number: %#v", what, v)
	}
	return uint64(f)
}

func TestNodeAccountSeqPersistedPerRoot(t *testing.T) {
	dir := t.TempDir()
	n := newSeqTestNode(t, dir)

	// Create root account A: its own device cert takes seq 1, counter 2.
	created := seqTestReq(t, n, http.MethodPost, "/api/account/create", `{"display_name":"Alice","device_name":"Laptop"}`)
	accountA, _ := created["account_id"].(string)
	codeA, _ := created["recovery_code"].(string)
	if accountA == "" || codeA == "" {
		t.Fatalf("unexpected create response: %+v", created)
	}
	st := seqTestAccountStatus(t, n)
	if st["account_id"] != accountA {
		t.Fatalf("account_id = %v", st["account_id"])
	}
	certA, _ := st["device_cert"].(map[string]any)
	if seqTestNum(t, certA["seq"], "create cert seq") != 1 || seqTestNum(t, st["next_seq"], "after create") != 2 {
		t.Fatalf("create seq space wrong: cert=%+v next_seq=%v", certA, st["next_seq"])
	}

	// Issue a device cert for a secondary device: seq 2, counter 3.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := seqTestReq(t, n, http.MethodPost, "/api/account/device/issue",
		`{"device_pubkey":"`+base64.RawURLEncoding.EncodeToString(pub)+`","device_name":"Phone"}`)
	secCert, _ := issued["cert"].(map[string]any)
	if seqTestNum(t, secCert["seq"], "issued cert seq") != 2 {
		t.Fatalf("issued cert seq = %v", secCert["seq"])
	}
	if seqTestNum(t, seqTestAccountStatus(t, n)["next_seq"], "after issue") != 3 {
		t.Fatal("counter not 3 after issue")
	}

	// Recover a different root B on the same device: B starts its own space
	// (its device cert takes seq 1), not A's counter 3.
	bAcc, err := identity.GenerateAccount("Bob")
	if err != nil {
		t.Fatal(err)
	}
	codeB, err := bAcc.RecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	seqTestReq(t, n, http.MethodPost, "/api/account/recover",
		`{"recovery_code":"`+codeB+`","display_name":"Bob","replace":true}`)
	st = seqTestAccountStatus(t, n)
	if st["account_id"] != bAcc.AccountID {
		t.Fatalf("recovered account_id = %v want %s", st["account_id"], bAcc.AccountID)
	}
	certB, _ := st["device_cert"].(map[string]any)
	if seqTestNum(t, certB["seq"], "B cert seq") != 1 || seqTestNum(t, st["next_seq"], "after recover B") != 2 {
		t.Fatalf("root B did not start its own seq space: cert=%+v next_seq=%v", certB, st["next_seq"])
	}

	// Recover root A again: A's own seq space resumes (counter was 3, so
	// A's recovery cert takes seq 3), proving per-root persistence.
	seqTestReq(t, n, http.MethodPost, "/api/account/recover",
		`{"recovery_code":"`+codeA+`","display_name":"Alice","replace":true}`)
	st = seqTestAccountStatus(t, n)
	if st["account_id"] != accountA {
		t.Fatalf("re-recovered account_id = %v want %s", st["account_id"], accountA)
	}
	certA2, _ := st["device_cert"].(map[string]any)
	if seqTestNum(t, certA2["seq"], "A resumed cert seq") != 3 || seqTestNum(t, st["next_seq"], "after recover A") != 4 {
		t.Fatalf("root A seq space did not resume: cert=%+v next_seq=%v", certA2, st["next_seq"])
	}

	// Persistence: reopening the same data dir restores A's counter.
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	n2 := newSeqTestNode(t, dir)
	st = seqTestAccountStatus(t, n2)
	if st["account_id"] != accountA || seqTestNum(t, st["next_seq"], "reopened next_seq") != 4 {
		t.Fatalf("reopened state wrong: %+v", st)
	}
}

func TestNodeAccountSeqLegacyStateMigrates(t *testing.T) {
	dir := t.TempDir()
	n := newSeqTestNode(t, dir)
	seqTestReq(t, n, http.MethodPost, "/api/account/create", `{"display_name":"Alice","device_name":"Laptop"}`)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seqTestReq(t, n, http.MethodPost, "/api/account/device/issue",
		`{"device_pubkey":"`+base64.RawURLEncoding.EncodeToString(pub)+`","device_name":"Phone"}`)
	if seqTestNum(t, seqTestAccountStatus(t, n)["next_seq"], "pre-legacy next_seq") != 3 {
		t.Fatal("baseline counter not 3")
	}

	// Simulate a pre-M8 state file: flat next_seq only, no per-root map.
	seal := n.account.seal
	statePath := filepath.Join(n.account.dir, accountStateFile)
	legacy, err := json.Marshal(persistedAccountState{NextSeq: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sealer.AtomicWriteSealedFile(context.Background(), seal, statePath, accountStateLabel, legacy, 0o600); err != nil {
		t.Fatalf("write legacy state: %v", err)
	}

	// The legacy flat counter is honored for the loaded root.
	n2 := newSeqTestNode(t, dir)
	if seqTestNum(t, seqTestAccountStatus(t, n2)["next_seq"], "legacy next_seq") != 7 {
		t.Fatal("legacy flat counter not honored")
	}

	// Issuing attributes the counter to the root's map entry.
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := seqTestReq(t, n2, http.MethodPost, "/api/account/device/issue",
		`{"device_pubkey":"`+base64.RawURLEncoding.EncodeToString(pub2)+`","device_name":"Tablet"}`)
	secCert, _ := issued["cert"].(map[string]any)
	if seqTestNum(t, secCert["seq"], "legacy-path cert seq") != 7 {
		t.Fatalf("issued cert seq = %v want 7", secCert["seq"])
	}
	if seqTestNum(t, seqTestAccountStatus(t, n2)["next_seq"], "after legacy issue") != 8 {
		t.Fatal("counter not 8 after legacy issue")
	}

	// Reopening prefers the per-root entry over the (now stale) flat field.
	if err := n2.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	n3 := newSeqTestNode(t, dir)
	if seqTestNum(t, seqTestAccountStatus(t, n3)["next_seq"], "reopened next_seq") != 8 {
		t.Fatal("per-root entry did not win on reopen")
	}
}

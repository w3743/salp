package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKeypair(t *testing.T) (pubB64, privB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(priv)
}

func signTestTransfer(t *testing.T, tr ContributionTransfer, privB64 string) ContributionTransfer {
	t.Helper()
	sig, err := SignBytesB64(privB64, CanonicalTransferBytes(tr))
	if err != nil {
		t.Fatal(err)
	}
	tr.SigB64 = sig
	return tr
}

func serveTestPipe(t *testing.T, svc *Service) (net.Conn, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Serve(ctx, c2) }()
	cleanup := func() {
		cancel()
		_ = c1.Close()
		<-done
	}
	return c1, cleanup
}

func TestServiceSignedTransferStreamAndHTTP(t *testing.T) {
	fromPub, fromPriv := testKeypair(t)
	toPub, toPriv := testKeypair(t)

	l := NewLedger()
	if err := l.Credit(fromPub, 500); err != nil {
		t.Fatal(err)
	}
	svc := NewService(l)
	svc.ConfigureAckSigner(toPub, func(msg []byte) (string, error) {
		return SignBytesB64(toPriv, msg)
	})

	tr := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "tx-1", FromPub: fromPub, ToPub: toPub,
		AmountCents: 120, Timestamp: time.Now().Unix(),
	}, fromPriv)

	c1, cleanup := serveTestPipe(t, svc)
	resp, err := SendTransfer(c1, tr)
	if err != nil || resp["ok"] != true {
		cleanup()
		t.Fatalf("transfer stream failed: %+v %v", resp, err)
	}
	// Verify recipient co-signed XAK2 ack bound to tr.Timestamp.
	ackRaw, err := json.Marshal(resp["ack"])
	if err != nil || string(ackRaw) == "null" {
		cleanup()
		t.Fatalf("expected ack in response, got %+v", resp)
	}
	var ack ContributionTransferAck
	if err := json.Unmarshal(ackRaw, &ack); err != nil {
		cleanup()
		t.Fatalf("decode ack: %v", err)
	}
	if err := ack.VerifyForTransfer(tr); err != nil {
		cleanup()
		t.Fatalf("verify ack: %v", err)
	}
	cleanup()
	if l.Balance(toPub) != 120 || l.Balance(fromPub) != 380 {
		t.Fatalf("unexpected balances: to=%d from=%d", l.Balance(toPub), l.Balance(fromPub))
	}

	req := httptest.NewRequest(http.MethodGet, "/p/ledger/api/balance?peer="+toPub, nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "120") {
		t.Fatalf("http balance: %d %s", rec.Code, rec.Body.String())
	}
}

// Ported from audit PoC TestReplaySameTransferNCredited (inverted assertions).
func TestReplaySameTransferRejectedAndPersisted(t *testing.T) {
	fromPub, fromPriv := testKeypair(t)
	toPub, _ := testKeypair(t)
	storeDir := t.TempDir()

	l := NewLedger()
	if err := l.Credit(fromPub, 3*MaxContributionTransferCents); err != nil {
		t.Fatal(err)
	}
	svc := NewService(l)
	if err := svc.ConfigureStore(storeDir); err != nil {
		t.Fatal(err)
	}
	conn, cleanup := serveTestPipe(t, svc)
	defer cleanup()

	now := time.Now().Unix()
	tr := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "same-id-1", FromPub: fromPub, ToPub: toPub,
		AmountCents: MaxContributionTransferCents, Timestamp: now,
	}, fromPriv)

	resp, err := SendTransfer(conn, tr)
	if err != nil || resp["ok"] != true {
		t.Fatalf("first submission failed: %+v %v", resp, err)
	}
	// Replay identical signed frame twice: both must be rejected.
	for i := 2; i <= 3; i++ {
		resp, err := SendTransfer(conn, tr)
		if err != nil {
			t.Fatalf("replay %d err: %v", i, err)
		}
		if resp["ok"] != false || !strings.Contains(fmt.Sprint(resp["error"]), "replayed") {
			t.Fatalf("replay %d should be rejected as replayed, got %+v", i, resp)
		}
	}
	// Re-signing same TransferID with a different amount must also be rejected.
	resigned := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "same-id-1", FromPub: fromPub, ToPub: toPub,
		AmountCents: 1, Timestamp: now,
	}, fromPriv)
	resp, err = SendTransfer(conn, resigned)
	if err != nil || resp["ok"] != false || !strings.Contains(fmt.Sprint(resp["error"]), "replayed") {
		t.Fatalf("resigned same TransferID should be rejected as replayed: %+v %v", resp, err)
	}
	if got := l.Balance(toPub); got != MaxContributionTransferCents {
		t.Fatalf("receiver credited %d, want %d", got, MaxContributionTransferCents)
	}

	// Simulate restart: new Service backed by the same storeDir must still reject replay.
	lRestart := NewLedger()
	_ = lRestart.Credit(fromPub, MaxContributionTransferCents)
	svcRestart := NewService(lRestart)
	if err := svcRestart.ConfigureStore(storeDir); err != nil {
		t.Fatalf("reload store: %v", err)
	}
	conn2, cleanup2 := serveTestPipe(t, svcRestart)
	defer cleanup2()
	resp, err = SendTransfer(conn2, tr)
	if err != nil || resp["ok"] != false || !strings.Contains(fmt.Sprint(resp["error"]), "replayed") {
		t.Fatalf("post-restart replay should be rejected: %+v %v", resp, err)
	}
	if lRestart.Balance(toPub) != 0 {
		t.Fatalf("post-restart replay credited receiver: %d", lRestart.Balance(toPub))
	}

	// Corrupt store must fail closed.
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, ledgerStateFile), []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewService(NewLedger()).ConfigureStore(corruptDir); err == nil {
		t.Fatal("corrupt dedup store must fail closed")
	}

	// Skew window bound: ts outside ±600s rejected.
	stale := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "stale-id", FromPub: fromPub, ToPub: toPub,
		AmountCents: 1, Timestamp: now - ContributionTransferSkew - 1,
	}, fromPriv)
	resp, err = SendTransfer(conn, stale)
	if err != nil || resp["ok"] != false {
		t.Fatalf("stale transfer should be rejected: %+v %v", resp, err)
	}
}

func TestFailedTransferDoesNotBurnTransferIDAndDedupCapacityFailsClosed(t *testing.T) {
	fromPub, fromPriv := testKeypair(t)
	toPub, _ := testKeypair(t)

	l := NewLedger()
	svc := NewService(l)
	clock := time.Unix(time.Now().Unix(), 0)
	svc.nowFn = func() time.Time { return clock }
	svc.maxSeen = 1
	svc.seenTTL = time.Hour

	tr1 := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "retry-after-fund", FromPub: fromPub, ToPub: toPub,
		AmountCents: 50, Timestamp: clock.Unix(),
	}, fromPriv)
	// Fails on insufficient balance; must NOT consume TransferID.
	if err := svc.applySignedTransfer(tr1); err == nil {
		t.Fatal("expected insufficient balance failure")
	}
	_ = l.Credit(fromPub, 200)
	if err := svc.applySignedTransfer(tr1); err != nil {
		t.Fatalf("retry after funding failed: %v", err)
	}
	// Dedup store is full (maxSeen=1) with an unexpired entry: fail closed.
	tr2 := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "second-id", FromPub: fromPub, ToPub: toPub,
		AmountCents: 50, Timestamp: clock.Unix(),
	}, fromPriv)
	if err := svc.applySignedTransfer(tr2); err != ErrDedupStoreFull {
		t.Fatalf("expected ErrDedupStoreFull, got %v", err)
	}
	// Advance clock past TTL (and past skew): tr1 expires and tr2 is accepted.
	clock = clock.Add(time.Hour + time.Second)
	tr2 = signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "second-id", FromPub: fromPub, ToPub: toPub,
		AmountCents: 50, Timestamp: clock.Unix(),
	}, fromPriv)
	if err := svc.applySignedTransfer(tr2); err != nil {
		t.Fatalf("expected transfer after expiry prune to succeed, got %v", err)
	}
}

// Ported from audit PoC TestSameTransferCreditedOnTwoNodes.
// Ledgers are per-node with no global settlement (documented in SECURITY.md):
// each node deduplicates independently so the frame credits at most once per node.
func TestSameTransferDedupedIndependentlyOnTwoNodes(t *testing.T) {
	fromPub, fromPriv := testKeypair(t)
	toPub, _ := testKeypair(t)

	node1 := NewLedger()
	node2 := NewLedger()
	_ = node1.Credit(fromPub, 2*MaxContributionTransferCents)
	_ = node2.Credit(fromPub, 2*MaxContributionTransferCents)

	svc1, svc2 := NewService(node1), NewService(node2)
	c1, cleanup1 := serveTestPipe(t, svc1)
	defer cleanup1()
	c2, cleanup2 := serveTestPipe(t, svc2)
	defer cleanup2()

	tr := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "one-signature", FromPub: fromPub, ToPub: toPub,
		AmountCents: MaxContributionTransferCents, Timestamp: time.Now().Unix(),
	}, fromPriv)

	r1, err := SendTransfer(c1, tr)
	if err != nil || r1["ok"] != true {
		t.Fatalf("node1 first: %+v %v", r1, err)
	}
	r2, err := SendTransfer(c2, tr)
	if err != nil || r2["ok"] != true {
		t.Fatalf("node2 first: %+v %v", r2, err)
	}
	// Each independent node must reject replay of the same TransferID.
	if r1Dup, err := SendTransfer(c1, tr); err != nil || r1Dup["ok"] != false {
		t.Fatalf("node1 replay must fail: %+v %v", r1Dup, err)
	}
	if r2Dup, err := SendTransfer(c2, tr); err != nil || r2Dup["ok"] != false {
		t.Fatalf("node2 replay must fail: %+v %v", r2Dup, err)
	}
	if node1.Balance(toPub) != MaxContributionTransferCents || node2.Balance(toPub) != MaxContributionTransferCents {
		t.Fatalf("expected exactly one credit per node: n1=%d n2=%d", node1.Balance(toPub), node2.Balance(toPub))
	}
}

// Ported from audit PoC TestNoPerPeerRateCap (inverted assertions).
func TestPerPairAndPerSenderRateCaps(t *testing.T) {
	fromPub, fromPriv := testKeypair(t)
	l := NewLedger()
	_ = l.Credit(fromPub, 40*MaxContributionTransferCents)
	svc := NewService(l)
	clock := time.Unix(time.Now().Unix(), 0)
	svc.nowFn = func() time.Time { return clock }

	conn, cleanup := serveTestPipe(t, svc)
	defer cleanup()

	okCount, rateLimited := 0, 0
	for i := range 20 {
		tr := signTestTransfer(t, ContributionTransfer{
			Version: 1, TransferID: fmt.Sprintf("pair-%d", i), FromPub: fromPub, ToPub: "bob",
			AmountCents: MaxContributionTransferCents, Timestamp: clock.Unix(),
		}, fromPriv)
		resp, err := SendTransfer(conn, tr)
		if err != nil {
			t.Fatal(err)
		}
		if resp["ok"] == true {
			okCount++
		} else if strings.Contains(fmt.Sprint(resp["error"]), "rate limit") {
			rateLimited++
		}
	}
	if okCount != DefaultMaxTransfersPerPair || rateLimited != 20-DefaultMaxTransfersPerPair {
		t.Fatalf("pair rate cap mismatch: ok=%d limited=%d", okCount, rateLimited)
	}

	// Sender cap across multiple distinct recipients.
	senderOK, senderLimited := 0, 0
	for i := range DefaultMaxTransfersPerSender {
		tr := signTestTransfer(t, ContributionTransfer{
			Version: 1, TransferID: fmt.Sprintf("sender-%d", i), FromPub: fromPub, ToPub: fmt.Sprintf("rcpt-%d", i),
			AmountCents: 1, Timestamp: clock.Unix(),
		}, fromPriv)
		if err := svc.applySignedTransfer(tr); err == nil {
			senderOK++
		} else if err == ErrRateLimited {
			senderLimited++
		} else {
			t.Fatalf("unexpected err: %v", err)
		}
	}
	wantSenderOK := DefaultMaxTransfersPerSender - DefaultMaxTransfersPerPair
	if senderOK != wantSenderOK || senderLimited == 0 {
		t.Fatalf("sender rate cap mismatch: ok=%d limited=%d (want ok=%d)", senderOK, senderLimited, wantSenderOK)
	}

	// Advancing past the window allows transfers again.
	clock = clock.Add(DefaultRateLimitWindow + time.Second)
	afterWindow := signTestTransfer(t, ContributionTransfer{
		Version: 1, TransferID: "after-window", FromPub: fromPub, ToPub: "bob",
		AmountCents: 1, Timestamp: clock.Unix(),
	}, fromPriv)
	if err := svc.applySignedTransfer(afterWindow); err != nil {
		t.Fatalf("expected transfer after rate window to pass, got %v", err)
	}
}

// Ported from audit PoC TestWirePathMoreLenientThanVerify (inverted assertions).
func TestWireEnforcesStrictVerify(t *testing.T) {
	aPub, aPriv := testKeypair(t)
	l := NewLedger()
	_ = l.Credit(aPub, 1000)
	svc := NewService(l)
	conn, cleanup := serveTestPipe(t, svc)
	defer cleanup()
	now := time.Now().Unix()

	cases := []struct {
		name string
		tr   ContributionTransfer
	}{
		{
			name: "version 2 signed",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 2, TransferID: "v2", FromPub: aPub, ToPub: "bob",
				AmountCents: 10, Timestamp: now,
			}, aPriv),
		},
		{
			name: "unsigned version flip",
			tr: func() ContributionTransfer {
				tr := signTestTransfer(t, ContributionTransfer{
					Version: 1, TransferID: "v1-flip", FromPub: aPub, ToPub: "bob",
					AmountCents: 10, Timestamp: now,
				}, aPriv)
				tr.Version = 2
				return tr
			}(),
		},
		{
			name: "self transfer",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "self", FromPub: aPub, ToPub: aPub,
				AmountCents: 10, Timestamp: now,
			}, aPriv),
		},
		{
			name: "empty transfer id",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "", FromPub: aPub, ToPub: "bob",
				AmountCents: 10, Timestamp: now,
			}, aPriv),
		},
		{
			name: "whitespace transfer id",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "   ", FromPub: aPub, ToPub: "bob",
				AmountCents: 10, Timestamp: now,
			}, aPriv),
		},
		{
			name: "oversized transfer id",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: strings.Repeat("x", MaxTransferIDLen+1), FromPub: aPub, ToPub: "bob",
				AmountCents: 10, Timestamp: now,
			}, aPriv),
		},
		{
			name: "zero amount",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "zero", FromPub: aPub, ToPub: "bob",
				AmountCents: 0, Timestamp: now,
			}, aPriv),
		},
		{
			name: "negative amount",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "neg", FromPub: aPub, ToPub: "bob",
				AmountCents: -5, Timestamp: now,
			}, aPriv),
		},
		{
			name: "amount above max",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "too-big", FromPub: aPub, ToPub: "bob",
				AmountCents: MaxContributionTransferCents + 1, Timestamp: now,
			}, aPriv),
		},
		{
			name: "zero timestamp",
			tr: signTestTransfer(t, ContributionTransfer{
				Version: 1, TransferID: "zero-ts", FromPub: aPub, ToPub: "bob",
				AmountCents: 10, Timestamp: 0,
			}, aPriv),
		},
	}

	for _, tc := range cases {
		resp, err := SendTransfer(conn, tc.tr)
		if err != nil {
			t.Fatalf("%s: send err: %v", tc.name, err)
		}
		if resp["ok"] != false {
			t.Fatalf("%s: wire accepted invalid transfer: %+v", tc.name, resp)
		}
	}
	if l.Balance("bob") != 0 || l.Balance(aPub) != 1000 {
		t.Fatalf("invalid transfers mutated balances: a=%d bob=%d", l.Balance(aPub), l.Balance("bob"))
	}
}

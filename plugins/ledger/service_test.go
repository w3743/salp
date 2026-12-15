package ledger

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServiceSignedTransferStreamAndHTTP(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fromPub := base64.RawURLEncoding.EncodeToString(pub)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)

	l := NewLedger()
	if err := l.Credit(fromPub, 500); err != nil {
		t.Fatal(err)
	}
	svc := NewService(l)

	tr := ContributionTransfer{
		Version: 1, TransferID: "tx-1", FromPub: fromPub, ToPub: "bob",
		AmountCents: 120, Timestamp: time.Now().Unix(),
	}
	sig, err := SignBytesB64(privB64, CanonicalTransferBytes(tr))
	if err != nil {
		t.Fatal(err)
	}
	tr.SigB64 = sig

	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- svc.Serve(t.Context(), c2) }()

	resp, err := SendTransfer(c1, tr)
	if err != nil || resp["ok"] != true {
		t.Fatalf("transfer stream failed: %+v %v", resp, err)
	}
	_ = c1.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve exit: %v", err)
	}
	if l.Balance("bob") != 120 || l.Balance(fromPub) != 380 {
		t.Fatalf("unexpected balances: bob=%d from=%d", l.Balance("bob"), l.Balance(fromPub))
	}

	req := httptest.NewRequest(http.MethodGet, "/p/ledger/api/balance?peer=bob", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "120") {
		t.Fatalf("http balance: %d %s", rec.Code, rec.Body.String())
	}
}

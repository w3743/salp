package node

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/plugins/ledger"
)

func TestBuiltinLedgerStoreAndAckSignerWiring(t *testing.T) {
	dataDir := t.TempDir()
	sender, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}

	b1 := buildBuiltinBundle(recipient, nil, nil)
	if err := b1.configureStores(dataDir); err != nil {
		t.Fatalf("configureStores 1: %v", err)
	}
	if err := b1.Ledger.Ledger.Credit(sender.SignPublic, 100); err != nil {
		t.Fatal(err)
	}

	tr := ledger.ContributionTransfer{
		Version:     1,
		TransferID:  "node-persist-tx-1",
		FromPub:     sender.SignPublic,
		ToPub:       recipient.SignPublic,
		AmountCents: 40,
		Timestamp:   time.Now().Unix(),
	}
	sig, err := ledger.SignBytesB64(sender.SignPrivate, ledger.CanonicalTransferBytes(tr))
	if err != nil {
		t.Fatal(err)
	}
	tr.SigB64 = sig

	send := func(svc *ledger.Service) map[string]any {
		t.Helper()
		c1, c2 := net.Pipe()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- svc.Serve(ctx, c2) }()
		resp, err := ledger.SendTransfer(c1, tr)
		cancel()
		_ = c1.Close()
		<-done
		if err != nil {
			t.Fatalf("SendTransfer: %v", err)
		}
		return resp
	}

	resp := send(b1.Ledger)
	if resp["ok"] != true {
		t.Fatalf("first transfer failed: %+v", resp)
	}
	ackRaw, err := json.Marshal(resp["ack"])
	if err != nil || string(ackRaw) == "null" {
		t.Fatalf("expected recipient ack from wired bundle, got %+v", resp)
	}
	var ack ledger.ContributionTransferAck
	if err := json.Unmarshal(ackRaw, &ack); err != nil {
		t.Fatal(err)
	}
	if err := ack.VerifyForTransfer(tr); err != nil {
		t.Fatalf("ack verification failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "plugins", "ledger", "transfers.json")); err != nil {
		t.Fatalf("expected persisted transfers.json: %v", err)
	}

	// Rebuild bundle against the same dataDir to simulate restart.
	b2 := buildBuiltinBundle(recipient, nil, nil)
	if err := b2.configureStores(dataDir); err != nil {
		t.Fatalf("configureStores 2: %v", err)
	}
	if err := b2.Ledger.Ledger.Credit(sender.SignPublic, 100); err != nil {
		t.Fatal(err)
	}
	resp2 := send(b2.Ledger)
	if resp2["ok"] != false {
		t.Fatalf("expected replay after restart to be rejected, got %+v", resp2)
	}
	if got := b2.Ledger.Ledger.Balance(recipient.SignPublic); got != 0 {
		t.Fatalf("replayed transfer credited recipient on restart: %d", got)
	}
}

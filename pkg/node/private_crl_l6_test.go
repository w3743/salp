package node

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/w3743/salp/pkg/identity"
)

func TestPrivateCRLSealedSequenceRejectsSilentReset(t *testing.T) {
	victim := testDevice(t)
	d, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close(t.Context()) })
	d.fabric = loopbackOverlayBackend{}
	d.fabricIPv4 = "100.64.82.2"
	p, err := createPrivateNetwork(d, "CRL")
	if err != nil {
		t.Fatal(err)
	}
	root, err := decode32(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(root[:])
	c, err := d.openPrivateCRL(p, root[:], trust)
	if err != nil {
		t.Fatal(err)
	}
	oldRaw := c.raw
	key, _ := decode32(victim.SignPublic)
	if seq, err := c.revoke(key, p.Issuer); err != nil || seq != 1 {
		t.Fatalf("revocation %d %v", seq, err)
	}
	cpath := filepath.Join(d.cfg.DataDir, "private-crl-"+p.ID+".signed")
	// The sealed sequence now remembers one revocation.
	p.CRLSeq = 1
	// A regressed replacement file is refused.
	if err := os.WriteFile(cpath, oldRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.openPrivateCRL(p, root[:], trust); err == nil {
		t.Fatal("regressed CRL file accepted against sealed sequence 1")
	}
	// A deleted file is refused while the sealed sequence remembers revocations.
	if err := os.Remove(cpath); err != nil {
		t.Fatal(err)
	}
	if _, err := d.openPrivateCRL(p, root[:], trust); err == nil {
		t.Fatal("missing CRL file accepted while sealed sequence is 1")
	}
	// The operator confirmation is durable: the sealed profile follows the
	// accepted empty baseline.
	d.cfg.AllowCRLReset = true
	if _, err := d.openPrivateCRL(p, root[:], trust); err != nil {
		t.Fatalf("confirmed reset rejected: %v", err)
	}
	d.cfg.AllowCRLReset = false
	blob, err := os.ReadFile(meshPath(d.cfg.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := d.sealer.Unseal(context.Background(), meshLabel, blob)
	if err != nil {
		t.Fatal(err)
	}
	var pn privateNetwork
	if err := json.Unmarshal(raw, &pn); err != nil {
		t.Fatal(err)
	}
	if pn.CRLSeq != 0 {
		t.Fatalf("confirmed reset not durable: sealed sequence %d", pn.CRLSeq)
	}
	// Plain opens against the sealed profile now succeed; the file is still
	// missing, which with sealed sequence 0 is the empty baseline.
	if _, err := os.Stat(cpath); !os.IsNotExist(err) {
		t.Fatalf("CRL file state after reset: %v", err)
	}
	if _, err := d.openPrivateCRL(pn, root[:], trust); err != nil {
		t.Fatalf("post-reset missing-file open rejected: %v", err)
	}
}

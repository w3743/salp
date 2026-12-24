package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/w3743/salp/pkg/identity"
)

func TestPrivateCRLSealedSequenceRejectsSilentReset(t *testing.T) {
	owner, victim := testDevice(t), testDevice(t)
	d := &Node{ident: owner, fabricIPv4: "100.64.82.2", fabric: loopbackOverlayBackend{}, cfg: Config{DataDir: t.TempDir(), OverlayPort: 8800}}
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
	// Sealed sequence now remembers one revocation.
	p.CRLSeq = 1
	// Deleted file: refuse to sign an empty CRL silently.
	if err := os.Remove(cpath); err != nil {
		t.Fatal(err)
	}
	if _, err := d.openPrivateCRL(p, root[:], trust); err == nil {
		t.Fatal("missing CRL file accepted while sealed sequence is 1")
	}
	// Operator confirmation re-arms the empty baseline.
	d.cfg.AllowCRLReset = true
	if _, err := d.openPrivateCRL(p, root[:], trust); err != nil {
		t.Fatalf("confirmed reset rejected: %v", err)
	}
	d.cfg.AllowCRLReset = false
	// A regressed replacement file is refused too.
	if err := os.WriteFile(cpath, oldRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.openPrivateCRL(p, root[:], trust); err == nil {
		t.Fatal("regressed CRL file accepted against sealed sequence 1")
	}
	// The rejection is stable across repeated opens.
	if _, err := d.openPrivateCRL(p, root[:], trust); err == nil {
		t.Fatal("regressed rejection not stable")
	}
	d.cfg.AllowCRLReset = true
	if _, err := d.openPrivateCRL(p, root[:], trust); err != nil {
		t.Fatalf("confirmed reset over regressed file rejected: %v", err)
	}
}

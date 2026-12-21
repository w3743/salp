// PoC4: Account device revocation is write-only.
// RevokeDevice signs a DeviceRevocation and it is persisted/served by
// /api/account, but NO production code path enforces it: VerifyDeviceCert has
// no revocation input, VerifyDeviceRevocation has zero non-test callers, and
// revocations are never gossiped (public_group_sync frames carry no revocation
// field). A revoked device therefore keeps full account-group membership for
// the rest of its 365-day certificate validity.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func main() {
	fail := 0
	report := func(name string, ok bool, detail string) {
		status := "OK  "
		if !ok {
			status = "FAIL"
			fail++
		}
		fmt.Printf("[%s] %s: %s\n", status, name, detail)
	}

	acc, _ := identity.GenerateAccount("Owner")
	accPub, _ := acc.Ed25519PublicKey()
	dev, _ := identity.GenerateNodeIdentity()
	devPub, _ := dev.PublicKey()

	cert, _ := acc.IssueDeviceCert(devPub, "LostLaptop", 1, 365*24*time.Hour)
	now := time.Now()
	report("cert valid before revocation", identity.VerifyDeviceCert(cert, accPub, now) == nil, "")

	rev, _ := acc.RevokeDevice(cert.PeerID, 2, "lost laptop")
	report("revocation signed", identity.VerifyDeviceRevocation(rev, accPub) == nil, fmt.Sprintf("seq=%d peer=%s", rev.Seq, rev.PeerID[:8]))

	// The revoked cert STILL verifies — VerifyDeviceCert takes no revocation set.
	report("revoked cert still verifies (unenforced)",
		identity.VerifyDeviceCert(cert, accPub, now) == nil,
		"VerifyDeviceCert(cert, accPub, now) == nil after RevokeDevice")

	// Roster-style check (node verifiedAccountID): VerifyDeviceCert(cert, nil, now)
	// — expected account key nil, as used by public_group_sync.go:124 — also passes.
	report("roster account-ID attribution still accepts revoked cert",
		identity.VerifyDeviceCert(cert, nil, now) == nil,
		"public_group_sync.verifiedAccountID would keep AccountID on the revoked device")

	// Even months later, inside the 365-day window:
	report("revoked cert still verifies 300 days later",
		identity.VerifyDeviceCert(cert, accPub, now.Add(300*24*time.Hour)) == nil, "")

	// Re-bind of the revoked cert by the device itself also succeeds (bind only
	// checks VerifyDeviceCert + peer-id match, node/account.go handleAccountDeviceBind).
	report("revoked cert re-binds cleanly",
		identity.VerifyDeviceCert(cert, nil, now) == nil, "")

	_ = base64.StdEncoding
	_ = ed25519.PublicKey(nil)
	_ = rand.Reader
	if fail > 0 {
		os.Exit(1)
	}
}

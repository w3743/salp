// PoC6: Enrollment-service revocation is FAIL-OPEN on stale/unknown revocation
// state. VerifyEnrollmentServiceGrant only consults RevokedDevicePubs when
// rev.Status == Synced (verify.go). If the signed AdminRevocationList has
// expired (stale) or was never loaded (unknown), the check is skipped entirely
// — even when the enrollment service's OWN signing key sits in the revoked
// device list. HandleJoin then keeps issuing 30-day member certs indefinitely.
// Contrast: VerifyNetworkAdmin fail-CLOSES on the same states (verify.go step 6).
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"

	"github.com/w3743/salp/pkg/netauth"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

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

	const now = int64(1800000000)

	dk, _ := mlkem.GenerateKey768()
	dhPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	sp := netauth.SegmentPublic{
		Version: 2, SignPubB64: b64(rootPub),
		KEMEncapB64: b64(dk.EncapsulationKey().Bytes()),
		DHPubB64:    b64(dhPriv.PublicKey().Bytes()),
	}
	segStr, _ := netauth.EncodeSegmentPub(sp)
	netID, _ := netauth.NetworkIDFromSegmentPub(segStr)

	svcPubB, svcPrivB, _ := ed25519.GenerateKey(rand.Reader)
	svcPub := b64(svcPubB)

	esg := netauth.EnrollmentServiceGrant{
		Version: netauth.EnrollGrantVersion, GrantID: "esg0123456789abcdef0123456789ab",
		NetworkID: netID, ServiceSignPub: svcPub, AllowedRole: string(netauth.PrincipalMember),
		GrantSeq: 1, IssuedAt: now - 60, NotBefore: now - 60, ExpiresAt: now + 6*86400,
		IssuerRootPub: b64(rootPub),
	}
	esg.RootSigB64 = b64(ed25519.Sign(rootPriv, netauth.CanonicalEnrollGrantBytes(esg)))
	esg.RootCosigs = []netauth.RootCosig{{SignerPubB64: b64(rootPub), SigB64: esg.RootSigB64}}

	// Revocation list that EXPLICITLY revokes the enrollment service key, but
	// has already expired (ExpiresAt < now) => revocationStateLocked => Stale.
	rev := netauth.AdminRevocationList{
		Version: netauth.AdminRevocationVersion, NetworkID: netID, RevocationSeq: 1,
		RevokedDevicePubs: []string{svcPub}, // service key revoked!
		UpdatedAt:         now - 86400,
		ExpiresAt:         now - 3600, // expired one hour ago
	}
	rev.RootSigB64 = b64(ed25519.Sign(rootPriv, netauth.CanonicalAdminRevocationBytes(rev)))
	rev.RootCosigs = []netauth.RootCosig{{SignerPubB64: b64(rootPub), SigB64: rev.RootSigB64}}

	// Sanity: the list itself is verified stale, not invalid.
	if _, err := netauth.VerifyAdminRevocationList(
		netauth.TrustedNetwork{NetworkID: netID, SegmentPub: segStr}, rev, 0, now, netauth.DefaultClockSkewSeconds); err == nil {
		report("revocation list detected stale (precondition)", false, "expected stale error")
	} else {
		report("revocation list detected stale (precondition)", true, err.Error())
	}

	svc, err := netauth.NewEnrollService(netauth.EnrollServiceConfig{
		Network:         netauth.TrustedNetwork{NetworkID: netID, SegmentPub: segStr, DisplayName: "alpha-net"},
		ServiceSignPub:  svcPub,
		ServiceSignPriv: b64(svcPrivB),
		Grant:           esg,
		Revocation:      &rev, // stale, revokes the service key
	})
	if err != nil {
		panic(err)
	}

	tok := "secret-bearer-token-value-123456"
	inv := netauth.JoinInvite{
		Version: netauth.JoinInviteVersion, InviteID: "inv-001", NetworkID: netID,
		NetworkName: "alpha-net", SegmentPub: segStr, Role: string(netauth.PrincipalMember),
		ServiceSignPub: svcPub, Token: tok, TokenHash: netauth.HashInviteToken(tok),
		MaxUses: 5, IssuedAt: now - 30, ExpiresAt: now + 600,
	}
	inv.RootSigB64 = b64(ed25519.Sign(rootPriv, netauth.CanonicalJoinInviteBytes(inv)))
	inv.RootCosigs = []netauth.RootCosig{{SignerPubB64: b64(rootPub), SigB64: inv.RootSigB64}}
	if err := svc.RegisterInvite(netauth.EnrollInviteRecord{
		InviteID: inv.InviteID, NetworkID: inv.NetworkID, TokenHash: inv.TokenHash,
		MaxUses: inv.MaxUses, IssuedAt: inv.IssuedAt, ExpiresAt: inv.ExpiresAt,
	}); err != nil {
		panic(err)
	}

	devPub, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	req := netauth.EnrollJoinRequest{
		Version: 1, InviteID: inv.InviteID, NetworkID: inv.NetworkID,
		Token: tok, TokenHash: inv.TokenHash,
		DeviceSignPub: b64(devPub), DeviceKEMPub: "kem-x", DeviceDHPub: "dh-x",
		Alias: "joiner", Timestamp: now, Nonce: "nonce-1",
	}
	req.DeviceSigB64, _ = netauth.SignDeviceOperation(b64(devPriv), netauth.EnrollJoinDomain, netauth.CanonicalEnrollRequestBytes(req))

	code, _, eErr := svc.HandleJoin(req, now)
	report("REVOKED service key still issues member certs (fail-open on stale revocation)",
		code == http.StatusOK && eErr == nil,
		fmt.Sprintf("code=%d err=%v", code, eErr))

	// Contrast: same list FRESH => the revoked service key is caught.
	rev2 := rev
	rev2.ExpiresAt = now + 3600
	rev2.RootSigB64 = b64(ed25519.Sign(rootPriv, netauth.CanonicalAdminRevocationBytes(rev2)))
	rev2.RootCosigs = []netauth.RootCosig{{SignerPubB64: b64(rootPub), SigB64: rev2.RootSigB64}}
	svc2, err := netauth.NewEnrollService(netauth.EnrollServiceConfig{
		Network:         netauth.TrustedNetwork{NetworkID: netID, SegmentPub: segStr, DisplayName: "alpha-net"},
		ServiceSignPub:  svcPub,
		ServiceSignPriv: b64(svcPrivB),
		Grant:           esg,
		Revocation:      &rev2, // fresh, revokes the service key
	})
	if err != nil {
		panic(err)
	}
	_ = svc2.RegisterInvite(netauth.EnrollInviteRecord{
		InviteID: inv.InviteID, NetworkID: inv.NetworkID, TokenHash: inv.TokenHash,
		MaxUses: inv.MaxUses, IssuedAt: inv.IssuedAt, ExpiresAt: inv.ExpiresAt,
	})
	req2 := req
	req2.Timestamp = now + 1
	req2.DeviceSignPub = b64(devPub)
	req2.DeviceSigB64, _ = netauth.SignDeviceOperation(b64(devPriv), netauth.EnrollJoinDomain, netauth.CanonicalEnrollRequestBytes(req2))
	code2, _, eErr2 := svc2.HandleJoin(req2, now+1)
	report("fresh revocation list DOES catch the revoked service key",
		code2 == http.StatusForbidden && eErr2 != nil && eErr2.Code == "service_revoked",
		fmt.Sprintf("code=%d err=%v", code2, eErr2))

	if fail > 0 {
		os.Exit(1)
	}
}

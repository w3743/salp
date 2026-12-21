package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestAdmissionRenewalHelpers(t *testing.T) {
	now := time.Unix(1_766_000_000, 0)
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	member := testDevice(t)
	netProf := privateNetwork{
		ID:     "salp-0123456789abcdef0123456789abcdef",
		Root:   b64.EncodeToString(rootPub),
		Issuer: rootPriv.Seed(),
	}

	// Fresh 30-day cert does not need renewal.
	cert30, err := renewMemberAdmission(netProf, member.SignPublic, 30*24*time.Hour, now)
	if err != nil {
		t.Fatalf("renewMemberAdmission(30d): %v", err)
	}
	cert, err := identity.VerifyAdmissionCert(cert30, rootPub, now)
	if err != nil || cert.NetworkID != netProf.ID || b64.EncodeToString(cert.SubjectPubKey) != member.SignPublic {
		t.Fatalf("VerifyAdmissionCert(30d): cert=%+v err=%v", cert, err)
	}
	need, err := needsAdmissionRenewal(cert30, now, defaultAdmissionRenewWindow)
	if err != nil || need {
		t.Fatalf("fresh 30d cert should not need renewal: need=%v err=%v", need, err)
	}

	// At day 25 (5 days remaining <= 7d window), renewal is triggered.
	need, err = needsAdmissionRenewal(cert30, now.Add(25*24*time.Hour), defaultAdmissionRenewWindow)
	if err != nil || !need {
		t.Fatalf("expected renewal at day 25: need=%v err=%v", need, err)
	}

	// Non-owner (no issuer seed) cannot renew.
	nonOwner := netProf
	nonOwner.Issuer = nil
	if _, err := renewMemberAdmission(nonOwner, member.SignPublic, 30*24*time.Hour, now); err == nil {
		t.Fatal("expected non-owner renewal to fail")
	}

	// Renewed cert is valid beyond the original expiry.
	renewed, err := renewMemberAdmission(netProf, member.SignPublic, 30*24*time.Hour, now.Add(25*24*time.Hour))
	if err != nil {
		t.Fatalf("renewed cert: %v", err)
	}
	cert, err = identity.VerifyAdmissionCert(renewed, rootPub, now.Add(40*24*time.Hour))
	if err != nil || cert.NetworkID != netProf.ID || b64.EncodeToString(cert.SubjectPubKey) != member.SignPublic {
		t.Fatalf("renewed cert should be valid at day 40: cert=%+v err=%v", cert, err)
	}
}

package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/sealer"
)

func TestAccountRecoveryCodeRoundTrip(t *testing.T) {
	acc, err := GenerateAccount("Alice")
	if err != nil {
		t.Fatal(err)
	}
	code, err := acc.RecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, recoveryCodePrefix) {
		t.Fatalf("unexpected recovery code format: %s", code)
	}
	recovered, err := RecoverAccountFromCode(strings.ToLower(code), "Alice Reinstalled")
	if err != nil {
		t.Fatalf("recover failed: %v", err)
	}
	if recovered.AccountID != acc.AccountID || recovered.PublicKey != acc.PublicKey {
		t.Fatalf("recovered account mismatch: got %s want %s", recovered.AccountID, acc.AccountID)
	}

	// Corrupt one character to verify checksum and canonical encoding rejection.
	last := code[len(code)-1]
	replacement := "A"
	if last == 'A' {
		replacement = "B"
	}
	tampered := code[:len(code)-1] + replacement
	if _, err := RecoverAccountFromCode(tampered, ""); err == nil {
		t.Fatal("expected tampered recovery code to fail checksum")
	}
	idx := len(recoveryCodePrefix) + 2
	midReplacement := "A"
	if code[idx] == 'A' {
		midReplacement = "B"
	}
	tamperedMid := code[:idx] + midReplacement + code[idx+1:]
	if _, err := RecoverAccountFromCode(tamperedMid, ""); err == nil {
		t.Fatal("expected tampered middle character to fail checksum")
	}
}

func TestAccountSealedPersistence(t *testing.T) {
	s, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	acc, err := GenerateAccount("Bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.SaveSealed(t.Context(), s, dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSealedAccount(t.Context(), s, dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AccountID != acc.AccountID || loaded.DisplayName != "Bob" {
		t.Fatalf("loaded account mismatch: %+v", loaded)
	}
}

func TestDeviceCertIssueVerifyAndRevoke(t *testing.T) {
	acc, err := GenerateAccount("Owner")
	if err != nil {
		t.Fatal(err)
	}
	otherAcc, err := GenerateAccount("Stranger")
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := otherAcc.Ed25519PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	accPub, err := acc.Ed25519PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	laptopPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	phonePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	laptopCert, err := acc.IssueDeviceCert(laptopPub, "Laptop", 1, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	phoneCert, err := acc.IssueDeviceCert(phonePub, "Phone", 2, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if laptopCert.AccountID != phoneCert.AccountID {
		t.Fatalf("expected same account id for both devices")
	}
	if laptopCert.PeerID == phoneCert.PeerID {
		t.Fatalf("expected distinct peer ids for separate devices")
	}

	now := time.Now()
	if err := VerifyDeviceCert(laptopCert, accPub, now); err != nil {
		t.Fatalf("verify laptop cert: %v", err)
	}
	if err := VerifyDeviceCert(phoneCert, accPub, now); err != nil {
		t.Fatalf("verify phone cert: %v", err)
	}
	if err := VerifyDeviceCert(laptopCert, otherPub, now); err == nil {
		t.Fatal("expected mismatching expected account key to fail")
	}
	if err := VerifyDeviceCert(laptopCert, accPub, now.Add(25*time.Hour)); err == nil {
		t.Fatal("expected expired cert to fail")
	}
	tampered := *laptopCert
	tampered.DeviceName = "Hacked"
	if err := VerifyDeviceCert(&tampered, accPub, now); err == nil {
		t.Fatal("expected tampered cert to fail signature check")
	}

	rev, err := acc.RevokeDevice(laptopCert.PeerID, 3, "lost laptop")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDeviceRevocation(rev, accPub); err != nil {
		t.Fatalf("verify revocation: %v", err)
	}
	if err := VerifyDeviceRevocation(rev, otherPub); err == nil {
		t.Fatal("expected revocation with wrong expected account key to fail")
	}
	tamperedRev := *rev
	tamperedRev.Reason = "other"
	if err := VerifyDeviceRevocation(&tamperedRev, accPub); err == nil {
		t.Fatal("expected tampered revocation to fail signature check")
	}
}

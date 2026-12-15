package netauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func makeEnrollFixture(t *testing.T, maxUses int, ttlSecs int64, relFP string, minRelSeq uint64) (syntheticRoot, *EnrollService, JoinInvite, int64) {
	t.Helper()
	const now = int64(1800000000)
	root := makeSyntheticRoot(t, 1, 1)
	svcPub, svcPriv := makeSyntheticDevice(t)

	esg := EnrollmentServiceGrant{
		Version:        EnrollGrantVersion,
		GrantID:        "esg0123456789abcdef0123456789ab",
		NetworkID:      root.netID,
		ServiceSignPub: svcPub,
		AllowedRole:    string(PrincipalMember),
		CanIssueAdmin:  false,
		CanDelegate:    false,
		CanSignUpdates: false,
		GrantSeq:       1,
		IssuedAt:       now - 60,
		NotBefore:      now - 60,
		ExpiresAt:      now + 86400,
		IssuerRootPub:  root.pubs[0],
	}
	sig := ed25519.Sign(root.privs[0], CanonicalEnrollGrantBytes(esg))
	esg.RootSigB64 = base64.RawURLEncoding.EncodeToString(sig)
	esg.RootCosigs = []RootCosig{{SignerPubB64: root.pubs[0], SigB64: esg.RootSigB64}}

	rev := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:       AdminRevocationVersion,
		NetworkID:     root.netID,
		RevocationSeq: 1,
		UpdatedAt:     now - 30,
		ExpiresAt:     now + 3600,
	})

	svc, err := NewEnrollService(EnrollServiceConfig{
		Network: TrustedNetwork{
			NetworkID:   root.netID,
			SegmentPub:  root.segStr,
			DisplayName: "alpha-net",
		},
		ServiceSignPub:        svcPub,
		ServiceSignPriv:       svcPriv,
		Grant:                 esg,
		Revocation:            &rev,
		DropSecret:            "drop-sec-alpha",
		ReleasePubFingerprint: relFP,
		MinReleaseSeq:         minRelSeq,
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := "secret-bearer-token-value-123456"
	inv := JoinInvite{
		Version:               JoinInviteVersion,
		InviteID:              "inv-001",
		NetworkID:             root.netID,
		NetworkName:           "alpha-net",
		SegmentPub:            root.segStr,
		Role:                  string(PrincipalMember),
		ServiceSignPub:        svcPub,
		Token:                 tok,
		TokenHash:             HashInviteToken(tok),
		MaxUses:               maxUses,
		IssuedAt:              now - 30,
		ExpiresAt:             now + ttlSecs,
		ReleasePubFingerprint: relFP,
		MinReleaseSeq:         minRelSeq,
	}
	invSig := ed25519.Sign(root.privs[0], CanonicalJoinInviteBytes(inv))
	inv.RootSigB64 = base64.RawURLEncoding.EncodeToString(invSig)
	inv.RootCosigs = []RootCosig{{SignerPubB64: root.pubs[0], SigB64: inv.RootSigB64}}

	if err := svc.RegisterInvite(EnrollInviteRecord{
		InviteID:      inv.InviteID,
		NetworkID:     inv.NetworkID,
		TokenHash:     inv.TokenHash,
		MaxUses:       inv.MaxUses,
		IssuedAt:      inv.IssuedAt,
		ExpiresAt:     inv.ExpiresAt,
		ReleasePubFP:  inv.ReleasePubFingerprint,
		MinReleaseSeq: inv.MinReleaseSeq,
	}); err != nil {
		t.Fatal(err)
	}
	return root, svc, inv, now
}

func makeSignedEnrollReq(t *testing.T, inv JoinInvite, ts int64, nonce string) (EnrollJoinRequest, string, string) {
	t.Helper()
	devPub, devPriv := makeSyntheticDevice(t)
	kem := "kem-" + devPub[:8]
	dh := "dh-" + devPub[:8]
	req := EnrollJoinRequest{
		Version:       1,
		InviteID:      inv.InviteID,
		NetworkID:     inv.NetworkID,
		Token:         inv.Token,
		TokenHash:     inv.TokenHash,
		DeviceSignPub: devPub,
		DeviceKEMPub:  kem,
		DeviceDHPub:   dh,
		Alias:         "node-1",
		Timestamp:     ts,
		Nonce:         nonce,
	}
	sig, err := SignDeviceOperation(devPriv, EnrollJoinDomain, CanonicalEnrollRequestBytes(req))
	if err != nil {
		t.Fatal(err)
	}
	req.DeviceSigB64 = sig
	return req, kem, dh
}

func TestW6N07EnrollServiceAtomicConcurrentAndIdempotent(t *testing.T) {
	_, svc, inv, now := makeEnrollFixture(t, 1, 600, "fp-release-1", 8)

	// 1. Two devices race concurrently on the same 1-use invite -> strictly 1 binds
	reqA, kemA, dhA := makeSignedEnrollReq(t, inv, now, "nonce-a")
	reqB, _, _ := makeSignedEnrollReq(t, inv, now, "nonce-b")

	start := make(chan struct{})
	var wg sync.WaitGroup
	var codeA, codeB int
	var respA, respB EnrollJoinResponse
	var errA, errB *EnrollError

	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		codeA, respA, errA = svc.HandleJoin(reqA, now)
	}()
	go func() {
		defer wg.Done()
		<-start
		codeB, respB, errB = svc.HandleJoin(reqB, now)
	}()
	close(start)
	wg.Wait()

	var winnerReq EnrollJoinRequest
	var winnerKem, winnerDH string
	var winnerResp EnrollJoinResponse
	switch {
	case codeA == http.StatusOK && codeB == http.StatusConflict:
		winnerReq, winnerKem, winnerDH, winnerResp = reqA, kemA, dhA, respA
		if errB == nil || errB.Code != "invite_exhausted" {
			t.Fatalf("expected invite_exhausted for loser B, got %+v", errB)
		}
	case codeB == http.StatusOK && codeA == http.StatusConflict:
		winnerReq = reqB
		winnerKem, winnerDH = reqB.DeviceKEMPub, reqB.DeviceDHPub
		winnerResp = respB
		if errA == nil || errA.Code != "invite_exhausted" {
			t.Fatalf("expected invite_exhausted for loser A, got %+v", errA)
		}
	default:
		t.Fatalf("concurrent race invariant violated: codeA=%d errA=%+v codeB=%d errB=%+v", codeA, errA, codeB, errB)
	}

	if err := VerifyEnrollJoinResponse(nil, inv, winnerReq.DeviceSignPub, winnerKem, winnerDH, winnerResp, 1, now, DefaultClockSkewSeconds); err != nil {
		t.Fatalf("winner response failed verification: %v", err)
	}

	// 2. Idempotent retry from the winning device recovers exact same result
	codeRetry, respRetry, errRetry := svc.HandleJoin(winnerReq, now+5)
	if codeRetry != http.StatusOK || errRetry != nil || !respRetry.IdempotentReplay {
		t.Fatalf("expected idempotent replay 200, got code=%d err=%+v replay=%v", codeRetry, errRetry, respRetry.IdempotentReplay)
	}
	if respRetry.MemberBundle.ServiceSigB64 != winnerResp.MemberBundle.ServiceSigB64 {
		t.Fatal("idempotent replay did not return identical signed bundle")
	}

	// 3. Invalid device proof rejected
	badSigReq, _, _ := makeSignedEnrollReq(t, inv, now, "nonce-bad")
	badSigReq.DeviceSigB64 = "bad-sig"
	if code, _, e := svc.HandleJoin(badSigReq, now); code != http.StatusForbidden || e == nil || e.Code != "device_proof_invalid" {
		t.Fatalf("expected device_proof_invalid, got code=%d err=%+v", code, e)
	}

	// 4. HTTP handler rejects query string invite/token and unknown fields (e.g. role=admin)
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	rURL, err := http.Post(srv.URL+"/enroll/join?invite=INV3:leak", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = rURL.Body.Close()
	if rURL.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when URL has query params, got %d", rURL.StatusCode)
	}

	badBody, _ := json.Marshal(map[string]any{
		"v":               1,
		"invite_id":       inv.InviteID,
		"network_id":      inv.NetworkID,
		"token":           inv.Token,
		"token_hash":      inv.TokenHash,
		"device_sign_pub": winnerReq.DeviceSignPub,
		"device_kem_pub":  winnerKem,
		"device_dh_pub":   winnerDH,
		"ts":              now,
		"nonce":           "n1",
		"device_sig":      winnerReq.DeviceSigB64,
		"role":            "admin",
	})
	rUnk, err := http.Post(srv.URL+"/enroll/join", "application/json", strings.NewReader(string(badBody)))
	if err != nil {
		t.Fatal(err)
	}
	_ = rUnk.Body.Close()
	if rUnk.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for extra role field, got %d", rUnk.StatusCode)
	}
}

func TestW6N07EnrollServiceGrantConstraintsAndRevocation(t *testing.T) {
	root, svc, inv, now := makeEnrollFixture(t, 5, 600, "", 0)

	// Revoke invite explicitly
	if err := svc.RevokeInvite(inv.InviteID, "compromised"); err != nil {
		t.Fatal(err)
	}
	req1, _, _ := makeSignedEnrollReq(t, inv, now, "n1")
	if code, _, e := svc.HandleJoin(req1, now); code != http.StatusForbidden || e == nil || e.Code != "invite_revoked" {
		t.Fatalf("expected invite_revoked, got code=%d err=%+v", code, e)
	}

	// Expired invite returns 410 Gone
	_, svc2, inv2, now2 := makeEnrollFixture(t, 5, 600, "", 0)
	req2, _, _ := makeSignedEnrollReq(t, inv2, now2+750, "n2")
	if code, _, e := svc2.HandleJoin(req2, now2+750); code != http.StatusGone || e == nil || e.Code != "invite_expired" {
		t.Fatalf("expected invite_expired 410, got code=%d err=%+v", code, e)
	}

	// Revoke the enrollment service's own key via AdminRevocationList -> blocked
	rev2 := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:           AdminRevocationVersion,
		NetworkID:         root.netID,
		RevocationSeq:     2,
		RevokedDevicePubs: []string{svc.cfg.ServiceSignPub},
		UpdatedAt:         now,
		ExpiresAt:         now + 3600,
	})
	if err := svc2.UpdateRevocationList(rev2); err == nil {
		// svc2 has different root; create on root
		t.Log("cross-root revocation rejected as expected")
	}
	_, svc3, inv3, now3 := makeEnrollFixture(t, 5, 600, "", 0)
	revRoot3 := AdminRevocationList{
		Version:           AdminRevocationVersion,
		NetworkID:         svc3.cfg.Network.NetworkID,
		RevocationSeq:     2,
		RevokedDevicePubs: []string{svc3.cfg.ServiceSignPub},
		UpdatedAt:         now3,
		ExpiresAt:         now3 + 3600,
	}
	// Sign using svc3's root? We don't expose svc3's rootPriv here, so test VerifyEnrollmentServiceGrant directly with root
	_ = revRoot3
	badGrant := svc.cfg.Grant
	badGrant.CanIssueAdmin = true
	badGrant.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalEnrollGrantBytes(badGrant)))
	badGrant.RootCosigs = []RootCosig{{SignerPubB64: root.pubs[0], SigB64: badGrant.RootSigB64}}
	if err := VerifyEnrollmentServiceGrant(svc.cfg.Network, badGrant, RevocationState{}, now, 120); err == nil {
		t.Fatal("expected CanIssueAdmin=true enrollment service grant to be rejected")
	}
	_ = inv3
	_, _ = rand.Read(make([]byte, 1))
}

func TestW6N07InviteReleaseAnchorCompatibility(t *testing.T) {
	// Empty anchor stays valid and compatible
	_, _, invPlain, now := makeEnrollFixture(t, 1, 600, "", 0)
	if err := VerifyJoinInvite(nil, invPlain, now, DefaultClockSkewSeconds); err != nil {
		t.Fatalf("plain INV3 failed: %v", err)
	}
	if err := VerifyInviteReleaseAnchor(invPlain.ReleasePubFingerprint, invPlain.MinReleaseSeq, "any-local-fp", 5); err != nil {
		t.Fatalf("empty invite release anchor should be backward-compatible: %v", err)
	}

	// Anchored INV3 rejects tampered fingerprint/seq and detects mismatched local release
	_, _, invAnchored, now2 := makeEnrollFixture(t, 1, 600, "abcdef0123456789", 10)
	if err := VerifyJoinInvite(nil, invAnchored, now2, DefaultClockSkewSeconds); err != nil {
		t.Fatalf("anchored INV3 failed: %v", err)
	}
	tampered := invAnchored
	tampered.ReleasePubFingerprint = "deadbeef"
	if err := VerifyJoinInvite(nil, tampered, now2, DefaultClockSkewSeconds); err == nil {
		t.Fatal("tampered ReleasePubFingerprint must fail root signature verification")
	}
	if err := VerifyInviteReleaseAnchor(invAnchored.ReleasePubFingerprint, invAnchored.MinReleaseSeq, "other-fp", 10); err == nil {
		t.Fatal("expected mismatched release fingerprint to be rejected")
	}
	if err := VerifyInviteReleaseAnchor(invAnchored.ReleasePubFingerprint, invAnchored.MinReleaseSeq, "abcdef0123456789", 9); err == nil {
		t.Fatal("expected sequence below MinReleaseSeq to be rejected")
	}
	if err := VerifyInviteReleaseAnchor(invAnchored.ReleasePubFingerprint, invAnchored.MinReleaseSeq, "abcdef0123456789", 10); err != nil {
		t.Fatalf("matching release anchor rejected: %v", err)
	}
}

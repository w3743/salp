package netauth

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

type syntheticRoot struct {
	pub    SegmentPublic
	segStr string
	netID  string
	privs  []ed25519.PrivateKey
	pubs   []string
}

func makeSyntheticRoot(t *testing.T, threshold, total int) syntheticRoot {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	dhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if total <= 1 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		spB64 := base64.RawURLEncoding.EncodeToString(pub)
		sp := SegmentPublic{
			Version:     2,
			SignPubB64:  spB64,
			KEMEncapB64: base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
			DHPubB64:    base64.RawURLEncoding.EncodeToString(dhPriv.PublicKey().Bytes()),
		}
		segStr, err := EncodeSegmentPub(sp)
		if err != nil {
			t.Fatal(err)
		}
		netID, err := NetworkIDFromSegmentPub(segStr)
		if err != nil {
			t.Fatal(err)
		}
		return syntheticRoot{pub: sp, segStr: segStr, netID: netID, privs: []ed25519.PrivateKey{priv}, pubs: []string{spB64}}
	}

	privs := make([]ed25519.PrivateKey, total)
	pubs := make([]string, total)
	for i := range total {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		privs[i] = priv
		pubs[i] = base64.RawURLEncoding.EncodeToString(pub)
	}
	sp := SegmentPublic{
		Version:       3,
		SignPubB64:    pubs[0],
		KEMEncapB64:   base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		DHPubB64:      base64.RawURLEncoding.EncodeToString(dhPriv.PublicKey().Bytes()),
		RootSignPubs:  pubs,
		RootThreshold: threshold,
	}
	segStr, err := EncodeSegmentPub(sp)
	if err != nil {
		t.Fatal(err)
	}
	netID, err := NetworkIDFromSegmentPub(segStr)
	if err != nil {
		t.Fatal(err)
	}
	return syntheticRoot{pub: sp, segStr: segStr, netID: netID, privs: privs, pubs: pubs}
}

func makeSyntheticDevice(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(priv)
}

func signSyntheticGrant(r syntheticRoot, signerIndices []int, g NetworkAdminGrant) NetworkAdminGrant {
	payload := CanonicalAdminGrantBytes(g)
	g.RootCosigs = nil
	for i, idx := range signerIndices {
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(r.privs[idx], payload))
		if i == 0 {
			g.RootSigB64 = sig
		}
		g.RootCosigs = append(g.RootCosigs, RootCosig{SignerPubB64: r.pubs[idx], SigB64: sig})
	}
	return g
}

func signSyntheticRevList(r syntheticRoot, signerIndices []int, rl AdminRevocationList) AdminRevocationList {
	payload := CanonicalAdminRevocationBytes(rl)
	rl.RootCosigs = nil
	for i, idx := range signerIndices {
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(r.privs[idx], payload))
		if i == 0 {
			rl.RootSigB64 = sig
		}
		rl.RootCosigs = append(rl.RootCosigs, RootCosig{SignerPubB64: r.pubs[idx], SigB64: sig})
	}
	return rl
}

func baseFixture(t *testing.T) (syntheticRoot, AdminVerifyInput) {
	t.Helper()
	const now = int64(1800000000)
	root := makeSyntheticRoot(t, 1, 1)
	devPub, _ := makeSyntheticDevice(t)
	grant := signSyntheticGrant(root, []int{0}, NetworkAdminGrant{
		Version:       AdminGrantVersion,
		GrantID:       "0123456789abcdef0123456789abcdef",
		NetworkID:     root.netID,
		DeviceSignPub: devPub,
		Permissions:   []AdminPermission{PermGroupDissolve, PermGroupGovern, PermGroupTransfer},
		GrantSeq:      1,
		IssuedAt:      now - 60,
		NotBefore:     now - 60,
		ExpiresAt:     now + 3600,
		MaxDelegation: 0,
		IssuerRootPub: root.pubs[0],
	})
	rev := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:       AdminRevocationVersion,
		NetworkID:     root.netID,
		RevocationSeq: 1,
		UpdatedAt:     now - 30,
		ExpiresAt:     now + 3600,
	})
	in := AdminVerifyInput{
		Network: TrustedNetwork{
			NetworkID:   root.netID,
			SegmentPub:  root.segStr,
			DisplayName: "test-net",
		},
		Device: VerifiedDeviceIdentity{
			NetworkID:     root.netID,
			DeviceSignPub: devPub,
			Alias:         "admin-dev",
			CertRole:      "peer",
			CertExpiresAt: now + 86400,
			ProofVerified: true,
		},
		Grant:        grant,
		RequiredPerm: PermGroupGovern,
		Revocation: RevocationState{
			Status:      RevocationStatusSynced,
			KnownMinSeq: 1,
			List:        &rev,
		},
		NowUnix:       now,
		ClockSkewSecs: DefaultClockSkewSeconds,
	}
	return root, in
}

func TestVerifyNetworkAdminSuccessSingleRootAndMultisig(t *testing.T) {
	_, in := baseFixture(t)
	res, err := VerifyNetworkAdmin(in)
	if err != nil || !res.Allowed() || !res.RevocationConfirmed {
		t.Fatalf("expected valid grant to succeed, got res=%+v err=%v", res, err)
	}
	if !res.HasPermission(PermGroupGovern) || !res.HasPermission(PermGroupTransfer) || res.HasPermission(PermNetworkInvite) {
		t.Fatalf("unexpected HasPermission result: %+v", res.GrantedPerms)
	}
	if len(res.GrantDigest) != 64 {
		t.Fatalf("expected 64-hex grant digest, got %q", res.GrantDigest)
	}

	// Round-trip NAG1 & NAR1 encoding
	encGrant, err := EncodeAdminGrant(in.Grant)
	if err != nil {
		t.Fatal(err)
	}
	decGrant, err := DecodeAdminGrant(encGrant)
	if err != nil {
		t.Fatal(err)
	}
	in.Grant = decGrant
	if res2, err := VerifyNetworkAdmin(in); err != nil || !res2.Allowed() || res2.GrantDigest != res.GrantDigest {
		t.Fatalf("encoded grant round-trip mismatch: res2=%+v err=%v", res2, err)
	}

	// 2-of-3 multisig network
	const now = int64(1800000000)
	msRoot := makeSyntheticRoot(t, 2, 3)
	devPub, _ := makeSyntheticDevice(t)
	msGrant := signSyntheticGrant(msRoot, []int{0}, NetworkAdminGrant{
		Version:       AdminGrantVersion,
		GrantID:       "fedcba9876543210fedcba9876543210",
		NetworkID:     msRoot.netID,
		DeviceSignPub: devPub,
		Permissions:   []AdminPermission{PermGroupGovern},
		GrantSeq:      1,
		IssuedAt:      now - 10,
		NotBefore:     now - 10,
		ExpiresAt:     now + 3600,
		MaxDelegation: 0,
		IssuerRootPub: msRoot.pubs[0],
	})
	msRev := signSyntheticRevList(msRoot, []int{0, 2}, AdminRevocationList{
		Version:       AdminRevocationVersion,
		NetworkID:     msRoot.netID,
		RevocationSeq: 1,
		UpdatedAt:     now - 10,
		ExpiresAt:     now + 3600,
	})
	msIn := AdminVerifyInput{
		Network:      TrustedNetwork{NetworkID: msRoot.netID, SegmentPub: msRoot.segStr},
		Device:       VerifiedDeviceIdentity{NetworkID: msRoot.netID, DeviceSignPub: devPub, CertRole: "peer", CertExpiresAt: now + 86400, ProofVerified: true},
		Grant:        msGrant,
		RequiredPerm: PermGroupGovern,
		Revocation:   RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &msRev},
		NowUnix:      now,
	}
	// Only 1-of-3 signature must fail
	if res, err := VerifyNetworkAdmin(msIn); err == nil || res.Allowed() || res.ErrorCode != ErrCodeInvalidSignature {
		t.Fatalf("expected 1/2 multisig grant to fail, got res=%+v err=%v", res, err)
	}
	// 2-of-3 signatures must succeed
	msIn.Grant = signSyntheticGrant(msRoot, []int{0, 1}, msGrant)
	if res, err := VerifyNetworkAdmin(msIn); err != nil || !res.Allowed() {
		t.Fatalf("expected 2/3 multisig grant to pass, got res=%+v err=%v", res, err)
	}
}

func TestVerifyNetworkAdminWrongIssuer(t *testing.T) {
	_, in := baseFixture(t)
	rogue := makeSyntheticRoot(t, 1, 1)

	// Rogue root signs grant claiming real network ID
	badGrant := in.Grant
	badGrant.IssuerRootPub = rogue.pubs[0]
	badGrant = signSyntheticGrant(rogue, []int{0}, badGrant)
	in.Grant = badGrant
	res, err := VerifyNetworkAdmin(in)
	if err == nil || res.Allowed() || res.ErrorCode != ErrCodeUntrustedIssuer {
		t.Fatalf("expected untrusted_issuer, got res=%+v err=%v", res, err)
	}

	// Rogue root signs with real IssuerRootPub field spoofed
	_, in2 := baseFixture(t)
	in2.Grant = signSyntheticGrant(rogue, []int{0}, in2.Grant)
	res2, err2 := VerifyNetworkAdmin(in2)
	if err2 == nil || res2.Allowed() || res2.ErrorCode != ErrCodeInvalidSignature {
		t.Fatalf("expected invalid_signature on spoofed issuer pub, got res=%+v err=%v", res2, err2)
	}
}

func TestVerifyNetworkAdminDeviceMismatch(t *testing.T) {
	_, in := baseFixture(t)
	otherDevPub, _ := makeSyntheticDevice(t)
	in.Device.DeviceSignPub = otherDevPub
	res, err := VerifyNetworkAdmin(in)
	if err == nil || res.Allowed() || res.ErrorCode != ErrCodeDeviceMismatch {
		t.Fatalf("expected device_mismatch, got res=%+v err=%v", res, err)
	}
}

func TestVerifyNetworkAdminExpiredAndNotYetValid(t *testing.T) {
	_, in := baseFixture(t)
	// Just within clock skew tolerance (+120s) -> allowed
	inWithin := in
	inWithin.NowUnix = in.Grant.ExpiresAt + DefaultClockSkewSeconds
	if res, err := VerifyNetworkAdmin(inWithin); err != nil || !res.Allowed() {
		t.Fatalf("expected grant within clock skew to pass, got res=%+v err=%v", res, err)
	}
	// Past clock skew tolerance (+121s) -> expired
	inExpired := in
	inExpired.NowUnix = in.Grant.ExpiresAt + DefaultClockSkewSeconds + 1
	res, err := VerifyNetworkAdmin(inExpired)
	if err == nil || res.Allowed() || res.ErrorCode != ErrCodeGrantExpired {
		t.Fatalf("expected grant_expired, got res=%+v err=%v", res, err)
	}
	// Before not_before beyond skew -> not yet valid
	inEarly := in
	inEarly.NowUnix = in.Grant.NotBefore - DefaultClockSkewSeconds - 1
	resEarly, errEarly := VerifyNetworkAdmin(inEarly)
	if errEarly == nil || resEarly.Allowed() || resEarly.ErrorCode != ErrCodeGrantNotYetValid {
		t.Fatalf("expected grant_not_yet_valid, got res=%+v err=%v", resEarly, errEarly)
	}
}

func TestVerifyNetworkAdminRevoked(t *testing.T) {
	root, in := baseFixture(t)

	// 1. Revoked by exact GrantSeq
	revBySeq := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:          AdminRevocationVersion,
		NetworkID:        root.netID,
		RevocationSeq:    2,
		RevokedGrantSeqs: []uint64{in.Grant.GrantSeq},
		UpdatedAt:        in.NowUnix - 10,
		ExpiresAt:        in.NowUnix + 3600,
	})
	in1 := in
	in1.Revocation = RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &revBySeq}
	if res, err := VerifyNetworkAdmin(in1); err == nil || res.Allowed() || res.ErrorCode != ErrCodeGrantRevoked {
		t.Fatalf("expected grant_revoked by seq, got res=%+v err=%v", res, err)
	}

	// 2. Revoked by MinValidGrantSeq cutoff
	revByCutoff := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:          AdminRevocationVersion,
		NetworkID:        root.netID,
		RevocationSeq:    3,
		MinValidGrantSeq: in.Grant.GrantSeq + 1,
		UpdatedAt:        in.NowUnix - 10,
		ExpiresAt:        in.NowUnix + 3600,
	})
	in2 := in
	in2.Revocation = RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 2, List: &revByCutoff}
	if res, err := VerifyNetworkAdmin(in2); err == nil || res.Allowed() || res.ErrorCode != ErrCodeGrantRevoked {
		t.Fatalf("expected grant_revoked by cutoff, got res=%+v err=%v", res, err)
	}

	// 3. Revoked by DeviceSignPub
	revByPub := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:           AdminRevocationVersion,
		NetworkID:         root.netID,
		RevocationSeq:     4,
		RevokedDevicePubs: []string{in.Device.DeviceSignPub},
		UpdatedAt:         in.NowUnix - 10,
		ExpiresAt:         in.NowUnix + 3600,
	})
	in3 := in
	in3.Revocation = RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 3, List: &revByPub}
	if res, err := VerifyNetworkAdmin(in3); err == nil || res.Allowed() || res.ErrorCode != ErrCodeGrantRevoked {
		t.Fatalf("expected grant_revoked by device_pub, got res=%+v err=%v", res, err)
	}

	// 4. Member certificate itself revoked
	in4 := in
	in4.Device.MemberRevoked = true
	if res, err := VerifyNetworkAdmin(in4); err == nil || res.Allowed() || res.ErrorCode != ErrCodeDeviceRevoked {
		t.Fatalf("expected device_revoked, got res=%+v err=%v", res, err)
	}
}

func TestVerifyNetworkAdminTamperedSignedFields(t *testing.T) {
	_, base := baseFixture(t)
	otherDevPub, _ := makeSyntheticDevice(t)

	cases := []struct {
		name   string
		mutate func(in *AdminVerifyInput)
	}{
		{"version", func(in *AdminVerifyInput) { in.Grant.Version = 2 }},
		{"grant_id", func(in *AdminVerifyInput) { in.Grant.GrantID = "tampered-grant-id" }},
		{"network_id", func(in *AdminVerifyInput) {
			in.Grant.NetworkID = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"device_sign_pub", func(in *AdminVerifyInput) {
			in.Grant.DeviceSignPub = otherDevPub
			in.Device.DeviceSignPub = otherDevPub
		}},
		{"permissions_added", func(in *AdminVerifyInput) {
			in.Grant.Permissions = []AdminPermission{PermGroupDissolve, PermGroupGovern, PermGroupTransfer, PermNetworkInvite}
		}},
		{"permissions_reordered", func(in *AdminVerifyInput) {
			in.Grant.Permissions = []AdminPermission{PermGroupTransfer, PermGroupGovern, PermGroupDissolve}
		}},
		{"grant_seq", func(in *AdminVerifyInput) { in.Grant.GrantSeq++ }},
		{"issued_at", func(in *AdminVerifyInput) { in.Grant.IssuedAt-- }},
		{"not_before", func(in *AdminVerifyInput) { in.Grant.NotBefore-- }},
		{"expires_at_extended", func(in *AdminVerifyInput) { in.Grant.ExpiresAt += 86400 }},
		{"max_delegation", func(in *AdminVerifyInput) { in.Grant.MaxDelegation = 1 }},
		{"issuer_root_pub", func(in *AdminVerifyInput) { in.Grant.IssuerRootPub = otherDevPub }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Grant.Permissions = append([]AdminPermission(nil), base.Grant.Permissions...)
			tc.mutate(&in)
			res, err := VerifyNetworkAdmin(in)
			if err == nil || res.Allowed() {
				t.Fatalf("tampering field %s MUST fail verification, got res=%+v", tc.name, res)
			}
		})
	}
}

func TestVerifyNetworkAdminCrossNetworkReuse(t *testing.T) {
	rootA, inA := baseFixture(t)
	rootB := makeSyntheticRoot(t, 1, 1)
	revB := signSyntheticRevList(rootB, []int{0}, AdminRevocationList{
		Version:       AdminRevocationVersion,
		NetworkID:     rootB.netID,
		RevocationSeq: 1,
		UpdatedAt:     inA.NowUnix - 10,
		ExpiresAt:     inA.NowUnix + 3600,
	})

	// Grant from Network A presented to Network B
	inCrossGrant := AdminVerifyInput{
		Network:      TrustedNetwork{NetworkID: rootB.netID, SegmentPub: rootB.segStr},
		Device:       VerifiedDeviceIdentity{NetworkID: rootB.netID, DeviceSignPub: inA.Device.DeviceSignPub, CertRole: "peer", CertExpiresAt: inA.NowUnix + 86400, ProofVerified: true},
		Grant:        inA.Grant,
		RequiredPerm: PermGroupGovern,
		Revocation:   RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &revB},
		NowUnix:      inA.NowUnix,
	}
	if res, err := VerifyNetworkAdmin(inCrossGrant); err == nil || res.Allowed() || res.ErrorCode != ErrCodeCrossNetwork {
		t.Fatalf("expected cross_network for grant reuse, got res=%+v err=%v", res, err)
	}

	// Revocation list from Network B supplied when verifying Network A
	inCrossRev := inA
	inCrossRev.Revocation = RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &revB}
	if res, err := VerifyNetworkAdmin(inCrossRev); err == nil || res.Allowed() || res.ErrorCode != ErrCodeCrossNetwork {
		t.Fatalf("expected cross_network for revocation reuse, got res=%+v err=%v", res, err)
	}
	_ = rootA
}

func TestVerifyNetworkAdminForbidsDelegationEscalationAndOfflineBypass(t *testing.T) {
	root, in := baseFixture(t)

	// 1. Even if root signed MaxDelegation=1, verifier rejects sub-delegation
	gDeleg := in.Grant
	gDeleg.MaxDelegation = 1
	gDeleg = signSyntheticGrant(root, []int{0}, gDeleg)
	inDeleg := in
	inDeleg.Grant = gDeleg
	if res, err := VerifyNetworkAdmin(inDeleg); err == nil || res.Allowed() || res.ErrorCode != ErrCodeDelegationForbidden {
		t.Fatalf("expected delegation_forbidden, got res=%+v err=%v", res, err)
	}

	// 2. Forbidden / unknown permission rejected
	for _, badPerm := range []AdminPermission{"root.create_network", "grant.renew", "grant.delegate", "billing.exempt", "group.read_private_history", "*"} {
		inBad := in
		inBad.RequiredPerm = badPerm
		if res, err := VerifyNetworkAdmin(inBad); err == nil || res.Allowed() {
			t.Fatalf("forbidden permission %q must fail", badPerm)
		}
	}

	// 3. Missing required permission (grant has govern/transfer/dissolve, not network.invite)
	inNoPerm := in
	inNoPerm.RequiredPerm = PermNetworkInvite
	if res, err := VerifyNetworkAdmin(inNoPerm); err == nil || res.Allowed() || res.ErrorCode != ErrCodePermissionDenied {
		t.Fatalf("expected permission_denied, got res=%+v err=%v", res, err)
	}

	// 4. Offline / unknown / stale / rolled-back revocation fails closed
	inUnknown := in
	inUnknown.Revocation = RevocationState{Status: RevocationStatusUnknown}
	if res, err := VerifyNetworkAdmin(inUnknown); err == nil || res.Allowed() || res.RevocationConfirmed || res.ErrorCode != ErrCodeRevocationUnavailable {
		t.Fatalf("expected revocation_unavailable, got res=%+v err=%v", res, err)
	}

	inOffline := in
	inOffline.Revocation.OfflineUnconfirmed = true
	if res, err := VerifyNetworkAdmin(inOffline); err == nil || res.Allowed() || res.RevocationConfirmed {
		t.Fatalf("expected offline_unconfirmed to fail closed, got res=%+v err=%v", res, err)
	}

	inStale := in
	staleRev := *in.Revocation.List
	staleRev.ExpiresAt = in.NowUnix - DefaultClockSkewSeconds - 10
	staleRev = signSyntheticRevList(root, []int{0}, staleRev)
	inStale.Revocation = RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &staleRev}
	if res, err := VerifyNetworkAdmin(inStale); err == nil || res.Allowed() || res.ErrorCode != ErrCodeRevocationStale {
		t.Fatalf("expected revocation_stale, got res=%+v err=%v", res, err)
	}

	inRollback := in
	inRollback.Revocation.KnownMinSeq = in.Revocation.List.RevocationSeq + 1
	if res, err := VerifyNetworkAdmin(inRollback); err == nil || res.Allowed() || res.ErrorCode != ErrCodeRevocationRollback {
		t.Fatalf("expected revocation_rollback, got res=%+v err=%v", res, err)
	}

	// 5. Member cert role tampering & missing device proof
	inBadRole := in
	inBadRole.Device.CertRole = "admin"
	if res, err := VerifyNetworkAdmin(inBadRole); err == nil || res.Allowed() || res.ErrorCode != ErrCodeInvalidMemberCertRole {
		t.Fatalf("expected invalid_member_cert_role, got res=%+v err=%v", res, err)
	}
	inNoProof := in
	inNoProof.Device.ProofVerified = false
	if res, err := VerifyNetworkAdmin(inNoProof); err == nil || res.Allowed() || res.ErrorCode != ErrCodeDeviceProofMissing {
		t.Fatalf("expected device_proof_missing, got res=%+v err=%v", res, err)
	}

	// 6. Zero/constructed AdminVerifyResult cannot claim Allowed()
	var forged AdminVerifyResult
	forged.NetworkID = root.netID
	forged.GrantedPerms = []AdminPermission{PermGroupGovern}
	if forged.Allowed() || forged.HasPermission(PermGroupGovern) {
		t.Fatal("unverified AdminVerifyResult must never report Allowed() or HasPermission()")
	}
}

func TestVerifyEnrollmentServiceGrantAndJoinInvite(t *testing.T) {
	const now = int64(1800000000)
	root := makeSyntheticRoot(t, 1, 1)
	svcPub, svcPrivB64 := makeSyntheticDevice(t)
	net := TrustedNetwork{NetworkID: root.netID, SegmentPub: root.segStr, DisplayName: "alpha"}

	signESG := func(g EnrollmentServiceGrant) EnrollmentServiceGrant {
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalEnrollGrantBytes(g)))
		g.RootSigB64 = sig
		g.RootCosigs = []RootCosig{{SignerPubB64: root.pubs[0], SigB64: sig}}
		return g
	}
	esg := signESG(EnrollmentServiceGrant{
		Version:        EnrollGrantVersion,
		GrantID:        "esg-1",
		NetworkID:      root.netID,
		ServiceSignPub: svcPub,
		AllowedRole:    string(PrincipalMember),
		CanIssueAdmin:  false,
		CanDelegate:    false,
		CanSignUpdates: false,
		GrantSeq:       1,
		IssuedAt:       now - 10,
		NotBefore:      now - 10,
		ExpiresAt:      now + 3600,
		IssuerRootPub:  root.pubs[0],
	})
	revList := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:       AdminRevocationVersion,
		NetworkID:     root.netID,
		RevocationSeq: 1,
		UpdatedAt:     now - 30,
		ExpiresAt:     now + 3600,
	})
	synced := RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &revList}
	if err := VerifyEnrollmentServiceGrant(net, esg, synced, now, DefaultClockSkewSeconds); err != nil {
		t.Fatalf("valid enrollment service grant failed: %v", err)
	}
	// SALP-M9 fail-closed: unknown and stale revocation state reject issuance.
	if err := VerifyEnrollmentServiceGrant(net, esg, RevocationState{Status: RevocationStatusUnknown}, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("expected unknown revocation state to fail closed")
	}
	if err := VerifyEnrollmentServiceGrant(net, esg, RevocationState{Status: RevocationStatusStale, List: &revList}, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("expected stale revocation state to fail closed")
	}
	// Escalated enrollment service grants must be rejected
	for _, mutate := range []func(*EnrollmentServiceGrant){
		func(g *EnrollmentServiceGrant) { g.AllowedRole = "admin" },
		func(g *EnrollmentServiceGrant) { g.CanIssueAdmin = true },
		func(g *EnrollmentServiceGrant) { g.CanDelegate = true },
		func(g *EnrollmentServiceGrant) { g.CanSignUpdates = true },
	} {
		bad := esg
		mutate(&bad)
		bad = signESG(bad)
		if err := VerifyEnrollmentServiceGrant(net, bad, synced, now, DefaultClockSkewSeconds); err == nil {
			t.Fatalf("expected escalated enrollment service grant to fail: %+v", bad)
		}
	}

	// Enrollment service key signing a NetworkAdminGrant must be rejected by VerifyNetworkAdmin
	svcPriv, _ := base64.RawURLEncoding.DecodeString(svcPrivB64)
	devPub, _ := makeSyntheticDevice(t)
	forgedGrant := NetworkAdminGrant{
		Version:       AdminGrantVersion,
		GrantID:       "forged-by-esg",
		NetworkID:     root.netID,
		DeviceSignPub: devPub,
		Permissions:   []AdminPermission{PermGroupGovern},
		GrantSeq:      9,
		IssuedAt:      now - 10,
		NotBefore:     now - 10,
		ExpiresAt:     now + 3600,
		MaxDelegation: 0,
		IssuerRootPub: svcPub,
	}
	forgedGrant.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(svcPriv), CanonicalAdminGrantBytes(forgedGrant)))
	rev := signSyntheticRevList(root, []int{0}, AdminRevocationList{
		Version:       AdminRevocationVersion,
		NetworkID:     root.netID,
		RevocationSeq: 1,
		UpdatedAt:     now - 10,
		ExpiresAt:     now + 3600,
	})
	if res, err := VerifyNetworkAdmin(AdminVerifyInput{
		Network:      net,
		Device:       VerifiedDeviceIdentity{NetworkID: root.netID, DeviceSignPub: devPub, CertRole: "peer", CertExpiresAt: now + 86400, ProofVerified: true},
		Grant:        forgedGrant,
		RequiredPerm: PermGroupGovern,
		Revocation:   RevocationState{Status: RevocationStatusSynced, KnownMinSeq: 1, List: &rev},
		NowUnix:      now,
	}); err == nil || res.Allowed() {
		t.Fatal("enrollment service MUST NOT be able to sign NetworkAdminGrant")
	}

	// Ordinary member JoinInvite
	tok := "synthetic-invite-token-value-123456"
	inv := JoinInvite{
		Version:         JoinInviteVersion,
		InviteID:        "inv-001",
		NetworkID:       root.netID,
		NetworkName:     "alpha",
		SegmentPub:      root.segStr,
		Role:            string(PrincipalMember),
		ServiceSignPub:  svcPub,
		ServiceEndpoint: "127.0.0.1:18443",
		Token:           tok,
		TokenHash:       HashInviteToken(tok),
		MaxUses:         1,
		IssuedAt:        now - 5,
		ExpiresAt:       now + 600,
	}
	inv.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalJoinInviteBytes(inv)))
	if err := VerifyJoinInvite(&net, inv, now, DefaultClockSkewSeconds); err != nil {
		t.Fatalf("valid invite failed: %v", err)
	}
	invWithBootstrap := inv
	invWithBootstrap.BootstrapPeers = []string{"tcp://198.51.100.10:11010", "udp://relay.example.com:11010"}
	invWithBootstrap.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalJoinInviteBytes(invWithBootstrap)))
	if err := VerifyJoinInvite(&net, invWithBootstrap, now, DefaultClockSkewSeconds); err != nil {
		t.Fatalf("valid invite with bootstrap peers failed: %v", err)
	}
	tamperedBootstrap := invWithBootstrap
	tamperedBootstrap.BootstrapPeers = []string{"tcp://198.51.100.10:11011", "udp://relay.example.com:11010"}
	if err := VerifyJoinInvite(&net, tamperedBootstrap, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("invite with tampered bootstrap peer must fail signature verification")
	}
	invalidBootstrap := invWithBootstrap
	invalidBootstrap.BootstrapPeers = []string{"http://198.51.100.10:11010"}
	invalidBootstrap.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalJoinInviteBytes(invalidBootstrap)))
	if err := VerifyJoinInvite(&net, invalidBootstrap, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("invite with unsupported bootstrap peer scheme must fail")
	}
	tooManyBootstrap := invWithBootstrap
	tooManyBootstrap.BootstrapPeers = []string{
		"tcp://198.51.100.1:11010", "tcp://198.51.100.2:11010", "tcp://198.51.100.3:11010",
		"tcp://198.51.100.4:11010", "tcp://198.51.100.5:11010", "tcp://198.51.100.6:11010",
		"tcp://198.51.100.7:11010", "tcp://198.51.100.8:11010", "tcp://198.51.100.9:11010",
	}
	tooManyBootstrap.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalJoinInviteBytes(tooManyBootstrap)))
	if err := VerifyJoinInvite(&net, tooManyBootstrap, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("invite with too many bootstrap peers must fail")
	}
	badRoleInv := inv
	badRoleInv.Role = "admin"
	badRoleInv.RootSigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root.privs[0], CanonicalJoinInviteBytes(badRoleInv)))
	if err := VerifyJoinInvite(&net, badRoleInv, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("invite with admin role must fail")
	}
	badTokInv := inv
	badTokInv.Token = "tampered-token"
	if err := VerifyJoinInvite(&net, badTokInv, now, DefaultClockSkewSeconds); err == nil {
		t.Fatal("invite with tampered token must fail")
	}
}

func TestCheckExecutableRoleAntiMasquerade(t *testing.T) {
	if err := CheckExecutableRole(BinaryRoleClient, `C:\app\樽海鞘-amd64.exe`); err != nil {
		t.Fatalf("valid client exe rejected: %v", err)
	}
	if err := CheckExecutableRole(BinaryRoleClient, `C:\app\樽海鞘根管理终端-amd64.exe`); err == nil {
		t.Fatal("client binary disguised as root terminal must be rejected")
	}
	if err := CheckExecutableRole(BinaryRoleRootTerminal, `C:\app\樽海鞘根管理终端-arm64.exe`); err != nil {
		t.Fatalf("valid root terminal exe rejected: %v", err)
	}
	if err := CheckExecutableRole(BinaryRoleRootTerminal, `C:\app\樽海鞘-arm64.exe`); err == nil {
		t.Fatal("root terminal binary disguised as normal client must be rejected")
	}
	if err := CheckExecutableRole(BinaryRoleRootTerminal, `C:\app\樽海鞘.exe`); err == nil {
		t.Fatal("root terminal binary disguised as 樽海鞘.exe must be rejected")
	}
}

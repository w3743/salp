package netauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

func resolveNowAndSkew(nowUnix, skewSecs int64) (int64, int64) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	if skewSecs <= 0 {
		skewSecs = DefaultClockSkewSeconds
	}
	if skewSecs > MaxClockSkewSeconds {
		skewSecs = MaxClockSkewSeconds
	}
	return nowUnix, skewSecs
}

// CanonicalAdminGrantBytes produces the exact domain-separated byte sequence covered by the root signature.
// Every non-signature field is included so any mutation invalidates the signature.
func CanonicalAdminGrantBytes(g NetworkAdminGrant) []byte {
	buf := []byte("NAG1\x00")
	buf = appendUint64(buf, uint64(g.Version))
	buf = appendLenField(buf, g.GrantID)
	buf = appendLenField(buf, g.NetworkID)
	buf = appendLenField(buf, g.DeviceSignPub)
	buf = appendUint64(buf, uint64(len(g.Permissions)))
	for _, p := range g.Permissions {
		buf = appendLenField(buf, string(p))
	}
	buf = appendUint64(buf, g.GrantSeq)
	buf = appendUint64(buf, uint64(g.IssuedAt))
	buf = appendUint64(buf, uint64(g.NotBefore))
	buf = appendUint64(buf, uint64(g.ExpiresAt))
	buf = appendUint64(buf, uint64(g.MaxDelegation))
	buf = appendLenField(buf, g.IssuerRootPub)
	return buf
}

// GrantDigest returns a deterministic 64-hex SHA-256 digest binding the grant's canonical payload
// and root signature(s), suitable for embedding in signed group governance events.
func GrantDigest(g NetworkAdminGrant) (string, error) {
	if g.Version != AdminGrantVersion || strings.TrimSpace(g.GrantID) == "" {
		return "", errors.New("invalid admin grant for digest")
	}
	h := sha256.New()
	h.Write([]byte("NAG1-DIGEST\x00"))
	canon := CanonicalAdminGrantBytes(g)
	h.Write(appendUint64(nil, uint64(len(canon))))
	h.Write(canon)
	h.Write(appendLenField(nil, strings.TrimSpace(g.RootSigB64)))
	if len(g.RootCosigs) > 0 {
		cosigs := append([]RootCosig(nil), g.RootCosigs...)
		sort.Slice(cosigs, func(i, j int) bool {
			return cosigs[i].SignerPubB64 < cosigs[j].SignerPubB64
		})
		h.Write(appendUint64(nil, uint64(len(cosigs))))
		for _, cs := range cosigs {
			h.Write(appendLenField(nil, strings.TrimSpace(cs.SignerPubB64)))
			h.Write(appendLenField(nil, strings.TrimSpace(cs.SigB64)))
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// EncodeAdminGrant encodes a NetworkAdminGrant to NAG1:...
func EncodeAdminGrant(g NetworkAdminGrant) (string, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return AdminGrantPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeAdminGrant decodes a NAG1:... grant string.
func DecodeAdminGrant(code string) (NetworkAdminGrant, error) {
	var g NetworkAdminGrant
	t := strings.TrimSpace(code)
	if !strings.HasPrefix(t, AdminGrantPrefix) {
		return g, errors.New("admin grant must start with NAG1:")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, AdminGrantPrefix))
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	return g, nil
}

// CanonicalAdminRevocationBytes produces the canonical signed bytes for an AdminRevocationList.
func CanonicalAdminRevocationBytes(r AdminRevocationList) []byte {
	buf := []byte("NAR1\x00")
	buf = appendUint64(buf, uint64(r.Version))
	buf = appendLenField(buf, r.NetworkID)
	buf = appendUint64(buf, r.RevocationSeq)
	buf = appendUint64(buf, r.MinValidGrantSeq)
	buf = appendUint64(buf, uint64(len(r.RevokedGrantSeqs)))
	for _, seq := range r.RevokedGrantSeqs {
		buf = appendUint64(buf, seq)
	}
	buf = appendUint64(buf, uint64(len(r.RevokedDevicePubs)))
	for _, pub := range r.RevokedDevicePubs {
		buf = appendLenField(buf, pub)
	}
	buf = appendUint64(buf, uint64(r.UpdatedAt))
	buf = appendUint64(buf, uint64(r.ExpiresAt))
	return buf
}

// EncodeAdminRevocation encodes an AdminRevocationList to NAR1:...
func EncodeAdminRevocation(r AdminRevocationList) (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return AdminRevocationPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeAdminRevocation decodes a NAR1:... revocation record string.
func DecodeAdminRevocation(code string) (AdminRevocationList, error) {
	var r AdminRevocationList
	t := strings.TrimSpace(code)
	if !strings.HasPrefix(t, AdminRevocationPrefix) {
		return r, errors.New("admin revocation list must start with NAR1:")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, AdminRevocationPrefix))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}

// VerifyAdminRevocationList validates a signed AdminRevocationList against a trusted network,
// enforcing monotonic sequence number, root signature, and freshness window.
func VerifyAdminRevocationList(net TrustedNetwork, list AdminRevocationList, knownMinSeq uint64, nowUnix, skewSecs int64) (AdminVerifyErrorCode, error) {
	nowUnix, skewSecs = resolveNowAndSkew(nowUnix, skewSecs)
	derivedNetID, err := NetworkIDFromSegmentPub(net.SegmentPub)
	if err != nil || strings.TrimSpace(net.NetworkID) == "" || !strings.EqualFold(derivedNetID, strings.TrimSpace(net.NetworkID)) {
		return ErrCodeInvalidNetwork, errors.New("trusted network root or network_id invalid")
	}
	if list.Version != AdminRevocationVersion || list.RevocationSeq == 0 {
		return ErrCodeRevocationInvalidSig, errors.New("invalid admin revocation list version or sequence")
	}
	if !strings.EqualFold(strings.TrimSpace(list.NetworkID), derivedNetID) {
		return ErrCodeCrossNetwork, errors.New("revocation list belongs to a different network")
	}
	if list.RevocationSeq < knownMinSeq {
		return ErrCodeRevocationRollback, fmt.Errorf("revocation list rollback blocked: seq %d < known %d", list.RevocationSeq, knownMinSeq)
	}
	if list.UpdatedAt <= 0 || list.ExpiresAt <= list.UpdatedAt {
		return ErrCodeRevocationStale, errors.New("revocation list has invalid freshness window")
	}
	if list.ExpiresAt-list.UpdatedAt > MaxRevocationFreshSeconds {
		return ErrCodeRevocationStale, errors.New("revocation list freshness window exceeds policy maximum")
	}
	if err := VerifyRootQuorum(net.SegmentPub, CanonicalAdminRevocationBytes(list), list.RootSigB64, list.RootCosigs); err != nil {
		return ErrCodeRevocationInvalidSig, fmt.Errorf("revocation list root signature invalid: %w", err)
	}
	if list.UpdatedAt > nowUnix+skewSecs {
		return ErrCodeRevocationStale, errors.New("revocation list updated_at is in the future")
	}
	if nowUnix-skewSecs > list.ExpiresAt {
		return ErrCodeRevocationStale, fmt.Errorf("revocation list expired at %d", list.ExpiresAt)
	}
	return ErrCodeNone, nil
}

func failVerify(netID, devPub string, g NetworkAdminGrant, reqPerm AdminPermission, nowUnix int64, code AdminVerifyErrorCode, msg string) (AdminVerifyResult, error) {
	res := AdminVerifyResult{
		verified:            false,
		NetworkID:           netID,
		DeviceSignPub:       devPub,
		GrantID:             g.GrantID,
		GrantSeq:            g.GrantSeq,
		RequiredPerm:        reqPerm,
		RevocationConfirmed: false,
		VerifiedAt:          nowUnix,
		ErrorCode:           code,
		Reason:              msg,
	}
	return res, fmt.Errorf("%s: %s", code, msg)
}

// VerifyNetworkAdmin is the single authoritative verifier for network admin authorization.
// Verification inputs: locally pinned TrustedNetwork, cryptographically verified Device identity,
// signed NetworkAdminGrant, required AdminPermission, current RevocationState, and evaluation time.
// Any failure returns Allowed() == false and a non-nil error.
func VerifyNetworkAdmin(in AdminVerifyInput) (AdminVerifyResult, error) {
	nowUnix, skewSecs := resolveNowAndSkew(in.NowUnix, in.ClockSkewSecs)
	netID := strings.TrimSpace(in.Network.NetworkID)
	devPub := strings.TrimSpace(in.Device.DeviceSignPub)

	// 1. Validate local trusted network anchor
	segPub, err := DecodeSegmentPub(in.Network.SegmentPub)
	if err != nil {
		return failVerify(netID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeInvalidNetwork, "invalid trusted network segment public key")
	}
	derivedNetID, err := NetworkIDFromSegmentPub(in.Network.SegmentPub)
	if err != nil || netID == "" || !strings.EqualFold(derivedNetID, netID) {
		return failVerify(netID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeInvalidNetwork, "trusted network_id does not match segment_pub")
	}
	rootSigners, _, err := EffectiveRootSigners(segPub)
	if err != nil {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeInvalidNetwork, err.Error())
	}

	// 2. Validate verified device identity
	if !in.Device.ProofVerified {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeDeviceProofMissing, "device operation signature proof not verified")
	}
	if in.Device.MemberRevoked {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeDeviceRevoked, "device member certificate is revoked")
	}
	if !strings.EqualFold(strings.TrimSpace(in.Device.NetworkID), derivedNetID) {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeCrossNetwork, "device identity belongs to a different network")
	}
	devPubBytes, err := base64.RawURLEncoding.DecodeString(devPub)
	if err != nil || len(devPubBytes) != ed25519.PublicKeySize {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeDeviceCertInvalid, "invalid device signing public key")
	}
	if _, isRootKey := rootSigners[devPub]; isRootKey {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeDeviceCertInvalid, "network root key cannot act as a chat device key")
	}
	if strings.TrimSpace(in.Device.CertRole) != "peer" {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeInvalidMemberCertRole, "ordinary member certificate role must be peer")
	}
	if in.Device.CertExpiresAt <= 0 {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeDeviceCertInvalid, "device certificate missing expiry")
	}
	if nowUnix-skewSecs > in.Device.CertExpiresAt {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeDeviceCertExpired, "device member certificate expired")
	}

	// 3. Validate required permission & grant structure
	if !IsValidAdminPermission(in.RequiredPerm) {
		return failVerify(derivedNetID, devPub, in.Grant, in.RequiredPerm, nowUnix, ErrCodeInvalidPermissions, fmt.Sprintf("unknown or forbidden required permission %q", in.RequiredPerm))
	}
	g := in.Grant
	if g.Version != AdminGrantVersion || strings.TrimSpace(g.GrantID) == "" || g.GrantSeq == 0 {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidGrant, "grant missing version, grant_id, or positive grant_seq")
	}
	if g.MaxDelegation != 0 {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeDelegationForbidden, "admin grant delegation/re-granting is strictly forbidden")
	}
	if !strings.EqualFold(strings.TrimSpace(g.NetworkID), derivedNetID) {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeCrossNetwork, "admin grant belongs to a different network")
	}
	if strings.TrimSpace(g.DeviceSignPub) != devPub {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeDeviceMismatch, "admin grant is bound to a different device")
	}

	// Validate permissions are canonical, sorted, unique, and all allowed
	normPerms, err := NormalizeAdminPermissions(g.Permissions)
	if err != nil {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidPermissions, err.Error())
	}
	if len(normPerms) != len(g.Permissions) {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidPermissions, "grant permissions contain duplicates")
	}
	hasRequired := false
	for i, p := range g.Permissions {
		if p != normPerms[i] {
			return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidPermissions, "grant permissions not in canonical sorted order")
		}
		if p == in.RequiredPerm {
			hasRequired = true
		}
	}
	if !hasRequired {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodePermissionDenied, fmt.Sprintf("grant does not include permission %q", in.RequiredPerm))
	}

	// 4. Validate timestamps and effective window with bounded clock skew
	if g.IssuedAt <= 0 || g.NotBefore <= 0 || g.ExpiresAt <= g.NotBefore {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidGrant, "grant has invalid timestamps")
	}
	if g.ExpiresAt-g.NotBefore > MaxAdminGrantTTLSeconds {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidGrant, "grant validity duration exceeds policy maximum")
	}
	if g.NotBefore < g.IssuedAt-skewSecs {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidGrant, "grant not_before predates issued_at beyond clock skew")
	}
	if g.IssuedAt > nowUnix+skewSecs {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeGrantNotYetValid, "grant issued_at is in the future")
	}
	if nowUnix+skewSecs < g.NotBefore {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeGrantNotYetValid, "grant is not yet effective")
	}
	if nowUnix-skewSecs > g.ExpiresAt {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeGrantExpired, "admin grant expired")
	}

	// 5. Verify issuer belongs to trusted network root and root signature covers all fields
	issuerPub := strings.TrimSpace(g.IssuerRootPub)
	if _, ok := rootSigners[issuerPub]; !ok {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeUntrustedIssuer, "grant issuer is not a trusted root signer of this network")
	}
	if err := VerifyRootQuorum(in.Network.SegmentPub, CanonicalAdminGrantBytes(g), g.RootSigB64, g.RootCosigs); err != nil {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidSignature, err.Error())
	}

	// 6. Fail-closed revocation verification
	if in.Revocation.OfflineUnconfirmed || in.Revocation.Status == RevocationStatusUnknown || in.Revocation.List == nil {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeRevocationUnavailable, "revocation state unavailable or node offline; admin action refused")
	}
	if in.Revocation.Status == RevocationStatusStale {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeRevocationStale, "revocation state is stale; admin action refused")
	}
	if in.Revocation.Status != RevocationStatusSynced {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeRevocationUnavailable, "revocation state not synced; admin action refused")
	}
	revCode, revErr := VerifyAdminRevocationList(in.Network, *in.Revocation.List, in.Revocation.KnownMinSeq, nowUnix, skewSecs)
	if revErr != nil {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, revCode, revErr.Error())
	}
	revList := *in.Revocation.List
	if revList.MinValidGrantSeq > 0 && g.GrantSeq < revList.MinValidGrantSeq {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeGrantRevoked, fmt.Sprintf("grant seq %d below min_valid_grant_seq %d", g.GrantSeq, revList.MinValidGrantSeq))
	}
	for _, revokedSeq := range revList.RevokedGrantSeqs {
		if revokedSeq == g.GrantSeq {
			return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeGrantRevoked, fmt.Sprintf("grant seq %d has been revoked", g.GrantSeq))
		}
	}
	for _, revokedPub := range revList.RevokedDevicePubs {
		if strings.TrimSpace(revokedPub) == devPub {
			return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeGrantRevoked, "device admin authority has been revoked")
		}
	}

	digest, err := GrantDigest(g)
	if err != nil {
		return failVerify(derivedNetID, devPub, g, in.RequiredPerm, nowUnix, ErrCodeInvalidGrant, err.Error())
	}
	return AdminVerifyResult{
		verified:            true,
		NetworkID:           derivedNetID,
		DeviceSignPub:       devPub,
		GrantID:             g.GrantID,
		GrantSeq:            g.GrantSeq,
		GrantDigest:         digest,
		GrantedPerms:        normPerms,
		RequiredPerm:        in.RequiredPerm,
		RevocationSeq:       revList.RevocationSeq,
		RevocationConfirmed: true,
		ExpiresAt:           g.ExpiresAt,
		VerifiedAt:          nowUnix,
		ErrorCode:           ErrCodeNone,
	}, nil
}

// CanonicalEnrollGrantBytes produces the canonical signed bytes for an EnrollmentServiceGrant.
func CanonicalEnrollGrantBytes(g EnrollmentServiceGrant) []byte {
	buf := []byte("ESG1\x00")
	buf = appendUint64(buf, uint64(g.Version))
	buf = appendLenField(buf, g.GrantID)
	buf = appendLenField(buf, g.NetworkID)
	buf = appendLenField(buf, g.ServiceSignPub)
	buf = appendLenField(buf, g.AllowedRole)
	var flags uint64
	if g.CanIssueAdmin {
		flags |= 1 << 0
	}
	if g.CanDelegate {
		flags |= 1 << 1
	}
	if g.CanSignUpdates {
		flags |= 1 << 2
	}
	buf = appendUint64(buf, flags)
	buf = appendUint64(buf, g.GrantSeq)
	buf = appendUint64(buf, uint64(g.IssuedAt))
	buf = appendUint64(buf, uint64(g.NotBefore))
	buf = appendUint64(buf, uint64(g.ExpiresAt))
	buf = appendLenField(buf, g.IssuerRootPub)
	return buf
}

// EncodeEnrollGrant encodes an EnrollmentServiceGrant to ESG1:...
func EncodeEnrollGrant(g EnrollmentServiceGrant) (string, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return EnrollGrantPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeEnrollGrant decodes an ESG1:... string.
func DecodeEnrollGrant(code string) (EnrollmentServiceGrant, error) {
	var g EnrollmentServiceGrant
	t := strings.TrimSpace(code)
	if !strings.HasPrefix(t, EnrollGrantPrefix) {
		return g, errors.New("enrollment service grant must start with ESG1:")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, EnrollGrantPrefix))
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	return g, nil
}

// VerifyEnrollmentServiceGrant validates that an enrollment service holds a valid, unrevoked,
// strictly member-only root authorization.
func VerifyEnrollmentServiceGrant(net TrustedNetwork, g EnrollmentServiceGrant, rev RevocationState, nowUnix, skewSecs int64) error {
	nowUnix, skewSecs = resolveNowAndSkew(nowUnix, skewSecs)
	segPub, err := DecodeSegmentPub(net.SegmentPub)
	if err != nil {
		return err
	}
	derivedNetID, err := NetworkIDFromSegmentPub(net.SegmentPub)
	if err != nil || !strings.EqualFold(strings.TrimSpace(net.NetworkID), derivedNetID) {
		return errors.New("trusted network invalid")
	}
	rootSigners, _, err := EffectiveRootSigners(segPub)
	if err != nil {
		return err
	}
	if g.Version != EnrollGrantVersion || strings.TrimSpace(g.GrantID) == "" || g.GrantSeq == 0 {
		return errors.New("invalid enrollment service grant header")
	}
	if !strings.EqualFold(strings.TrimSpace(g.NetworkID), derivedNetID) {
		return errors.New("enrollment service grant network mismatch")
	}
	spBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(g.ServiceSignPub))
	if err != nil || len(spBytes) != ed25519.PublicKeySize {
		return errors.New("invalid enrollment service public key")
	}
	if _, isRoot := rootSigners[strings.TrimSpace(g.ServiceSignPub)]; isRoot {
		return errors.New("network root key cannot be used as enrollment service key")
	}
	if g.AllowedRole != string(PrincipalMember) || g.CanIssueAdmin || g.CanDelegate || g.CanSignUpdates {
		return errors.New("enrollment service grant must be strictly member-only")
	}
	if g.IssuedAt <= 0 || g.NotBefore <= 0 || g.ExpiresAt <= g.NotBefore || g.ExpiresAt-g.NotBefore > MaxEnrollGrantTTLSeconds {
		return errors.New("enrollment service grant validity window invalid")
	}
	if nowUnix+skewSecs < g.NotBefore {
		return errors.New("enrollment service grant not yet valid")
	}
	if nowUnix-skewSecs > g.ExpiresAt {
		return errors.New("enrollment service grant expired")
	}
	if _, ok := rootSigners[strings.TrimSpace(g.IssuerRootPub)]; !ok {
		return errors.New("enrollment service grant issuer untrusted")
	}
	if err := VerifyRootQuorum(net.SegmentPub, CanonicalEnrollGrantBytes(g), g.RootSigB64, g.RootCosigs); err != nil {
		return fmt.Errorf("enrollment service grant signature invalid: %w", err)
	}
	switch rev.Status {
	case RevocationStatusSynced:
		if rev.List == nil {
			return errors.New("revocation_state_unknown")
		}
		if _, err := VerifyAdminRevocationList(net, *rev.List, rev.KnownMinSeq, nowUnix, skewSecs); err != nil {
			return err
		}
		for _, pub := range rev.List.RevokedDevicePubs {
			if strings.TrimSpace(pub) == strings.TrimSpace(g.ServiceSignPub) {
				return errors.New("enrollment service key has been revoked")
			}
		}
	default:
		// Unknown or Stale fail closed, mirroring the admin path (SALP-M9):
		// an enrollment service must not issue while revocation state is
		// unconfirmed.
		return fmt.Errorf("revocation_state_%s", strings.ToLower(string(rev.Status)))
	}
	return nil
}

// CanonicalJoinInviteBytes produces the canonical signed bytes for a JoinInvite.
// It signs TokenHash (not raw Token) so verifiers check commitment and audit logs never store raw Token.
func CanonicalJoinInviteBytes(inv JoinInvite) []byte {
	buf := []byte("INV3\x00")
	buf = appendUint64(buf, uint64(inv.Version))
	buf = appendLenField(buf, inv.InviteID)
	buf = appendLenField(buf, inv.NetworkID)
	buf = appendLenField(buf, inv.NetworkName)
	buf = appendLenField(buf, inv.SegmentPub)
	buf = appendLenField(buf, inv.Role)
	buf = appendLenField(buf, inv.ServiceSignPub)
	buf = appendLenField(buf, inv.ServiceEndpoint)
	buf = appendLenField(buf, inv.TokenHash)
	buf = appendUint64(buf, uint64(inv.MaxUses))
	buf = appendUint64(buf, uint64(inv.IssuedAt))
	buf = appendUint64(buf, uint64(inv.ExpiresAt))
	if strings.TrimSpace(inv.ReleasePubFingerprint) != "" || inv.MinReleaseSeq > 0 {
		buf = appendLenField(buf, "REL1")
		buf = appendLenField(buf, strings.TrimSpace(inv.ReleasePubFingerprint))
		buf = appendUint64(buf, inv.MinReleaseSeq)
	}
	if len(inv.BootstrapPeers) > 0 {
		buf = appendLenField(buf, "BP1")
		buf = appendUint64(buf, uint64(len(inv.BootstrapPeers)))
		for _, peer := range inv.BootstrapPeers {
			buf = appendLenField(buf, peer)
		}
	}
	return buf
}

// EncodeJoinInvite encodes a JoinInvite to INV3:...
func EncodeJoinInvite(inv JoinInvite) (string, error) {
	raw, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	return JoinInvitePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeJoinInvite decodes an INV3:... invite string.
func DecodeJoinInvite(code string) (JoinInvite, error) {
	var inv JoinInvite
	t := strings.TrimSpace(code)
	if !strings.HasPrefix(t, JoinInvitePrefix) {
		return inv, errors.New("invite code must start with INV3:")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, JoinInvitePrefix))
	if err != nil {
		return inv, err
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		return inv, err
	}
	return inv, nil
}

// HashInviteToken returns the canonical SHA-256 hex digest of an invite bearer token.
func HashInviteToken(token string) string {
	sum := sha256.Sum256([]byte("inv3-tok:" + strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

// VerifyJoinInvite verifies an ordinary-member join invite against its embedded (or pinned) network root.
// If expectedNet is non-nil, the invite MUST match expectedNet (prevents silent network replacement).
func VerifyJoinInvite(expectedNet *TrustedNetwork, inv JoinInvite, nowUnix, skewSecs int64) error {
	nowUnix, skewSecs = resolveNowAndSkew(nowUnix, skewSecs)
	if inv.Version != JoinInviteVersion || strings.TrimSpace(inv.InviteID) == "" {
		return errors.New("invalid invite header")
	}
	if inv.Role != string(PrincipalMember) {
		return errors.New("join invite may only authorize ordinary member role")
	}
	if inv.MaxUses <= 0 || inv.MaxUses > MaxInviteUses {
		return errors.New("invalid invite max_uses")
	}
	if strings.TrimSpace(inv.Token) == "" || strings.TrimSpace(inv.TokenHash) == "" {
		return errors.New("invite missing token or commitment")
	}
	computedHash := HashInviteToken(inv.Token)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(inv.TokenHash))), []byte(computedHash)) != 1 {
		return errors.New("invite token hash mismatch")
	}
	derivedNetID, err := NetworkIDFromSegmentPub(inv.SegmentPub)
	if err != nil {
		return fmt.Errorf("invite segment_pub invalid: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(inv.NetworkID), derivedNetID) {
		return errors.New("invite network_id does not match segment_pub")
	}
	if expectedNet != nil {
		expID, err := NetworkIDFromSegmentPub(expectedNet.SegmentPub)
		if err != nil || !strings.EqualFold(expID, derivedNetID) || !strings.EqualFold(strings.TrimSpace(expectedNet.NetworkID), derivedNetID) {
			return errors.New("invite belongs to a different network than locally pinned trust root")
		}
	}
	if strings.TrimSpace(inv.ServiceSignPub) != "" {
		spBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(inv.ServiceSignPub))
		if err != nil || len(spBytes) != ed25519.PublicKeySize {
			return errors.New("invalid enrollment service public key in invite")
		}
	}
	if fp := strings.TrimSpace(inv.ReleasePubFingerprint); fp != "" {
		if len(fp) > 128 || strings.ContainsAny(fp, " \t\r\n") {
			return errors.New("invalid release publisher fingerprint in invite")
		}
	}
	if inv.IssuedAt <= 0 || inv.ExpiresAt <= inv.IssuedAt || inv.ExpiresAt-inv.IssuedAt > MaxInviteTTLSeconds {
		return errors.New("invite validity window invalid")
	}
	if nowUnix-skewSecs > inv.ExpiresAt {
		return errors.New("invite expired")
	}
	if inv.IssuedAt > nowUnix+skewSecs {
		return errors.New("invite issued_at in future")
	}
	if len(inv.BootstrapPeers) > MaxJoinInviteBootstrapPeers {
		return fmt.Errorf("invite has too many bootstrap peers (max %d)", MaxJoinInviteBootstrapPeers)
	}
	if len(inv.BootstrapPeers) > 0 {
		normalized, err := NormalizeJoinBootstrapPeers(inv.BootstrapPeers)
		if err != nil {
			return fmt.Errorf("invite bootstrap peers invalid: %w", err)
		}
		if len(normalized) != len(inv.BootstrapPeers) {
			return errors.New("invite bootstrap peers must be unique")
		}
		for i := range normalized {
			if normalized[i] != inv.BootstrapPeers[i] {
				return errors.New("invite bootstrap peers must be canonical")
			}
		}
	}
	if err := VerifyRootQuorum(inv.SegmentPub, CanonicalJoinInviteBytes(inv), inv.RootSigB64, inv.RootCosigs); err != nil {
		return fmt.Errorf("invite root signature invalid: %w", err)
	}
	return nil
}

// SignDeviceOperation signs a domain-separated operation payload with a device's own Ed25519 key.
func SignDeviceOperation(deviceSignPrivB64, domain string, payload []byte) (string, error) {
	sk, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(deviceSignPrivB64))
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		return "", errors.New("invalid device signing private key")
	}
	defer clear(sk)
	msg := appendLenField([]byte("DEVOP1\x00"), domain)
	msg = appendUint64(msg, uint64(len(payload)))
	msg = append(msg, payload...)
	sig := ed25519.Sign(ed25519.PrivateKey(sk), msg)
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyDeviceOperationSignature verifies a device operation signature produced by SignDeviceOperation.
func VerifyDeviceOperationSignature(deviceSignPubB64, domain string, payload []byte, sigB64 string) error {
	pk, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(deviceSignPubB64))
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return errors.New("invalid device signing public key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid device operation signature encoding")
	}
	msg := appendLenField([]byte("DEVOP1\x00"), domain)
	msg = appendUint64(msg, uint64(len(payload)))
	msg = append(msg, payload...)
	if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
		return errors.New("device operation signature invalid")
	}
	return nil
}

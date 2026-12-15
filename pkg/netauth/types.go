package netauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// Wire prefixes
	SegmentPubPrefix      = "PUB2:"
	AdminGrantPrefix      = "NAG1:"
	AdminRevocationPrefix = "NAR1:"
	EnrollGrantPrefix     = "ESG1:"
	JoinInvitePrefix      = "INV3:"

	// MaxJoinInviteBootstrapPeers bounds the optional EasyTier endpoints
	// carried inside a signed join invite for first-connection bootstrap.
	MaxJoinInviteBootstrapPeers = 8

	// Protocol versions
	AdminGrantVersion      = 1
	AdminRevocationVersion = 1
	EnrollGrantVersion     = 1
	JoinInviteVersion      = 3

	// Policy defaults & bounds
	DefaultClockSkewSeconds    int64 = 120        // +/- 2 minutes clock skew tolerance
	MaxClockSkewSeconds        int64 = 300        // hard cap on caller-supplied clock skew
	DefaultAdminGrantTTLSecs   int64 = 7 * 86400  // 7 days default admin grant validity
	MaxAdminGrantTTLSeconds    int64 = 30 * 86400 // 30 days hard upper bound for admin grant validity
	DefaultRevocationFreshSecs int64 = 24 * 3600  // 24 hours default revocation list freshness window
	MaxRevocationFreshSeconds  int64 = 7 * 86400  // 7 days hard upper bound for revocation list freshness window
	DefaultEnrollGrantTTLSecs  int64 = 24 * 3600  // 24 hours default enrollment service grant validity
	MaxEnrollGrantTTLSeconds   int64 = 7 * 86400  // 7 days hard upper bound for enrollment service grant
	DefaultInviteTTLSeconds    int64 = 10 * 60    // 10 minutes default single-use member invite TTL
	MaxInviteTTLSeconds        int64 = 24 * 3600  // 24 hours hard upper bound for invite TTL
	MaxInviteUses              int   = 50         // hard upper bound on invite uses

	// Product / role separation constants
	ClientProductName       = "樽海鞘"
	RootTerminalProductName = "樽海鞘根管理终端"
	BinaryRoleClient        = "client"
	BinaryRoleRootTerminal  = "root-terminal"
)

// PrincipalKind explicitly separates the four security principals in the network.
type PrincipalKind string

const (
	PrincipalNetworkRoot       PrincipalKind = "network_root"
	PrincipalNetworkAdmin      PrincipalKind = "network_admin"
	PrincipalMember            PrincipalKind = "member"
	PrincipalEnrollmentService PrincipalKind = "enrollment_service"
)

// AdminPermission enumerates the only permissions allowed inside a NetworkAdminGrant.
// Root-only capabilities (create_network, manage_root, grant_admin, renew_grant, delegate)
// and forbidden capabilities (billing_exempt, sign_as_other, read_private_history) are never valid.
type AdminPermission string

const (
	PermGroupGovern      AdminPermission = "group.govern"
	PermGroupTransfer    AdminPermission = "group.transfer"
	PermGroupDissolve    AdminPermission = "group.dissolve"
	PermNetworkInvite    AdminPermission = "network.invite"
	PermNetworkAuditRead AdminPermission = "network.audit.read"
)

var validAdminPermissions = map[AdminPermission]bool{
	PermGroupGovern:      true,
	PermGroupTransfer:    true,
	PermGroupDissolve:    true,
	PermNetworkInvite:    true,
	PermNetworkAuditRead: true,
}

// AllowedAdminPermissions returns a sorted copy of all valid NetworkAdminGrant permissions.
func AllowedAdminPermissions() []AdminPermission {
	return []AdminPermission{
		PermGroupDissolve,
		PermGroupGovern,
		PermGroupTransfer,
		PermNetworkAuditRead,
		PermNetworkInvite,
	}
}

// IsValidAdminPermission reports whether p is an allowed NetworkAdminGrant permission.
func IsValidAdminPermission(p AdminPermission) bool {
	return validAdminPermissions[p]
}

// NormalizeAdminPermissions validates, deduplicates, and canonically sorts a permission list.
func NormalizeAdminPermissions(perms []AdminPermission) ([]AdminPermission, error) {
	if len(perms) == 0 {
		return nil, errors.New("at least one admin permission is required")
	}
	seen := make(map[AdminPermission]bool, len(perms))
	out := make([]AdminPermission, 0, len(perms))
	for _, raw := range perms {
		p := AdminPermission(strings.TrimSpace(string(raw)))
		if !validAdminPermissions[p] {
			return nil, fmt.Errorf("invalid or forbidden admin permission %q", raw)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// SegmentPublic mirrors the network trust anchor encoded in PUB2:...
type SegmentPublic struct {
	Version       int      `json:"v"`
	SignPubB64    string   `json:"sp"`
	KEMEncapB64   string   `json:"ke"`
	DHPubB64      string   `json:"dh"`
	RootSignPubs  []string `json:"rsp,omitempty"`
	RootThreshold int      `json:"rt,omitempty"`
}

// RootCosig carries a single root co-signer signature for M-of-N networks.
type RootCosig struct {
	SignerPubB64 string `json:"sp"`
	SigB64       string `json:"sig"`
}

// TrustedNetwork is the locally pinned network root. Callers MUST populate this from local trusted
// state, never from untrusted remote request payloads.
type TrustedNetwork struct {
	NetworkID   string `json:"network_id"`
	SegmentPub  string `json:"segment_pub"`
	DisplayName string `json:"display_name,omitempty"`
}

// VerifiedDeviceIdentity represents a device whose AdmissionCert and per-operation signature
// have been cryptographically verified before authorization is evaluated.
type VerifiedDeviceIdentity struct {
	NetworkID     string `json:"network_id"`
	DeviceSignPub string `json:"device_sign_pub"`
	Alias         string `json:"alias,omitempty"`
	CertRole      string `json:"cert_role"`       // MUST be "peer" (member cert never holds admin role)
	CertExpiresAt int64  `json:"cert_expires_at"` // Unix seconds
	ProofVerified bool   `json:"proof_verified"`  // MUST be true (device signed current operation)
	MemberRevoked bool   `json:"member_revoked"`  // true if device member identity is revoked
}

// NetworkAdminGrant is a root-signed, non-delegable, per-network, per-device admin authorization.
type NetworkAdminGrant struct {
	Version       int               `json:"v"`
	GrantID       string            `json:"grant_id"`
	NetworkID     string            `json:"network_id"`
	DeviceSignPub string            `json:"device_sign_pub"`
	Permissions   []AdminPermission `json:"permissions"`
	GrantSeq      uint64            `json:"grant_seq"`
	IssuedAt      int64             `json:"issued_at"`
	NotBefore     int64             `json:"not_before"`
	ExpiresAt     int64             `json:"expires_at"`
	MaxDelegation int               `json:"max_delegation"` // MUST be 0 (no sub-delegation / self-renewal)
	IssuerRootPub string            `json:"issuer_root_pub"`
	RootSigB64    string            `json:"root_sig"`
	RootCosigs    []RootCosig       `json:"root_cosigs,omitempty"`
}

// AdminRevocationList is a per-network, monotonic, freshness-bounded revocation state signed by the network root.
type AdminRevocationList struct {
	Version           int         `json:"v"`
	NetworkID         string      `json:"network_id"`
	RevocationSeq     uint64      `json:"revocation_seq"`
	MinValidGrantSeq  uint64      `json:"min_valid_grant_seq,omitempty"`
	RevokedGrantSeqs  []uint64    `json:"revoked_grant_seqs,omitempty"`
	RevokedDevicePubs []string    `json:"revoked_device_pubs,omitempty"`
	UpdatedAt         int64       `json:"updated_at"`
	ExpiresAt         int64       `json:"expires_at"`
	RootSigB64        string      `json:"root_sig"`
	RootCosigs        []RootCosig `json:"root_cosigs,omitempty"`
}

// RevocationStatus describes local knowledge of the network's admin revocation state.
type RevocationStatus string

const (
	RevocationStatusUnknown RevocationStatus = "unknown" // Never synced; admin operations MUST fail closed
	RevocationStatusStale   RevocationStatus = "stale"   // Local revocation state expired; admin operations MUST fail closed
	RevocationStatusSynced  RevocationStatus = "synced"  // Fresh signed revocation list available
)

// RevocationState is supplied to VerifyNetworkAdmin. When Status != synced or List == nil or List is stale,
// VerifyNetworkAdmin rejects admin privileges (fail-closed) while normal member capabilities stay unaffected.
type RevocationState struct {
	Status             RevocationStatus     `json:"status"`
	KnownMinSeq        uint64               `json:"known_min_seq"`
	List               *AdminRevocationList `json:"list,omitempty"`
	OfflineUnconfirmed bool                 `json:"offline_unconfirmed,omitempty"`
}

// AdminVerifyInput holds all inputs to VerifyNetworkAdmin.
type AdminVerifyInput struct {
	Network       TrustedNetwork
	Device        VerifiedDeviceIdentity
	Grant         NetworkAdminGrant
	RequiredPerm  AdminPermission
	Revocation    RevocationState
	NowUnix       int64 // 0 defaults to current UTC time
	ClockSkewSecs int64 // <= 0 defaults to DefaultClockSkewSeconds (120s)
}

// AdminVerifyErrorCode classifies verification failures deterministically.
type AdminVerifyErrorCode string

const (
	ErrCodeNone                  AdminVerifyErrorCode = ""
	ErrCodeInvalidNetwork        AdminVerifyErrorCode = "invalid_network"
	ErrCodeDeviceProofMissing    AdminVerifyErrorCode = "device_proof_missing"
	ErrCodeDeviceRevoked         AdminVerifyErrorCode = "device_revoked"
	ErrCodeDeviceCertInvalid     AdminVerifyErrorCode = "device_cert_invalid"
	ErrCodeDeviceCertExpired     AdminVerifyErrorCode = "device_cert_expired"
	ErrCodeInvalidMemberCertRole AdminVerifyErrorCode = "invalid_member_cert_role"
	ErrCodeCrossNetwork          AdminVerifyErrorCode = "cross_network"
	ErrCodeDeviceMismatch        AdminVerifyErrorCode = "device_mismatch"
	ErrCodeInvalidGrant          AdminVerifyErrorCode = "invalid_grant"
	ErrCodeDelegationForbidden   AdminVerifyErrorCode = "delegation_forbidden"
	ErrCodeInvalidPermissions    AdminVerifyErrorCode = "invalid_permissions"
	ErrCodePermissionDenied      AdminVerifyErrorCode = "permission_denied"
	ErrCodeGrantNotYetValid      AdminVerifyErrorCode = "grant_not_yet_valid"
	ErrCodeGrantExpired          AdminVerifyErrorCode = "grant_expired"
	ErrCodeUntrustedIssuer       AdminVerifyErrorCode = "untrusted_issuer"
	ErrCodeInvalidSignature      AdminVerifyErrorCode = "invalid_signature"
	ErrCodeRevocationUnavailable AdminVerifyErrorCode = "revocation_unavailable"
	ErrCodeRevocationStale       AdminVerifyErrorCode = "revocation_stale"
	ErrCodeRevocationRollback    AdminVerifyErrorCode = "revocation_rollback"
	ErrCodeRevocationInvalidSig  AdminVerifyErrorCode = "revocation_invalid_signature"
	ErrCodeGrantRevoked          AdminVerifyErrorCode = "grant_revoked"
)

// AdminVerifyResult is the sole proof object consumed by group governance policy.
// The unexported verified field prevents callers from constructing an authorized result from an external bool.
type AdminVerifyResult struct {
	verified            bool
	NetworkID           string               `json:"network_id"`
	DeviceSignPub       string               `json:"device_sign_pub"`
	GrantID             string               `json:"grant_id,omitempty"`
	GrantSeq            uint64               `json:"grant_seq,omitempty"`
	GrantDigest         string               `json:"grant_digest,omitempty"`
	GrantedPerms        []AdminPermission    `json:"granted_perms,omitempty"`
	RequiredPerm        AdminPermission      `json:"required_perm,omitempty"`
	RevocationSeq       uint64               `json:"revocation_seq,omitempty"`
	RevocationConfirmed bool                 `json:"revocation_confirmed"`
	ExpiresAt           int64                `json:"expires_at,omitempty"`
	VerifiedAt          int64                `json:"verified_at,omitempty"`
	ErrorCode           AdminVerifyErrorCode `json:"error_code,omitempty"`
	Reason              string               `json:"reason,omitempty"`
}

// Allowed returns true ONLY when VerifyNetworkAdmin succeeded end-to-end.
func (r AdminVerifyResult) Allowed() bool {
	return r.verified
}

// HasPermission reports whether this verified result includes perm.
func (r AdminVerifyResult) HasPermission(perm AdminPermission) bool {
	if !r.verified {
		return false
	}
	for _, p := range r.GrantedPerms {
		if p == perm {
			return true
		}
	}
	return false
}

// EnrollmentServiceGrant authorizes an online/co-located enrollment service to issue
// ordinary member certificates ONLY. It cannot grant admin authority, delegate, or sign updates.
type EnrollmentServiceGrant struct {
	Version        int         `json:"v"`
	GrantID        string      `json:"grant_id"`
	NetworkID      string      `json:"network_id"`
	ServiceSignPub string      `json:"service_sign_pub"`
	AllowedRole    string      `json:"allowed_role"`     // MUST be "member"
	CanIssueAdmin  bool        `json:"can_issue_admin"`  // MUST be false
	CanDelegate    bool        `json:"can_delegate"`     // MUST be false
	CanSignUpdates bool        `json:"can_sign_updates"` // MUST be false
	GrantSeq       uint64      `json:"grant_seq"`
	IssuedAt       int64       `json:"issued_at"`
	NotBefore      int64       `json:"not_before"`
	ExpiresAt      int64       `json:"expires_at"`
	IssuerRootPub  string      `json:"issuer_root_pub"`
	RootSigB64     string      `json:"root_sig"`
	RootCosigs     []RootCosig `json:"root_cosigs,omitempty"`
}

// JoinInvite is a root-signed ordinary member join invite (INV3:...) bound to a network
// and trusted enrollment service. Default: 1 use, 10-minute expiry.
type JoinInvite struct {
	Version               int         `json:"v"`
	InviteID              string      `json:"invite_id"`
	NetworkID             string      `json:"network_id"`
	NetworkName           string      `json:"network_name"`
	SegmentPub            string      `json:"segment_pub"`
	Role                  string      `json:"role"` // MUST be "member"
	ServiceSignPub        string      `json:"service_sign_pub"`
	ServiceEndpoint       string      `json:"service_endpoint,omitempty"`
	Token                 string      `json:"token"`      // secret bearer token (NOT logged in audit)
	TokenHash             string      `json:"token_hash"` // SHA-256 hex of Token, covered by root signature
	MaxUses               int         `json:"max_uses"`
	IssuedAt              int64       `json:"issued_at"`
	ExpiresAt             int64       `json:"expires_at"`
	ReleasePubFingerprint string      `json:"release_pub_fp,omitempty"`  // optional trusted release key fingerprint anchor
	MinReleaseSeq         uint64      `json:"min_release_seq,omitempty"` // optional minimum safe release update_seq
	BootstrapPeers        []string    `json:"bootstrap_peers,omitempty"` // optional reachable EasyTier underlay endpoints for first connection
	RootSigB64            string      `json:"root_sig"`
	RootCosigs            []RootCosig `json:"root_cosigs,omitempty"`
}

// NormalizeJoinBootstrapPeer validates and canonicalizes one EasyTier underlay
// endpoint carried by a join invite. Only tcp:// and udp:// with an explicit
// non-wildcard host are accepted.
func NormalizeJoinBootstrapPeer(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return "", errors.New("bootstrap peer must be tcp://host:port or udp://host:port")
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme != "tcp" && scheme != "udp" {
		return "", fmt.Errorf("unsupported bootstrap peer scheme %q", scheme)
	}
	host, portText, err := net.SplitHostPort(rest)
	if err != nil {
		return "", fmt.Errorf("invalid bootstrap peer address %q: %w", s, err)
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "", fmt.Errorf("bootstrap peer host must be explicit: %q", s)
	}
	if len(host) > 253 || strings.ContainsAny(host, " \t\r\n/\\@") {
		return "", fmt.Errorf("invalid bootstrap peer host: %q", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid bootstrap peer port in %q", s)
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// NormalizeJoinBootstrapPeers validates, canonicalizes and de-duplicates a
// bootstrap peer list while bounding its size.
func NormalizeJoinBootstrapPeers(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, raw := range values {
		peer, err := NormalizeJoinBootstrapPeer(raw)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[peer]; ok {
			continue
		}
		seen[peer] = struct{}{}
		out = append(out, peer)
	}
	if len(out) > MaxJoinInviteBootstrapPeers {
		return nil, fmt.Errorf("too many bootstrap peers (max %d)", MaxJoinInviteBootstrapPeers)
	}
	return out, nil
}

func appendLenField(buf []byte, s string) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	buf = append(buf, l[:]...)
	return append(buf, s...)
}

func appendUint64(buf []byte, v uint64) []byte {
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], v)
	return append(buf, num[:]...)
}

// DecodeSegmentPub decodes a PUB2:... segment public key string.
func DecodeSegmentPub(code string) (SegmentPublic, error) {
	var pub SegmentPublic
	t := strings.TrimSpace(code)
	if !strings.HasPrefix(t, SegmentPubPrefix) {
		return pub, errors.New("segment public key must start with PUB2:")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t, SegmentPubPrefix))
	if err != nil {
		return pub, err
	}
	if err := json.Unmarshal(raw, &pub); err != nil {
		return pub, err
	}
	if _, _, err := EffectiveRootSigners(pub); err != nil {
		return pub, err
	}
	return pub, nil
}

// EncodeSegmentPub encodes a SegmentPublic to PUB2:...
func EncodeSegmentPub(pub SegmentPublic) (string, error) {
	if _, _, err := EffectiveRootSigners(pub); err != nil {
		return "", err
	}
	raw, err := json.Marshal(pub)
	if err != nil {
		return "", err
	}
	return SegmentPubPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// CanonicalSegmentPubBytes produces deterministic canonical bytes for computing NetworkID.
func CanonicalSegmentPubBytes(pub SegmentPublic) []byte {
	buf := []byte("NETID1\x00")
	buf = appendUint64(buf, uint64(pub.Version))
	buf = appendLenField(buf, strings.TrimSpace(pub.SignPubB64))
	buf = appendLenField(buf, strings.TrimSpace(pub.KEMEncapB64))
	buf = appendLenField(buf, strings.TrimSpace(pub.DHPubB64))
	buf = appendUint64(buf, uint64(pub.RootThreshold))
	buf = appendUint64(buf, uint64(len(pub.RootSignPubs)))
	for _, sp := range pub.RootSignPubs {
		buf = appendLenField(buf, strings.TrimSpace(sp))
	}
	return buf
}

// NetworkIDFromSegmentPub computes the canonical 64-hex SHA-256 fingerprint of a PUB2:... network root.
func NetworkIDFromSegmentPub(segPubCode string) (string, error) {
	pub, err := DecodeSegmentPub(segPubCode)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(CanonicalSegmentPubBytes(pub))
	return hex.EncodeToString(sum[:]), nil
}

// EffectiveRootSigners returns the set of valid root Ed25519 public keys and the quorum threshold.
func EffectiveRootSigners(pub SegmentPublic) (map[string]ed25519.PublicKey, int, error) {
	if len(pub.RootSignPubs) >= 2 && pub.RootThreshold >= 2 {
		if pub.RootThreshold > len(pub.RootSignPubs) {
			return nil, 0, errors.New("invalid multisig threshold exceeding total signers")
		}
		allowed := make(map[string]ed25519.PublicKey, len(pub.RootSignPubs))
		for _, raw := range pub.RootSignPubs {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			pkBytes, err := base64.RawURLEncoding.DecodeString(s)
			if err != nil || len(pkBytes) != ed25519.PublicKeySize {
				return nil, 0, errors.New("invalid multisig root public key")
			}
			allowed[s] = ed25519.PublicKey(pkBytes)
		}
		if len(allowed) < pub.RootThreshold {
			return nil, 0, errors.New("distinct multisig root public keys fewer than threshold")
		}
		return allowed, pub.RootThreshold, nil
	}
	sp := strings.TrimSpace(pub.SignPubB64)
	spBytes, err := base64.RawURLEncoding.DecodeString(sp)
	if err != nil || len(spBytes) != ed25519.PublicKeySize {
		return nil, 0, errors.New("invalid segment sign public key")
	}
	return map[string]ed25519.PublicKey{
		sp: ed25519.PublicKey(spBytes),
	}, 1, nil
}

// VerifyRootQuorum verifies a single-root or M-of-N multisig root signature against segPubCode.
func VerifyRootQuorum(segPubCode string, canonicalPayload []byte, singleSigB64 string, cosigs []RootCosig) error {
	pub, err := DecodeSegmentPub(segPubCode)
	if err != nil {
		return err
	}
	allowed, threshold, err := EffectiveRootSigners(pub)
	if err != nil {
		return err
	}
	if threshold == 1 {
		primary := strings.TrimSpace(pub.SignPubB64)
		pk := allowed[primary]
		if s := strings.TrimSpace(singleSigB64); s != "" {
			if sigBytes, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(sigBytes) == ed25519.SignatureSize {
				if ed25519.Verify(pk, canonicalPayload, sigBytes) {
					return nil
				}
			}
		}
		for _, cs := range cosigs {
			if strings.TrimSpace(cs.SignerPubB64) == primary {
				if sigBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cs.SigB64)); err == nil && len(sigBytes) == ed25519.SignatureSize {
					if ed25519.Verify(pk, canonicalPayload, sigBytes) {
						return nil
					}
				}
			}
		}
		return errors.New("root signature invalid")
	}

	validSigners := make(map[string]bool, threshold)
	for _, cs := range cosigs {
		sp := strings.TrimSpace(cs.SignerPubB64)
		pk, ok := allowed[sp]
		if !ok || validSigners[sp] {
			continue
		}
		sigBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cs.SigB64))
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pk, canonicalPayload, sigBytes) {
			validSigners[sp] = true
		}
	}
	if len(validSigners) < threshold {
		return fmt.Errorf("multisig quorum unmet: %d/%d valid root signatures", len(validSigners), threshold)
	}
	return nil
}

// DeviceKeyFingerprint returns a non-secret 16-hex prefix fingerprint for audit logs and UI display.
func DeviceKeyFingerprint(pubB64 string) string {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(raw) == 0 {
		return "invalid"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// CheckExecutableRole blocks renaming the normal client to impersonate the root terminal or vice versa.
func CheckExecutableRole(expectedRole, exePath string) error {
	normPath := strings.ReplaceAll(strings.TrimSpace(exePath), `\`, "/")
	base := strings.ToLower(strings.TrimSpace(filepath.Base(normPath)))
	if base == "" {
		return nil
	}
	isRootName := strings.HasPrefix(base, strings.ToLower(RootTerminalProductName)) || strings.Contains(base, "rootterm")
	isClientName := !isRootName && (strings.HasPrefix(base, strings.ToLower(ClientProductName)) ||
		strings.Contains(base, "pioneer-hub"))

	switch expectedRole {
	case BinaryRoleClient:
		if isRootName {
			return fmt.Errorf("binary role mismatch: client binary cannot run as %q", filepath.Base(normPath))
		}
	case BinaryRoleRootTerminal:
		if isClientName {
			return fmt.Errorf("binary role mismatch: root terminal binary cannot run as %q", filepath.Base(normPath))
		}
	default:
		return fmt.Errorf("unknown expected binary role %q", expectedRole)
	}
	return nil
}

// Package pluginhost implements Salp's plugin lifecycle, capability
// enforcement, trust-tier verification and builtin/IPC/WASM runtimes.
package pluginhost

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// DefaultMinCoreVersion is the compatibility floor for built-ins and newly
// packed plugins. Change it only when the required host API changes.
const DefaultMinCoreVersion = "0.0.6"

// ErrInvalidManifest indicates a structurally invalid plugin manifest.
var ErrInvalidManifest = errors.New("pluginhost: invalid manifest")

// ErrSignatureInvalid indicates a signature failed verification.
var ErrSignatureInvalid = errors.New("pluginhost: signature invalid")

// ErrArtifactMismatch indicates artifact bytes do not match the manifest hash.
var ErrArtifactMismatch = errors.New("pluginhost: artifact hash or size mismatch")

// ErrNamespaceViolation indicates a plugin tried to use a protocol namespace
// it is not entitled to.
var ErrNamespaceViolation = errors.New("pluginhost: protocol namespace violation")

// ErrOfficialThresholdNotMet indicates official signatures did not reach the
// required 2/3 offline-root threshold.
var ErrOfficialThresholdNotMet = errors.New("pluginhost: official signature threshold not met")

// ErrRevoked indicates the plugin, publisher or certificate is revoked.
var ErrRevoked = errors.New("pluginhost: revoked")

type canonicalManifest struct {
	PluginID        string          `json:"plugin_id"`
	Name            string          `json:"name"`
	Version         string          `json:"version"`
	RuntimeType     int32           `json:"runtime_type"`
	ProtocolIDs     []string        `json:"protocol_ids"`
	Capabilities    []canonicalCap  `json:"capabilities"`
	MinCoreVersion  string          `json:"min_core_version"`
	ArtifactSHA256  string          `json:"artifact_sha256"`
	ArtifactSize    uint64          `json:"artifact_size"`
	PublisherPubkey string          `json:"publisher_pubkey"`
	AdmissionCert   string          `json:"admission_cert"`
	AgentTools      []*pb.AgentTool `json:"agent_tools,omitempty"`
}

type canonicalCap struct {
	Type  string `json:"type"`
	Scope string `json:"scope"`
}

// CanonicalManifestBytes returns the deterministic signed payload of a
// manifest (all fields except official_sig_chain and publisher_sig).
func CanonicalManifestBytes(m *pb.PluginManifest) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	caps := make([]canonicalCap, 0, len(m.GetCapabilities()))
	for _, c := range m.GetCapabilities() {
		caps = append(caps, canonicalCap{Type: c.GetType(), Scope: c.GetScope()})
	}
	return json.Marshal(canonicalManifest{
		PluginID:        m.GetPluginId(),
		Name:            m.GetName(),
		Version:         m.GetVersion(),
		RuntimeType:     int32(m.GetRuntimeType()),
		ProtocolIDs:     append([]string(nil), m.GetProtocolIds()...),
		Capabilities:    caps,
		MinCoreVersion:  m.GetMinCoreVersion(),
		ArtifactSHA256:  m.GetArtifactSha256(),
		ArtifactSize:    m.GetArtifactSize(),
		PublisherPubkey: base64.RawURLEncoding.EncodeToString(m.GetPublisherPubkey()),
		AdmissionCert:   base64.RawURLEncoding.EncodeToString(m.GetAdmissionCert()),
		AgentTools:      m.GetAgentTools(),
	})
}

// SignPluginManifestCommunity computes and sets publisher_sig using the
// publisher's Ed25519 private key.
func SignPluginManifestCommunity(m *pb.PluginManifest, publisherPriv ed25519.PrivateKey) error {
	if len(publisherPriv) != ed25519.PrivateKeySize {
		return errors.New("pluginhost: invalid publisher key")
	}
	if len(m.PublisherPubkey) == 0 {
		m.PublisherPubkey = publisherPriv.Public().(ed25519.PublicKey)
	}
	payload, err := CanonicalManifestBytes(m)
	if err != nil {
		return err
	}
	m.PublisherSig = ed25519.Sign(publisherPriv, payload)
	return nil
}

// AddOfficialSignature appends one offline-root signature over the manifest.
func AddOfficialSignature(m *pb.PluginManifest, rootPriv ed25519.PrivateKey) error {
	if len(rootPriv) != ed25519.PrivateKeySize {
		return errors.New("pluginhost: invalid root key")
	}
	payload, err := CanonicalManifestBytes(m)
	if err != nil {
		return err
	}
	m.OfficialSigChain = append(m.OfficialSigChain, ed25519.Sign(rootPriv, payload))
	return nil
}

func verifyArtifact(m *pb.PluginManifest, artifactPath string) error {
	if artifactPath == "" {
		return nil
	}
	raw, err := os.ReadFile(artifactPath)
	if err != nil {
		return fmt.Errorf("pluginhost: read artifact: %w", err)
	}
	if m.ArtifactSize != 0 && uint64(len(raw)) != m.ArtifactSize {
		return fmt.Errorf("%w: size got %d want %d", ErrArtifactMismatch, len(raw), m.ArtifactSize)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(strings.TrimSpace(m.ArtifactSha256))
	if want == "" || got != want {
		return fmt.Errorf("%w: hash got %s want %s", ErrArtifactMismatch, got, want)
	}
	return nil
}

// CheckRevocation checks the official network-wide revocation lists and
// certificate status for a manifest.
func CheckRevocation(m *pb.PluginManifest, trust *identity.TrustStore) error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	if trust == nil {
		return nil
	}
	if trust.IsRevokedHash(m.GetArtifactSha256()) {
		return fmt.Errorf("%w: artifact hash", ErrRevoked)
	}
	if trust.IsRevokedPublisher(m.GetPublisherPubkey()) {
		return fmt.Errorf("%w: publisher", ErrRevoked)
	}
	if len(m.GetAdmissionCert()) > 0 {
		if trust.IsRevokedCert(m.GetAdmissionCert()) {
			return fmt.Errorf("%w: admission certificate", ErrRevoked)
		}
		if len(m.GetPublisherPubkey()) == ed25519.PublicKeySize {
			claims, err := verifyCertAgainstAnyRoot(m.GetAdmissionCert(), trust)
			if err == nil && trust.IsRevokedPeer(claims.PeerID, claims.SubjectPubKey) {
				return fmt.Errorf("%w: peer", ErrRevoked)
			}
		}
	}
	return nil
}

func verifyCertAgainstAnyRoot(certBytes []byte, trust *identity.TrustStore) (*identity.AdmissionClaims, error) {
	if trust == nil {
		return nil, errors.New("pluginhost: no trust store")
	}
	roots := trust.Roots()
	var lastErr error
	for _, root := range roots {
		claims, err := identity.VerifyAdmissionCert(certBytes, root, nowFunc())
		if err == nil {
			return claims, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("pluginhost: no trusted roots")
	}
	return nil, lastErr
}

// VerifyPluginPackage performs the three-tier trust decision for a plugin
// package: official root signature chain, community AdmissionCert +
// publisher signature, or revoked. It also verifies the artifact hash/size
// when artifactPath is supplied.
func VerifyPluginPackage(m *pb.PluginManifest, artifactPath string, trust *identity.TrustStore) (pb.TrustTier, error) {
	if m == nil {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	if m.GetPluginId() == "" || m.GetVersion() == "" || len(m.GetProtocolIds()) == 0 {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: missing plugin id, version or protocols", ErrInvalidManifest)
	}
	if trust == nil {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, errors.New("pluginhost: nil trust store")
	}
	if err := CheckRevocation(m, trust); err != nil {
		return pb.TrustTier_TRUST_TIER_REVOKED, err
	}
	if err := verifyArtifact(m, artifactPath); err != nil {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, err
	}
	payload, err := CanonicalManifestBytes(m)
	if err != nil {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, err
	}

	// Official: count distinct anchored roots whose signature verifies over
	// the canonical manifest. Require at least 2/3 of configured roots.
	roots := trust.Roots()
	if len(roots) > 0 && len(m.GetOfficialSigChain()) > 0 {
		validRoots := 0
		for _, root := range roots {
			for _, sig := range m.GetOfficialSigChain() {
				if len(sig) == ed25519.SignatureSize && ed25519.Verify(root, payload, sig) {
					validRoots++
					break
				}
			}
		}
		// 2/3 threshold: ceil(2*n/3)
		threshold := (2*len(roots) + 2) / 3
		if threshold < 1 {
			threshold = 1
		}
		if validRoots >= threshold {
			return pb.TrustTier_TRUST_TIER_OFFICIAL, nil
		}
		if len(m.GetPublisherSig()) == 0 {
			return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: %d of %d roots, need %d", ErrOfficialThresholdNotMet, validRoots, len(roots), threshold)
		}
	}

	// Community: valid AdmissionCert for the publisher plus a publisher
	// Ed25519 signature over the manifest.
	if len(m.GetAdmissionCert()) == 0 || len(m.GetPublisherPubkey()) == 0 || len(m.GetPublisherSig()) == 0 {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: missing community admission cert or publisher signature", ErrSignatureInvalid)
	}
	if len(m.GetPublisherPubkey()) != ed25519.PublicKeySize {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: invalid publisher public key", ErrInvalidManifest)
	}
	claims, err := verifyCertAgainstAnyRoot(m.GetAdmissionCert(), trust)
	if err != nil {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("pluginhost: verify publisher admission cert: %w", err)
	}
	if !claims.SubjectPubKey.Equal(ed25519.PublicKey(m.GetPublisherPubkey())) {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: cert subject does not match publisher key", ErrSignatureInvalid)
	}
	if claims.NetworkID != "" && claims.NetworkID != identity.DefaultNetworkID {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: publisher cert for different network", ErrInvalidManifest)
	}
	if trust.IsRevokedPeer(claims.PeerID, claims.SubjectPubKey) {
		return pb.TrustTier_TRUST_TIER_REVOKED, fmt.Errorf("%w: publisher peer", ErrRevoked)
	}
	if len(m.GetPublisherSig()) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(m.GetPublisherPubkey()), payload, m.GetPublisherSig()) {
		return pb.TrustTier_TRUST_TIER_UNSPECIFIED, fmt.Errorf("%w: publisher signature", ErrSignatureInvalid)
	}
	return pb.TrustTier_TRUST_TIER_COMMUNITY, nil
}

// PublisherKeyPrefix returns the namespace prefix for a publisher public key.
func PublisherKeyPrefix(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// EnforceNamespace validates that a plugin of the given trust tier only uses
// protocol namespaces it is entitled to.
func EnforceNamespace(tier pb.TrustTier, publisherPub []byte, protocolID string) error {
	switch tier {
	case pb.TrustTier_TRUST_TIER_OFFICIAL:
		if strings.HasPrefix(protocolID, "/salp/official/") {
			return nil
		}
		return fmt.Errorf("%w: official plugin may only use /salp/official/*", ErrNamespaceViolation)
	case pb.TrustTier_TRUST_TIER_COMMUNITY:
		if len(publisherPub) == 0 {
			return fmt.Errorf("%w: community plugin missing publisher key", ErrNamespaceViolation)
		}
		prefix := "/pub/" + PublisherKeyPrefix(publisherPub) + "/"
		if strings.HasPrefix(protocolID, prefix) && !strings.HasPrefix(protocolID, "/salp/official/") {
			return nil
		}
		return fmt.Errorf("%w: community plugin must use %s*", ErrNamespaceViolation, prefix)
	case pb.TrustTier_TRUST_TIER_REVOKED:
		return fmt.Errorf("%w: revoked plugin", ErrRevoked)
	default:
		return fmt.Errorf("%w: unspecified trust tier", ErrNamespaceViolation)
	}
}

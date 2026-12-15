package webui

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// TierLabel returns the host-rendered provenance badge label. This label is
// produced only by host/plugin-shell code and never by plugin front-end code.
func TierLabel(t pb.TrustTier) string {
	if t == pb.TrustTier_TRUST_TIER_OFFICIAL {
		return "官方"
	}
	return "非官方"
}

// TierBadgeClass returns the host-rendered CSS class for a trust tier.
func TierBadgeClass(t pb.TrustTier) string {
	if t == pb.TrustTier_TRUST_TIER_OFFICIAL {
		return "badge-official"
	}
	return "badge-unofficial"
}

// PublisherFingerprint returns the short publisher key fingerprint shown in
// host-rendered plugin listings.
func PublisherFingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

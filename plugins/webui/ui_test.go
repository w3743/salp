package webui

import (
	"testing"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestHostRenderedBadgesAndFingerprint(t *testing.T) {
	if TierLabel(pb.TrustTier_TRUST_TIER_OFFICIAL) != "官方" {
		t.Fatal("official label wrong")
	}
	if TierLabel(pb.TrustTier_TRUST_TIER_COMMUNITY) != "非官方" {
		t.Fatal("community label wrong")
	}
	if TierBadgeClass(pb.TrustTier_TRUST_TIER_OFFICIAL) != "badge-official" {
		t.Fatal("official badge class wrong")
	}
	if TierBadgeClass(pb.TrustTier_TRUST_TIER_COMMUNITY) != "badge-unofficial" {
		t.Fatal("community badge class wrong")
	}
	fp := PublisherFingerprint([]byte("publisher"))
	if len(fp) != 16 {
		t.Fatalf("fingerprint len = %d", len(fp))
	}
}

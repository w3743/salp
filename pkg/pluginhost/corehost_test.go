package pluginhost

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestLocalCoreHostCapabilitiesQuotaAndNamespace(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ident.PublicKey()
	guard := NewCapabilityGuard()
	protocol := "/pub/" + PublisherKeyPrefix(pub) + "/echo/0.1.0/echo"
	if err := guard.Grant("plugin-a", []*pb.Capability{
		{Type: CapKVRW, Scope: "plugin-a:*"},
		{Type: CapMailboxPut, Scope: protocol},
	}); err != nil {
		t.Fatal(err)
	}
	store, _ := mailbox.NewStore("")
	host := NewLocalCoreHost("plugin-a", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	host.Identity = ident
	host.Trust = trust
	host.Mailbox = store
	host.KVQuotaBytes = 8
	ctx := context.Background()

	if err := host.KVPut(ctx, "key", []byte("12345678")); err != nil {
		t.Fatalf("kv put: %v", err)
	}
	val, ok, err := host.KVGet(ctx, "key")
	if err != nil || !ok || string(val) != "12345678" {
		t.Fatalf("kv get: ok=%v val=%q err=%v", ok, val, err)
	}
	if err := host.KVPut(ctx, "key2", []byte("x")); !errors.Is(err, ErrQuotaDenied) {
		t.Fatalf("expected quota denial, got %v", err)
	}
	// Plugin-b cannot read plugin-a's key through its own host.
	hostB := NewLocalCoreHost("plugin-b", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	if _, _, err := hostB.KVGet(ctx, "key"); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("plugin-b should lack kv grant, got %v", err)
	}

	env := mailbox.BlindEnvelope{
		EnvelopeID: "e1", ProtocolID: protocol, RecipientPubKey: []byte("r"),
		Ciphertext: []byte("ciphertext"), ExpireAt: time.Now().Add(time.Hour).Unix(),
	}
	envJSON, _ := json.Marshal(env)
	if err := host.MailboxPut(ctx, envJSON); err != nil {
		t.Fatalf("mailbox put own protocol: %v", err)
	}
	if store.Len() != 1 {
		t.Fatalf("mailbox len = %d", store.Len())
	}
	// Attempting an official protocol namespace must be rejected.
	bad := env
	bad.EnvelopeID = "e2"
	bad.ProtocolID = "/salp/official/im/1.0"
	badJSON, _ := json.Marshal(bad)
	if err := host.MailboxPut(ctx, badJSON); !errors.Is(err, ErrNamespaceViolation) {
		t.Fatalf("expected namespace violation, got %v", err)
	}

	// VerifyPeer accepts a valid root-signed cert and its peer id.
	peerIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: peerIdent.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := host.VerifyPeer(ctx, peerIdent.PeerID, cert)
	if err != nil || !admitted {
		t.Fatalf("verify peer: admitted=%v err=%v", admitted, err)
	}
	trust.RevokePeer(peerIdent.PeerID)
	admitted, err = host.VerifyPeer(ctx, peerIdent.PeerID, cert)
	if err != nil || admitted {
		t.Fatalf("revoked peer should be rejected: admitted=%v err=%v", admitted, err)
	}
}

func TestPluginIdentityScope(t *testing.T) {
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string, tier pb.TrustTier, pub []byte) string {
		t.Helper()
		h := NewLocalCoreHost(id, tier, pub, nil)
		h.Identity = ident
		peer, key, e := h.SelfIdentity(context.Background())
		if e != nil || identity.PeerIDFromPublic(key) != peer {
			t.Fatalf("identity: %v", e)
		}
		return peer
	}
	community := pb.TrustTier_TRUST_TIER_COMMUNITY
	a := get("alpha", community, pubA)
	if a == ident.PeerID || a != get("alpha", community, pubA) || a == get("beta", community, pubA) || a == get("alpha", community, pubB) || get("alpha", pb.TrustTier_TRUST_TIER_OFFICIAL, pubA) != ident.PeerID {
		t.Fatal("unexpected identity scoping")
	}
}

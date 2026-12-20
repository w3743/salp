package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/sealer"
)

const (
	accountLabel       = "identity/account-v1"
	accountFileName    = "account.sealed"
	recoveryCodePrefix = "SALP-ACC1-"
	// DeviceCertVersion is the schema version for account-signed device certificates.
	DeviceCertVersion = 1
	// DeviceCertClockSkew allows minor clock drift when verifying issuance time.
	DeviceCertClockSkew = 5 * time.Minute
)

var recoveryBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// AccountIDFromPublic derives the stable human-account identifier from its
// root Ed25519 public key (matching PeerIDFromPublic).
func AccountIDFromPublic(pub ed25519.PublicKey) string {
	return PeerIDFromPublic(pub)
}

// AccountIdentity represents a person's root account identity, separate from
// individual device NodeIdentity keys. It can be backed up as a recovery code
// and used to authorize or revoke multiple devices under one AccountID.
type AccountIdentity struct {
	AccountID   string `json:"account_id"`
	PublicKey   string `json:"public_key"`
	Seed        string `json:"seed"`
	DisplayName string `json:"display_name,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

// GenerateAccount creates a new root AccountIdentity with a fresh Ed25519 seed.
func GenerateAccount(displayName string) (*AccountIdentity, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer clear(seed)
	return accountFromSeed(seed, strings.TrimSpace(displayName), time.Now().Unix()), nil
}

func accountFromSeed(seed []byte, displayName string, createdAt int64) *AccountIdentity {
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &AccountIdentity{
		AccountID:   AccountIDFromPublic(pub),
		PublicKey:   base64.RawURLEncoding.EncodeToString(pub),
		Seed:        base64.RawURLEncoding.EncodeToString(seed),
		DisplayName: displayName,
		CreatedAt:   createdAt,
	}
}

// RecoveryCode encodes the account's 32-byte Ed25519 seed plus a 4-byte
// SHA-256 checksum into a human-friendly recovery code.
func (a *AccountIdentity) RecoveryCode() (string, error) {
	if a == nil {
		return "", errors.New("identity: nil account")
	}
	seed, err := base64.RawURLEncoding.DecodeString(a.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", errors.New("identity: invalid account seed")
	}
	defer clear(seed)
	sum := sha256.Sum256(append([]byte("salp-account-recovery-v1:"), seed...))
	payload := make([]byte, len(seed)+4)
	copy(payload, seed)
	copy(payload[len(seed):], sum[:4])
	defer clear(payload)
	encoded := recoveryBase32.EncodeToString(payload)
	var b strings.Builder
	b.WriteString(recoveryCodePrefix)
	for i := 0; i < len(encoded); i += 6 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := min(i+6, len(encoded))
		b.WriteString(encoded[i:end])
	}
	return b.String(), nil
}

// RecoverAccountFromCode parses and verifies a recovery code checksum and
// reconstructs the exact root AccountIdentity.
func RecoverAccountFromCode(code, displayName string) (*AccountIdentity, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	if !strings.HasPrefix(cleaned, recoveryCodePrefix) {
		return nil, errors.New("identity: invalid recovery code prefix")
	}
	body := strings.ReplaceAll(strings.TrimPrefix(cleaned, recoveryCodePrefix), "-", "")
	body = strings.ReplaceAll(body, " ", "")
	payload, err := recoveryBase32.DecodeString(body)
	if err != nil || len(payload) != ed25519.SeedSize+4 || recoveryBase32.EncodeToString(payload) != body {
		return nil, errors.New("identity: invalid recovery code encoding")
	}
	defer clear(payload)
	seed := payload[:ed25519.SeedSize]
	gotSum := payload[ed25519.SeedSize:]
	wantSum := sha256.Sum256(append([]byte("salp-account-recovery-v1:"), seed...))
	if subtle.ConstantTimeCompare(gotSum, wantSum[:4]) != 1 {
		return nil, errors.New("identity: recovery code checksum mismatch")
	}
	return accountFromSeed(seed, strings.TrimSpace(displayName), time.Now().Unix()), nil
}

// Ed25519PublicKey returns the decoded root Ed25519 public key.
func (a *AccountIdentity) Ed25519PublicKey() (ed25519.PublicKey, error) {
	if a == nil {
		return nil, errors.New("identity: nil account")
	}
	raw, err := base64.RawURLEncoding.DecodeString(a.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("identity: invalid account public key")
	}
	return ed25519.PublicKey(raw), nil
}

// PrivateKey returns the decoded root Ed25519 private key. Callers should
// clear the returned slice when finished.
func (a *AccountIdentity) PrivateKey() (ed25519.PrivateKey, error) {
	if a == nil {
		return nil, errors.New("identity: nil account")
	}
	seed, err := base64.RawURLEncoding.DecodeString(a.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("identity: invalid account seed")
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

// SaveSealed atomically seals and stores the account identity under dir.
func (a *AccountIdentity) SaveSealed(ctx context.Context, s sealer.Sealer, dir string) error {
	if a == nil {
		return errors.New("identity: nil account")
	}
	if s == nil {
		return errors.New("identity: nil sealer")
	}
	if dir == "" {
		return errors.New("identity: empty directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	plain, err := json.Marshal(a)
	if err != nil {
		return err
	}
	defer clear(plain)
	return sealer.AtomicWriteSealedFile(ctx, s, filepath.Join(dir, accountFileName), accountLabel, plain, 0o600)
}

// LoadSealedAccount unseals and validates the stored account identity from dir.
func LoadSealedAccount(ctx context.Context, s sealer.Sealer, dir string) (*AccountIdentity, error) {
	if s == nil {
		return nil, errors.New("identity: nil sealer")
	}
	if dir == "" {
		return nil, errors.New("identity: empty directory")
	}
	raw, err := os.ReadFile(filepath.Join(dir, accountFileName))
	if err != nil {
		return nil, err
	}
	plain, err := s.Unseal(ctx, accountLabel, raw)
	if err != nil {
		return nil, fmt.Errorf("identity: unseal account: %w", err)
	}
	defer clear(plain)
	var acc AccountIdentity
	if err := json.Unmarshal(plain, &acc); err != nil {
		return nil, err
	}
	pub, err := acc.Ed25519PublicKey()
	if err != nil {
		return nil, err
	}
	if acc.AccountID != AccountIDFromPublic(pub) {
		return nil, errors.New("identity: account id does not match public key")
	}
	priv, err := acc.PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(priv)
	if subtle.ConstantTimeCompare(priv.Public().(ed25519.PublicKey), pub) != 1 {
		return nil, errors.New("identity: account seed does not match public key")
	}
	return &acc, nil
}

type canonicalDeviceCert struct {
	V             int    `json:"v"`
	AccountID     string `json:"account_id"`
	AccountPubKey string `json:"account_pubkey"`
	PeerID        string `json:"peer_id"`
	DevicePubKey  string `json:"device_pubkey"`
	DeviceName    string `json:"device_name,omitempty"`
	Seq           uint64 `json:"seq"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

// DeviceCert binds a device's NodeIdentity public key to a root AccountID.
type DeviceCert struct {
	V             int    `json:"v"`
	AccountID     string `json:"account_id"`
	AccountPubKey string `json:"account_pubkey"`
	PeerID        string `json:"peer_id"`
	DevicePubKey  string `json:"device_pubkey"`
	DeviceName    string `json:"device_name,omitempty"`
	Seq           uint64 `json:"seq"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
	Signature     string `json:"signature"`
}

func (c *DeviceCert) canonicalBytes() ([]byte, error) {
	return json.Marshal(canonicalDeviceCert{
		V:             c.V,
		AccountID:     c.AccountID,
		AccountPubKey: c.AccountPubKey,
		PeerID:        c.PeerID,
		DevicePubKey:  c.DevicePubKey,
		DeviceName:    c.DeviceName,
		Seq:           c.Seq,
		IssuedAt:      c.IssuedAt,
		ExpiresAt:     c.ExpiresAt,
	})
}

// IssueDeviceCert signs a DeviceCert authorizing devicePub under this account.
func (a *AccountIdentity) IssueDeviceCert(devicePub ed25519.PublicKey, deviceName string, seq uint64, validFor time.Duration) (*DeviceCert, error) {
	if a == nil {
		return nil, errors.New("identity: nil account")
	}
	if len(devicePub) != ed25519.PublicKeySize {
		return nil, errors.New("identity: invalid device public key")
	}
	if seq == 0 {
		return nil, errors.New("identity: device cert seq must be >= 1")
	}
	if validFor <= 0 {
		return nil, errors.New("identity: device cert validity must be positive")
	}
	priv, err := a.PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(priv)
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Now().Unix()
	cert := &DeviceCert{
		V:             DeviceCertVersion,
		AccountID:     AccountIDFromPublic(pub),
		AccountPubKey: base64.RawURLEncoding.EncodeToString(pub),
		PeerID:        PeerIDFromPublic(devicePub),
		DevicePubKey:  base64.RawURLEncoding.EncodeToString(devicePub),
		DeviceName:    strings.TrimSpace(deviceName),
		Seq:           seq,
		IssuedAt:      now,
		ExpiresAt:     now + int64(validFor.Seconds()),
	}
	body, err := cert.canonicalBytes()
	if err != nil {
		return nil, err
	}
	cert.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, body))
	return cert, nil
}

// VerifyDeviceCert validates a DeviceCert's schema, identity bindings, validity
// window, optional expected account key, and Ed25519 signature.
func VerifyDeviceCert(cert *DeviceCert, expectedAccountPub ed25519.PublicKey, now time.Time) error {
	if cert == nil {
		return errors.New("identity: nil device cert")
	}
	if cert.V != DeviceCertVersion {
		return fmt.Errorf("identity: unsupported device cert version %d", cert.V)
	}
	if cert.Seq == 0 {
		return errors.New("identity: invalid device cert seq")
	}
	accPub, err := base64.RawURLEncoding.DecodeString(cert.AccountPubKey)
	if err != nil || len(accPub) != ed25519.PublicKeySize {
		return errors.New("identity: invalid device cert account public key")
	}
	if len(expectedAccountPub) > 0 && subtle.ConstantTimeCompare(accPub, expectedAccountPub) != 1 {
		return errors.New("identity: device cert account mismatch")
	}
	if cert.AccountID != AccountIDFromPublic(accPub) {
		return errors.New("identity: device cert account id mismatch")
	}
	devPub, err := base64.RawURLEncoding.DecodeString(cert.DevicePubKey)
	if err != nil || len(devPub) != ed25519.PublicKeySize {
		return errors.New("identity: invalid device cert device public key")
	}
	if cert.PeerID != PeerIDFromPublic(devPub) {
		return errors.New("identity: device cert peer id mismatch")
	}
	if cert.ExpiresAt <= cert.IssuedAt {
		return errors.New("identity: device cert expiry must follow issuance")
	}
	nowUnix := now.Unix()
	if nowUnix < cert.IssuedAt-int64(DeviceCertClockSkew.Seconds()) {
		return errors.New("identity: device cert not yet valid")
	}
	if nowUnix > cert.ExpiresAt {
		return errors.New("identity: device cert expired")
	}
	sig, err := base64.RawURLEncoding.DecodeString(cert.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("identity: invalid device cert signature encoding")
	}
	body, err := cert.canonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(accPub), body, sig) {
		return errors.New("identity: invalid device cert signature")
	}
	return nil
}

type canonicalDeviceRevocation struct {
	V             int    `json:"v"`
	AccountID     string `json:"account_id"`
	AccountPubKey string `json:"account_pubkey"`
	PeerID        string `json:"peer_id"`
	Seq           uint64 `json:"seq"`
	Reason        string `json:"reason,omitempty"`
	RevokedAt     int64  `json:"revoked_at"`
}

// DeviceRevocation is a signed statement from the root account revoking one of
// its previously authorized device PeerIDs.
type DeviceRevocation struct {
	V             int    `json:"v"`
	AccountID     string `json:"account_id"`
	AccountPubKey string `json:"account_pubkey"`
	PeerID        string `json:"peer_id"`
	Seq           uint64 `json:"seq"`
	Reason        string `json:"reason,omitempty"`
	RevokedAt     int64  `json:"revoked_at"`
	Signature     string `json:"signature"`
}

func (r *DeviceRevocation) canonicalBytes() ([]byte, error) {
	return json.Marshal(canonicalDeviceRevocation{
		V:             r.V,
		AccountID:     r.AccountID,
		AccountPubKey: r.AccountPubKey,
		PeerID:        r.PeerID,
		Seq:           r.Seq,
		Reason:        r.Reason,
		RevokedAt:     r.RevokedAt,
	})
}

// RevokeDevice signs a revocation record for devicePeerID.
func (a *AccountIdentity) RevokeDevice(devicePeerID string, seq uint64, reason string) (*DeviceRevocation, error) {
	if a == nil {
		return nil, errors.New("identity: nil account")
	}
	devicePeerID = strings.TrimSpace(devicePeerID)
	if devicePeerID == "" {
		return nil, errors.New("identity: device peer id required")
	}
	if seq == 0 {
		return nil, errors.New("identity: revocation seq must be >= 1")
	}
	priv, err := a.PrivateKey()
	if err != nil {
		return nil, err
	}
	defer clear(priv)
	pub := priv.Public().(ed25519.PublicKey)
	rev := &DeviceRevocation{
		V:             DeviceCertVersion,
		AccountID:     AccountIDFromPublic(pub),
		AccountPubKey: base64.RawURLEncoding.EncodeToString(pub),
		PeerID:        devicePeerID,
		Seq:           seq,
		Reason:        strings.TrimSpace(reason),
		RevokedAt:     time.Now().Unix(),
	}
	body, err := rev.canonicalBytes()
	if err != nil {
		return nil, err
	}
	rev.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, body))
	return rev, nil
}

// VerifyDeviceRevocation validates a signed DeviceRevocation record.
func VerifyDeviceRevocation(rev *DeviceRevocation, expectedAccountPub ed25519.PublicKey) error {
	if rev == nil {
		return errors.New("identity: nil device revocation")
	}
	if rev.V != DeviceCertVersion {
		return fmt.Errorf("identity: unsupported device revocation version %d", rev.V)
	}
	if rev.Seq == 0 || rev.PeerID == "" {
		return errors.New("identity: invalid device revocation fields")
	}
	accPub, err := base64.RawURLEncoding.DecodeString(rev.AccountPubKey)
	if err != nil || len(accPub) != ed25519.PublicKeySize {
		return errors.New("identity: invalid revocation account public key")
	}
	if len(expectedAccountPub) > 0 && subtle.ConstantTimeCompare(accPub, expectedAccountPub) != 1 {
		return errors.New("identity: revocation account mismatch")
	}
	if rev.AccountID != AccountIDFromPublic(accPub) {
		return errors.New("identity: revocation account id mismatch")
	}
	sig, err := base64.RawURLEncoding.DecodeString(rev.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("identity: invalid revocation signature encoding")
	}
	body, err := rev.canonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(accPub), body, sig) {
		return errors.New("identity: invalid revocation signature")
	}
	return nil
}

package ledger

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

const (
	// MaxContributionTransferCents is the maximum single transfer amount.
	MaxContributionTransferCents = 500000
	// ContributionTransferSkew is the accepted timestamp skew in seconds.
	ContributionTransferSkew = 600
)

// ContributionTransfer is a signed user-to-user contribution transfer.
type ContributionTransfer struct {
	Version     int    `json:"version"`
	TransferID  string `json:"transfer_id"`
	FromPub     string `json:"from_pub"`
	ToPub       string `json:"to_pub"`
	AmountCents int64  `json:"amount_cents"`
	Memo        string `json:"memo,omitempty"`
	Timestamp   int64  `json:"ts"`
	SigB64      string `json:"sig"`
}

// ContributionTransferAck is the receiver's co-signed acknowledgement.
type ContributionTransferAck struct {
	TransferID  string `json:"transfer_id"`
	FromPub     string `json:"from_pub"`
	ToPub       string `json:"to_pub"`
	AmountCents int64  `json:"amount_cents"`
	Timestamp   int64  `json:"ts"`
	SigB64      string `json:"sig"`
}

func appendLenField(buf []byte, s string) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	buf = append(buf, l[:]...)
	return append(buf, s...)
}

// CanonicalTransferBytes returns the canonical transfer signing payload.
func CanonicalTransferBytes(t ContributionTransfer) []byte {
	buf := []byte("XFR1")
	buf = appendLenField(buf, t.TransferID)
	buf = appendLenField(buf, t.FromPub)
	buf = appendLenField(buf, t.ToPub)
	buf = appendLenField(buf, t.Memo)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(t.AmountCents))
	buf = append(buf, num[:]...)
	binary.BigEndian.PutUint64(num[:], uint64(t.Timestamp))
	buf = append(buf, num[:]...)
	return buf
}

// CanonicalAckBytes returns the canonical acknowledgement signing payload.
func CanonicalAckBytes(a ContributionTransferAck) []byte {
	buf := []byte("XAK1")
	buf = appendLenField(buf, a.TransferID)
	buf = appendLenField(buf, a.FromPub)
	buf = appendLenField(buf, a.ToPub)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(a.AmountCents))
	buf = append(buf, num[:]...)
	binary.BigEndian.PutUint64(num[:], uint64(a.Timestamp))
	buf = append(buf, num[:]...)
	return buf
}

// SignBytesB64 signs msg with a base64url Ed25519 private key.
func SignBytesB64(privB64 string, msg []byte) (string, error) {
	if privB64 == "" {
		return "", errors.New("device signing key missing")
	}
	sk, err := base64.RawURLEncoding.DecodeString(privB64)
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		return "", errors.New("invalid device signing key")
	}
	defer clear(sk)
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(sk), msg)), nil
}

// VerifyBytesB64 verifies a base64url Ed25519 signature.
func VerifyBytesB64(pubB64 string, msg []byte, sigB64 string) bool {
	sp, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil || len(sp) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(sp), msg, sig)
}

// Verify checks the transfer header and sender signature.
func (t ContributionTransfer) Verify() error {
	if t.Version != 1 || t.TransferID == "" || t.FromPub == "" || t.ToPub == "" || t.FromPub == t.ToPub {
		return errors.New("invalid contribution transfer header")
	}
	if t.AmountCents <= 0 || t.AmountCents > MaxContributionTransferCents {
		return errors.New("contribution transfer amount out of bounds")
	}
	if !VerifyBytesB64(t.FromPub, CanonicalTransferBytes(t), t.SigB64) {
		return errors.New("contribution transfer signature invalid")
	}
	return nil
}

// Verify checks the acknowledgement against the recipient public key.
func (a ContributionTransferAck) Verify(toPub string) error {
	if a.TransferID == "" || a.FromPub == "" || a.ToPub != toPub || a.AmountCents <= 0 {
		return errors.New("invalid contribution transfer acknowledgement")
	}
	if !VerifyBytesB64(toPub, CanonicalAckBytes(a), a.SigB64) {
		return errors.New("contribution transfer acknowledgement signature invalid")
	}
	return nil
}

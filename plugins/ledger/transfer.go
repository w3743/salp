package ledger

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

const (
	// MaxContributionTransferCents is the maximum single transfer amount.
	MaxContributionTransferCents = 500000
	// ContributionTransferSkew is the accepted timestamp skew in seconds.
	ContributionTransferSkew = 600
	// MaxTransferIDLen bounds transfer_id length to protect the dedup store.
	MaxTransferIDLen = 256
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

// ContributionTransferAck is the receiver's co-signed acknowledgement bound
// to the transfer's timestamp.
type ContributionTransferAck struct {
	TransferID        string `json:"transfer_id"`
	FromPub           string `json:"from_pub"`
	ToPub             string `json:"to_pub"`
	AmountCents       int64  `json:"amount_cents"`
	TransferTimestamp int64  `json:"transfer_ts"`
	Timestamp         int64  `json:"ts"`
	SigB64            string `json:"sig"`
}

func appendLenField(buf []byte, s string) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	buf = append(buf, l[:]...)
	return append(buf, s...)
}

// CanonicalTransferBytes returns the canonical XFR2 transfer signing payload.
// Version is included so header fields cannot be altered after signing.
func CanonicalTransferBytes(t ContributionTransfer) []byte {
	buf := []byte("XFR2")
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], uint32(t.Version))
	buf = append(buf, ver[:]...)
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

// CanonicalAckBytes returns the canonical XAK2 acknowledgement signing payload,
// binding both the transfer's timestamp and the acknowledgement timestamp.
func CanonicalAckBytes(a ContributionTransferAck) []byte {
	buf := []byte("XAK2")
	buf = appendLenField(buf, a.TransferID)
	buf = appendLenField(buf, a.FromPub)
	buf = appendLenField(buf, a.ToPub)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(a.AmountCents))
	buf = append(buf, num[:]...)
	binary.BigEndian.PutUint64(num[:], uint64(a.TransferTimestamp))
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

func validTransferID(id string) bool {
	return len(id) > 0 && len(id) <= MaxTransferIDLen && strings.TrimSpace(id) != ""
}

// Verify checks the transfer header, bounds, and sender signature.
// Callers accepting live transfers must also enforce timestamp skew against
// their clock (see Service.applySignedTransfer).
func (t ContributionTransfer) Verify() error {
	if t.Version != 1 || !validTransferID(t.TransferID) || t.FromPub == "" || t.ToPub == "" || t.FromPub == t.ToPub || t.Timestamp <= 0 {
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

// Verify checks the acknowledgement against the recipient public key and the
// current wall clock freshness window.
func (a ContributionTransferAck) Verify(toPub string) error {
	return a.VerifyAt(toPub, time.Now().Unix())
}

// VerifyAt checks the acknowledgement against the recipient public key using
// now (Unix seconds) for freshness enforcement.
func (a ContributionTransferAck) VerifyAt(toPub string, now int64) error {
	if !validTransferID(a.TransferID) || a.FromPub == "" || a.ToPub == "" || a.ToPub != toPub || a.FromPub == a.ToPub {
		return errors.New("invalid contribution transfer acknowledgement")
	}
	if a.AmountCents <= 0 || a.AmountCents > MaxContributionTransferCents {
		return errors.New("contribution transfer acknowledgement amount out of bounds")
	}
	if a.TransferTimestamp <= 0 || a.Timestamp <= 0 {
		return errors.New("invalid contribution transfer acknowledgement timestamp")
	}
	skew := now - a.Timestamp
	if skew < -ContributionTransferSkew || skew > ContributionTransferSkew {
		return errors.New("contribution transfer acknowledgement timestamp outside skew window")
	}
	tsDiff := a.Timestamp - a.TransferTimestamp
	if tsDiff < -ContributionTransferSkew || tsDiff > ContributionTransferSkew {
		return errors.New("contribution transfer acknowledgement timestamp mismatch with transfer")
	}
	if !VerifyBytesB64(toPub, CanonicalAckBytes(a), a.SigB64) {
		return errors.New("contribution transfer acknowledgement signature invalid")
	}
	return nil
}

// VerifyForTransfer verifies that a matches tr (including tr.Timestamp) and
// passes recipient signature and freshness checks.
func (a ContributionTransferAck) VerifyForTransfer(tr ContributionTransfer) error {
	return a.VerifyForTransferAt(tr, time.Now().Unix())
}

// VerifyForTransferAt is VerifyForTransfer using an explicit now (Unix seconds).
func (a ContributionTransferAck) VerifyForTransferAt(tr ContributionTransfer, now int64) error {
	if a.TransferID != tr.TransferID || a.FromPub != tr.FromPub || a.ToPub != tr.ToPub ||
		a.AmountCents != tr.AmountCents || a.TransferTimestamp != tr.Timestamp {
		return errors.New("contribution transfer acknowledgement does not match transfer")
	}
	return a.VerifyAt(tr.ToPub, now)
}

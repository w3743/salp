package identity

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// InviteToken is the decoded form of INV3 (full) and INV4 (short) invites.
type InviteToken struct {
	Version        string   `json:"v,omitempty"`
	NetworkID      string   `json:"network_id"`
	InviteID       string   `json:"invite_id"`
	Token          string   `json:"token"`
	ServiceURL     string   `json:"service_url,omitempty"`
	BootstrapPeers []string `json:"bootstrap_peers,omitempty"`
	ExpiresAt      int64    `json:"expires_at,omitempty"`
	Nonce          string   `json:"nonce,omitempty"`
	ReleaseFP      string   `json:"release_fp,omitempty"`
	MinReleaseSeq  uint64   `json:"min_release_seq,omitempty"`
}

// ErrBadInvite indicates a malformed or unsupported invite code.
var ErrBadInvite = errors.New("identity: invalid invite code")

// EncodeInviteCode encodes a full INV3 invite code.
func EncodeInviteCode(tok InviteToken) (string, error) {
	if tok.NetworkID == "" || tok.InviteID == "" || tok.Token == "" {
		return "", fmt.Errorf("%w: missing network_id/invite_id/token", ErrBadInvite)
	}
	raw, err := json.Marshal(tok)
	if err != nil {
		return "", err
	}
	return "INV3:" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// EncodeInviteCodeShort encodes the compact INV4 representation. The built-in
// global network trust info is implicit; only routing/bootstrap fields travel.
func EncodeInviteCodeShort(tok InviteToken) (string, error) {
	if tok.InviteID == "" || tok.Token == "" {
		return "", fmt.Errorf("%w: missing invite_id/token", ErrBadInvite)
	}
	compact := InviteToken{
		NetworkID:      tok.NetworkID,
		InviteID:       tok.InviteID,
		Token:          tok.Token,
		ServiceURL:     tok.ServiceURL,
		BootstrapPeers: tok.BootstrapPeers,
		ExpiresAt:      tok.ExpiresAt,
		Nonce:          tok.Nonce,
	}
	raw, err := json.Marshal(compact)
	if err != nil {
		return "", err
	}
	return "INV4:" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseInviteCode parses INV3: and INV4: codes. The built-in global network
// root trust information is applied by the caller; this function validates
// structure and expiry.
//
// SALP-L9: an INV4 here is the identity-layer JSON dialect, unsigned and
// preview-only; the netauth root-signed short INV4 is a compact id.token pair
// decoded by netauth.DecodeJoinInviteShort. INV4 carries no release anchor of
// its own by design — anchoring comes from the client's fixed network profile
// and netauth.VerifyInviteReleaseAnchor applies anchors to the enrollment
// response, where both sides are known.
//
// Entry-point separation: the node /api/join handler parses the identity-layer
// INV3 dialect only; the netauth INV3 dialect lives on the enrollment service
// side and has no node consumer; INV4 ownership sits with the netauth short
// invite. The two INV3 dialects therefore never meet in one parser.
func ParseInviteCode(raw string) (*InviteToken, error) {
	raw = strings.TrimSpace(raw)
	prefix, encoded, ok := strings.Cut(raw, ":")
	if !ok {
		return nil, fmt.Errorf("%w: missing prefix", ErrBadInvite)
	}
	prefix = strings.ToUpper(prefix)
	if prefix != "INV3" && prefix != "INV4" {
		return nil, fmt.Errorf("%w: unsupported prefix %q", ErrBadInvite, prefix)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		// Accept padded base64 for operator convenience.
		payload, err = base64.URLEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("%w: decode: %v", ErrBadInvite, err)
		}
	}
	var tok InviteToken
	if err := json.Unmarshal(payload, &tok); err != nil {
		return nil, fmt.Errorf("%w: json: %v", ErrBadInvite, err)
	}
	tok.Version = prefix
	if tok.NetworkID == "" {
		tok.NetworkID = DefaultNetworkID
	}
	if tok.InviteID == "" || tok.Token == "" {
		return nil, fmt.Errorf("%w: missing invite id or token", ErrBadInvite)
	}
	if tok.ExpiresAt != 0 && time.Now().Unix() > tok.ExpiresAt {
		return nil, fmt.Errorf("%w: expired", ErrBadInvite)
	}
	return &tok, nil
}

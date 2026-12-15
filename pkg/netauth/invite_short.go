package netauth

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// JoinInviteShortPrefix marks the compact invitation format. A short invite
// carries only the invite id and bearer token; the network root, enrollment
// service identity/endpoint and optional anchors come from the client's fixed
// network profile. It is only usable when that profile matches the network.
const JoinInviteShortPrefix = "INV4:"

// EncodeJoinInviteShort encodes the invite id and token of a root-signed
// JoinInvite into a short, copy-friendly code. The full INV3 invite remains the
// authoritative signed object and can still be used directly.
func EncodeJoinInviteShort(inv JoinInvite) (string, error) {
	idBytes, err := decodeInviteHex(inv.InviteID)
	if err != nil {
		return "", errors.New("invalid invite id")
	}
	tokenBytes, err := decodeInviteHex(inv.Token)
	if err != nil {
		return "", errors.New("invalid invite token")
	}
	return JoinInviteShortPrefix +
		base64.RawURLEncoding.EncodeToString(idBytes) + "." +
		base64.RawURLEncoding.EncodeToString(tokenBytes), nil
}

// DecodeJoinInviteShort decodes an INV4 short invite into the invite id and raw
// bearer token. Callers must combine it with a trusted fixed network profile
// before building an enrollment request.
func DecodeJoinInviteShort(code string) (inviteID, token string, err error) {
	t := strings.TrimSpace(code)
	if !strings.HasPrefix(t, JoinInviteShortPrefix) {
		return "", "", errors.New("short invite must start with INV4:")
	}
	parts := strings.Split(strings.TrimPrefix(t, JoinInviteShortPrefix), ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid short invite")
	}
	idBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(idBytes) == 0 {
		return "", "", errors.New("invalid short invite id")
	}
	tokenBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(tokenBytes) == 0 {
		return "", "", errors.New("invalid short invite token")
	}
	return hex.EncodeToString(idBytes), hex.EncodeToString(tokenBytes), nil
}

func decodeInviteHex(value string) ([]byte, error) {
	s := strings.TrimSpace(value)
	if s == "" {
		return nil, errors.New("empty value")
	}
	return hex.DecodeString(s)
}

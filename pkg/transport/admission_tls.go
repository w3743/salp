package transport

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
)

func certPeerID(state tls.ConnectionState) string {
	if len(state.PeerCertificates) != 1 {
		return ""
	}
	pub, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// Enforce the same application framing on both sides, with no cleartext fallback.
const overlayALPN = "salp/2"

func writeProtocol(w *tls.Conn, protocol string) error {
	raw := append([]byte{byte(len(protocol) >> 8), byte(len(protocol))}, []byte(protocol)...)
	n, err := w.Write(raw)
	if err == nil && n != len(raw) {
		return errors.New("transport: incomplete protocol header")
	}
	return err
}

// pinPeer uses the authenticated key, not an identity claimed in the protocol.
func pinPeer(expected, actual string) bool {
	return actual != "" && (expected == "" || expected == actual)
}

package transport

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	// ProbeProtocolID is the reserved protocol used for signed latency probes.
	ProbeProtocolID = "/salp/probe/2.0"
	probeWindow     = 120 * time.Second
	maxProbeLine    = 8 * 1024
)

// PeerVerifier validates a peer's X.509 certificate chain during a TLS
// handshake. Implementations normally verify the embedded AdmissionCert.
type PeerVerifier func(rawCerts [][]byte) error

// ServerTLSConfig builds a mutual-TLS 1.3 server config requiring client
// certificates and delegating verification to verify.
func ServerTLSConfig(cert tls.Certificate, verify PeerVerifier) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if verify == nil {
				return errors.New("transport: no peer verifier configured")
			}
			return verify(rawCerts)
		},
	}
}

// ClientTLSConfig builds a mutual-TLS 1.3 client config presenting cert and
// delegating server certificate verification to verify.
func ClientTLSConfig(cert tls.Certificate, verify PeerVerifier) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // verification is performed by VerifyPeerCertificate
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if verify == nil {
				return errors.New("transport: no peer verifier configured")
			}
			return verify(rawCerts)
		},
	}
}

type ping2Request struct {
	Nonce   string `json:"nonce"`
	SignPub string `json:"sign_pub"`
	TS      int64  `json:"ts"`
	Sig     string `json:"sig"`
}

type ping2Response struct {
	ProbeNonce string `json:"probe_nonce"`
	ProbeTS    int64  `json:"probe_ts"`
	SignPub    string `json:"sign_pub"`
	TS         int64  `json:"ts"`
	Sig        string `json:"sig"`
}

// ExportChannelBinding implements the RFC 9266 tls-exporter channel binding.
// Call only after the peer has completed mutually authenticated TLS.
func ExportChannelBinding(conn net.Conn) ([]byte, error) {
	if stream, ok := conn.(*streamConn); ok {
		conn = stream.Conn
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, errors.New("transport: TLS channel binding unavailable")
	}
	state := tlsConn.ConnectionState()
	if state.Version != tls.VersionTLS13 || !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
		return nil, errors.New("transport: channel binding requires authenticated TLS 1.3")
	}
	return state.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
}

func probeChannel(conn net.Conn) ([]byte, error) {
	if stream, ok := conn.(*streamConn); ok {
		if _, ok := stream.Conn.(*tls.Conn); ok {
			return ExportChannelBinding(stream)
		}
	}
	if _, ok := conn.(*tls.Conn); ok {
		return ExportChannelBinding(conn)
	}
	// Direct net.Conn probe callers retain the standalone signature protocol.
	// Mux dispatch always wraps an authenticated TLS connection.
	return nil, nil
}

func ping2SigningMessage(nonce, signPub string, ts int64, binding []byte, response bool) []byte {
	if len(binding) == 0 {
		return []byte("PING2|" + nonce + "|" + signPub + "|" + strconv.FormatInt(ts, 10))
	}
	direction := "request"
	if response {
		direction = "response"
	}
	sum := sha256.Sum256(binding)
	return []byte("SALP-TLS-PROBE|" + direction + "|" + nonce + "|" + signPub + "|" + strconv.FormatInt(ts, 10) + "|" + hex.EncodeToString(sum[:]))
}

func randomNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// PingDropPeer performs one signed PING2 latency probe over conn. If
// expectedPeerPub is non-nil the response signer must match it. The measured
// latency is the local round-trip time of the probe exchange.
func PingDropPeer(ctx context.Context, conn net.Conn, priv ed25519.PrivateKey, expectedPeerPub ed25519.PublicKey, allowStandalone bool) (ProbeResult, error) {
	if conn == nil {
		return ProbeResult{}, errors.New("transport: nil probe connection")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return ProbeResult{}, errors.New("transport: invalid probe signing key")
	}
	binding, err := probeChannel(conn)
	if err != nil {
		return ProbeResult{}, err
	}
	// SALP-L18: an unbound (plaintext net.Conn) probe silently degrades to the
	// legacy signing message; production callers go through mux/TLS and pass
	// allowStandalone=false so a future direct-Conn caller fails closed.
	if len(binding) == 0 && !allowStandalone {
		return ProbeResult{}, errors.New("transport: probe channel binding required (fail-closed); allowStandalone=true for direct net.Conn callers")
	}
	defer clear(binding)
	nonce, err := randomNonce()
	if err != nil {
		return ProbeResult{}, err
	}
	signPub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	ts := time.Now().Unix()
	req := ping2Request{
		Nonce:   nonce,
		SignPub: signPub,
		TS:      ts,
		Sig:     base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, ping2SigningMessage(nonce, signPub, ts, binding, false))),
	}
	line, err := json.Marshal(req)
	if err != nil {
		return ProbeResult{}, err
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	start := time.Now()
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return ProbeResult{}, err
	}
	r := bufio.NewReaderSize(io.LimitReader(conn, maxProbeLine), maxProbeLine)
	respLine, err := r.ReadBytes('\n')
	if err != nil {
		return ProbeResult{}, err
	}
	elapsed := time.Since(start)
	var resp ping2Response
	if err := json.Unmarshal(respLine, &resp); err != nil {
		return ProbeResult{}, fmt.Errorf("transport: invalid PING2 response: %w", err)
	}
	if resp.ProbeNonce != nonce {
		return ProbeResult{}, errors.New("transport: PING2 nonce mismatch")
	}
	now := time.Now()
	respTS := time.Unix(resp.ProbeTS, 0)
	if respTS.Before(now.Add(-probeWindow)) || respTS.After(now.Add(probeWindow)) {
		return ProbeResult{}, errors.New("transport: PING2 timestamp outside window")
	}
	peerPubBytes, err := base64.RawURLEncoding.DecodeString(resp.SignPub)
	if err != nil || len(peerPubBytes) != ed25519.PublicKeySize {
		return ProbeResult{}, errors.New("transport: invalid PING2 signer key")
	}
	peerPub := ed25519.PublicKey(peerPubBytes)
	if stream, ok := conn.(*streamConn); ok && len(binding) > 0 {
		h := sha256.Sum256(peerPub)
		if hex.EncodeToString(h[:16]) != stream.PeerID() {
			return ProbeResult{}, errors.New("transport: probe response key does not match authenticated peer")
		}
	}
	if expectedPeerPub != nil && !peerPub.Equal(expectedPeerPub) {
		return ProbeResult{}, errors.New("transport: PING2 signer does not match expected peer")
	}
	sig, err := base64.RawURLEncoding.DecodeString(resp.Sig)
	if err != nil || !ed25519.Verify(peerPub, ping2SigningMessage(resp.ProbeNonce, resp.SignPub, resp.ProbeTS, binding, true), sig) {
		return ProbeResult{}, errors.New("transport: invalid PING2 signature")
	}
	return ProbeResult{
		Latency:   elapsed,
		LatencyMs: uint32(elapsed.Milliseconds()),
		Nonce:     nonce,
		Timestamp: resp.ProbeTS,
		At:        now,
	}, nil
}

// ProbeTransport is the minimal stream opener needed for latency probing.
type ProbeTransport interface {
	OpenStream(ctx context.Context, peerID string, protocolID string) (Stream, error)
}

var (
	probeMu          sync.RWMutex
	probeTransport   ProbeTransport
	probePrivateKey  ed25519.PrivateKey
	probeKeyResolver func(peerID string) (ed25519.PublicKey, error)
)

// ConfigureProbe installs the transport, local signing key and optional remote
// key resolver used by ProbePeerLatency.
func ConfigureProbe(t ProbeTransport, priv ed25519.PrivateKey, resolver func(peerID string) (ed25519.PublicKey, error)) {
	probeMu.Lock()
	defer probeMu.Unlock()
	probeTransport = t
	probePrivateKey = priv
	probeKeyResolver = resolver
}

// ProbePeerLatency opens a probe stream to peerID and measures signed PING2
// round-trip latency. The response is rejected unless it verifies with the
// key resolved locally for peerID.
func ProbePeerLatency(ctx context.Context, peerID string) (ProbeResult, error) {
	probeMu.RLock()
	t := probeTransport
	priv := probePrivateKey
	resolver := probeKeyResolver
	probeMu.RUnlock()
	if t == nil {
		return ProbeResult{}, errors.New("transport: probe transport not configured")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return ProbeResult{}, errors.New("transport: probe identity not configured")
	}
	stream, err := t.OpenStream(ctx, peerID, ProbeProtocolID)
	if err != nil {
		return ProbeResult{}, err
	}
	defer stream.Close()
	var expected ed25519.PublicKey
	if resolver != nil {
		expected, err = resolver(peerID)
		if err != nil {
			return ProbeResult{}, err
		}
	}
	res, err := PingDropPeer(ctx, stream, priv, expected, false)
	if err != nil {
		return ProbeResult{}, err
	}
	res.PeerID = peerID
	return res, nil
}

// ServeProbeStream answers signed PING2 requests on an inbound probe stream.
func ServeProbeStream(priv ed25519.PrivateKey, stream Stream, allowStandalone bool) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("transport: invalid probe signing key")
	}
	binding, err := probeChannel(stream)
	if err != nil {
		return err
	}
	if len(binding) == 0 && !allowStandalone {
		return errors.New("transport: probe channel binding required (fail-closed); allowStandalone=true for direct net.Conn callers")
	}
	defer clear(binding)
	signPub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	if err := stream.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	r := bufio.NewReaderSize(io.LimitReader(stream, maxProbeLine), maxProbeLine)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	var req ping2Request
	if err := json.Unmarshal(line, &req); err != nil {
		return err
	}
	nonce, err := hex.DecodeString(req.Nonce)
	if err != nil || len(nonce) != 16 {
		return errors.New("transport: invalid probe nonce")
	}
	now := time.Now()
	ts := time.Unix(req.TS, 0)
	if ts.Before(now.Add(-probeWindow)) || ts.After(now.Add(probeWindow)) {
		return errors.New("transport: invalid probe time")
	}
	reqPub, err := base64.RawURLEncoding.DecodeString(req.SignPub)
	if err != nil || len(reqPub) != ed25519.PublicKeySize {
		return errors.New("transport: invalid probe request key")
	}
	if len(binding) > 0 {
		h := sha256.Sum256(reqPub)
		if hex.EncodeToString(h[:16]) != stream.PeerID() {
			return errors.New("transport: probe key does not match authenticated peer")
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(req.Sig)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(reqPub), ping2SigningMessage(req.Nonce, req.SignPub, req.TS, binding, false), sig) {
		return errors.New("transport: invalid probe request signature")
	}
	resp := ping2Response{
		ProbeNonce: req.Nonce,
		ProbeTS:    now.Unix(),
		SignPub:    signPub,
		TS:         now.Unix(),
	}
	resp.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, ping2SigningMessage(resp.ProbeNonce, resp.SignPub, resp.ProbeTS, binding, true)))
	out, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = stream.Write(append(out, '\n'))
	return err
}

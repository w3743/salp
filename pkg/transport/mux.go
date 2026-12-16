package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	maxProtocolLen    = 256
	muxHandshakeLimit = 8 * time.Second
)

// streamConn wraps a raw net.Conn with the protocol/peer metadata selected
// during the mux handshake.
type streamConn struct {
	net.Conn
	protocolID string
	peerID     string
	onClose    func()
}

func (s *streamConn) ProtocolID() string { return s.protocolID }
func (s *streamConn) PeerID() string     { return s.peerID }
func (s *streamConn) Close() error {
	if s.onClose != nil {
		defer s.onClose()
	}
	return s.Conn.Close()
}

// Mux authenticates both peers with TLS 1.3 before dispatching a protocol.
type Mux struct {
	backend              OverlayBackend
	listenPort           uint16
	listenAddr           string
	serverTLS, clientTLS *tls.Config

	mu       sync.RWMutex
	handlers map[string]StreamHandler
	conns    map[net.Conn]struct{}
	ln       net.Listener
	closed   bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewStreamMux creates a mux that listens on the given overlay TCP port.
func NewStreamMux(backend OverlayBackend, listenPort uint16, cert tls.Certificate, verify PeerVerifier) *Mux {
	server, client := ServerTLSConfig(cert, verify), ClientTLSConfig(cert, verify)
	server.NextProtos = []string{overlayALPN}
	client.NextProtos = []string{overlayALPN}
	server.SessionTicketsDisabled = true
	return &Mux{
		serverTLS: server, clientTLS: client,
		backend:    backend,
		listenPort: listenPort,
		handlers:   make(map[string]StreamHandler),
		conns:      make(map[net.Conn]struct{}),
	}
}

// Backend returns the underlying overlay backend.
func (m *Mux) Backend() OverlayBackend { return m.backend }

// ListenAddr returns the address the mux listens on, if known.
func (m *Mux) ListenAddr() string { return m.listenAddr }

// Start begins accepting inbound overlay connections.
func (m *Mux) Start(ctx context.Context, cfg GlobalMeshConfig) error {
	if m.backend == nil {
		return errors.New("transport: nil overlay backend")
	}
	if err := m.backend.Start(ctx, cfg); err != nil {
		return err
	}
	ln, err := m.backend.Listen(ctx, m.listenPort)
	if err != nil {
		_ = m.backend.Close()
		return err
	}
	m.listenAddr = ln.Addr().String()
	m.ln = ln
	loopCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.acceptLoop(loopCtx, ln)
	}()
	return nil
}

func (m *Mux) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			return
		}
		m.track(conn, true)
		go m.handleConn(ctx, conn)
	}
}

func (m *Mux) track(conn net.Conn, add bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if add {
		if m.closed {
			_ = conn.Close()
			return
		}
		m.conns[conn] = struct{}{}
	} else {
		delete(m.conns, conn)
	}
}

func (m *Mux) handleConn(ctx context.Context, conn net.Conn) {
	defer func() {
		m.track(conn, false)
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(muxHandshakeLimit))
	secured := tls.Server(conn, m.serverTLS)
	if err := secured.HandshakeContext(ctx); err != nil {
		return
	}
	state := secured.ConnectionState()
	if state.NegotiatedProtocol != overlayALPN {
		return
	}
	peerID := certPeerID(state)
	if peerID == "" {
		return
	}
	protocolID, err := readProtocol(secured)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	m.mu.RLock()
	h := m.handlers[protocolID]
	closed := m.closed
	m.mu.RUnlock()
	if closed || h == nil {
		return
	}
	stream := &streamConn{Conn: secured, protocolID: protocolID, peerID: peerID}
	handlerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	_ = h(handlerCtx, stream)
}

// OpenStream dials peerID through the overlay and opens a stream bound to
// protocolID. Use peer-id@address to pin the remote key; an address alone
// verifies network membership, not a particular identity.
func (m *Mux) OpenStream(ctx context.Context, peerID string, protocolID string) (Stream, error) {
	if m.backend == nil {
		return nil, errors.New("transport: nil overlay backend")
	}
	if peerID == "" || protocolID == "" {
		return nil, errors.New("transport: peerID and protocolID are required")
	}
	if len(protocolID) > maxProtocolLen || len(peerID) > 512 {
		return nil, errors.New("transport: handshake field too long")
	}
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return nil, errors.New("transport: mux closed")
	}
	dialAddress := peerID
	expected := ""
	if key, addr, ok := strings.Cut(peerID, "@"); ok {
		decoded, err := hex.DecodeString(key)
		if err != nil || len(decoded) != 16 || key != strings.ToLower(key) || addr == "" {
			return nil, errors.New("transport: expected peer-id@overlay-address")
		}
		expected, dialAddress = key, addr
	}
	conn, err := m.backend.Dial(ctx, dialAddress)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(muxHandshakeLimit)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	cfg := m.clientTLS.Clone()
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if state.NegotiatedProtocol != overlayALPN || !pinPeer(expected, certPeerID(state)) {
			return errors.New("transport: remote authenticated identity or protocol mismatch")
		}
		return nil
	}
	secured := tls.Client(conn, cfg)
	if err = secured.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	actual := certPeerID(secured.ConnectionState())
	if err := writeProtocol(secured, protocolID); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	m.track(conn, true)
	return &streamConn{Conn: secured, protocolID: protocolID, peerID: actual, onClose: func() { m.track(conn, false) }}, nil
}

// RegisterProtocol registers the handler for protocolID. Reserved official
// protocol namespace enforcement is performed by the plugin host before
// registration reaches the mux.
func (m *Mux) RegisterProtocol(protocolID string, h StreamHandler) error {
	if protocolID == "" || h == nil {
		return errors.New("transport: protocolID and handler are required")
	}
	if len(protocolID) > maxProtocolLen {
		return errors.New("transport: protocolID too long")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("transport: mux closed")
	}
	if _, exists := m.handlers[protocolID]; exists {
		return fmt.Errorf("transport: protocol %q already registered", protocolID)
	}
	m.handlers[protocolID] = h
	return nil
}

// UnregisterProtocol removes a protocol handler.
func (m *Mux) UnregisterProtocol(protocolID string) {
	m.mu.Lock()
	delete(m.handlers, protocolID)
	m.mu.Unlock()
}

// Close stops the accept loop and closes all tracked connections and the
// underlying overlay backend.
func (m *Mux) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	for conn := range m.conns {
		_ = conn.Close()
	}
	m.conns = make(map[net.Conn]struct{})
	m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
	}
	if m.ln != nil {
		_ = m.ln.Close()
	}
	m.wg.Wait()
	var err error
	if m.backend != nil {
		err = m.backend.Close()
	}
	return err
}

func readProtocol(r io.Reader) (string, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n == 0 || n > maxProtocolLen {
		return "", errors.New("transport: invalid protocol length")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return string(p), err
}

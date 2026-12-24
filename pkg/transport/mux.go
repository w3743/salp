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
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxProtocolLen        = 256
	muxPeerMaxConcurrent  = 64
	muxPeerRateBurst      = 128
	muxPeerRefillInterval = 100 * time.Millisecond
	muxHandshakeLimit     = 8 * time.Second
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

type peerBudget struct {
	inFlight int
	tokens   int
	refilled time.Time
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

	// Separate from the handler/connection lock; the table is keyed only by
	// authenticated membership identities, never source addresses.
	budgetMu  sync.Mutex
	budgets   map[string]*peerBudget
	nextSweep time.Time

	peerMu    sync.Mutex
	connsPeer map[net.Conn]string
}

// Peers returns the authenticated peer identities currently connected,
// sorted; empty when nothing is up.
func (m *Mux) Peers() []string {
	m.peerMu.Lock()
	defer m.peerMu.Unlock()
	out := make([]string, 0, len(m.connsPeer))
	for _, id := range m.connsPeer {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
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
		budgets:    make(map[string]*peerBudget),
		connsPeer:  make(map[net.Conn]string),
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
	if !m.takePeerSlot(peerID, time.Now()) {
		return
	}
	defer m.releasePeerSlot(peerID)
	m.peerMu.Lock()
	m.connsPeer[conn] = peerID
	m.peerMu.Unlock()
	defer func() {
		m.peerMu.Lock()
		delete(m.connsPeer, conn)
		m.peerMu.Unlock()
	}()
	// The original bounded handshake deadline also protects these reads.
	// Do not impose that deadline on an established application stream;
	// long-lived protocols own their own read deadline.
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

// takePeerSlot limits both open streams and authenticated connection attempts.
// Reserve before reading protocol bytes so partial headers also count.
func (m *Mux) takePeerSlot(peerID string, now time.Time) bool {
	m.budgetMu.Lock()
	defer m.budgetMu.Unlock()
	if !now.Before(m.nextSweep) {
		for id, b := range m.budgets {
			if b.inFlight == 0 && now.Sub(b.refilled) >= muxPeerRateBurst*muxPeerRefillInterval {
				delete(m.budgets, id)
			}
		}
		m.nextSweep = now.Add(muxPeerRateBurst * muxPeerRefillInterval)
	}
	b := m.budgets[peerID]
	if b == nil {
		b = &peerBudget{tokens: muxPeerRateBurst, refilled: now}
		m.budgets[peerID] = b
	}
	if steps := now.Sub(b.refilled) / muxPeerRefillInterval; steps > 0 {
		b.tokens = min(muxPeerRateBurst, b.tokens+int(min(steps, muxPeerRateBurst)))
		b.refilled = b.refilled.Add(steps * muxPeerRefillInterval)
	}
	if b.tokens == 0 {
		return false
	}
	b.tokens--
	if b.inFlight >= muxPeerMaxConcurrent {
		return false
	}
	b.inFlight++
	return true
}

func (m *Mux) releasePeerSlot(peerID string) {
	m.budgetMu.Lock()
	defer m.budgetMu.Unlock()
	m.budgets[peerID].inFlight--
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
	m.peerMu.Lock()
	m.connsPeer[conn] = actual
	m.peerMu.Unlock()
	return &streamConn{Conn: secured, protocolID: protocolID, peerID: actual, onClose: func() {
		m.track(conn, false)
		m.peerMu.Lock()
		delete(m.connsPeer, conn)
		m.peerMu.Unlock()
	}}, nil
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

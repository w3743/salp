package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	muxHandshakeMagic = "SLP1"
	maxProtocolLen    = 256
	maxPeerLen        = 256
	muxHandshakeLimit = 8 * time.Second
)

// streamConn wraps a raw net.Conn with the protocol/peer metadata selected
// during the mux handshake.
type streamConn struct {
	net.Conn
	protocolID string
	peerID     string
}

func (s *streamConn) ProtocolID() string { return s.protocolID }
func (s *streamConn) PeerID() string     { return s.peerID }

// Mux is the default StreamMux implementation. It frames each stream with a
// short handshake carrying the dialing peer's identity and protocol ID, then
// dispatches the connection to the handler registered for that protocol.
type Mux struct {
	backend    OverlayBackend
	listenPort uint16
	listenAddr string

	mu       sync.RWMutex
	handlers map[string]StreamHandler
	conns    map[net.Conn]struct{}
	ln       net.Listener
	closed   bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewStreamMux creates a mux that listens on the given overlay TCP port.
func NewStreamMux(backend OverlayBackend, listenPort uint16) *Mux {
	return &Mux{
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
	protocolID, peerID, err := readHandshake(conn)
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
	stream := &streamConn{Conn: conn, protocolID: protocolID, peerID: peerID}
	handlerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	_ = h(handlerCtx, stream)
}

// OpenStream dials peerID through the overlay and opens a stream bound to
// protocolID. The handshake is always sent; the remote side dispatches only
// to handlers registered for that exact protocol ID.
func (m *Mux) OpenStream(ctx context.Context, peerID string, protocolID string) (Stream, error) {
	if m.backend == nil {
		return nil, errors.New("transport: nil overlay backend")
	}
	if peerID == "" || protocolID == "" {
		return nil, errors.New("transport: peerID and protocolID are required")
	}
	if len(protocolID) > maxProtocolLen || len(peerID) > maxPeerLen {
		return nil, errors.New("transport: handshake field too long")
	}
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return nil, errors.New("transport: mux closed")
	}
	conn, err := m.backend.Dial(ctx, peerID)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(muxHandshakeLimit))
	}
	if err := writeHandshake(conn, protocolID, peerID); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	m.track(conn, true)
	return &streamConn{Conn: conn, protocolID: protocolID, peerID: peerID}, nil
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

func writeHandshake(w io.Writer, protocolID, peerID string) error {
	buf := make([]byte, 0, 4+2+2+len(protocolID)+len(peerID))
	buf = append(buf, muxHandshakeMagic...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(protocolID)))
	buf = append(buf, l[:]...)
	binary.BigEndian.PutUint16(l[:], uint16(len(peerID)))
	buf = append(buf, l[:]...)
	buf = append(buf, protocolID...)
	buf = append(buf, peerID...)
	_, err := w.Write(buf)
	return err
}

func readHandshake(r io.Reader) (protocolID, peerID string, err error) {
	header := make([]byte, 8)
	if _, err = io.ReadFull(r, header); err != nil {
		return "", "", err
	}
	if string(header[:4]) != muxHandshakeMagic {
		return "", "", errors.New("transport: bad mux handshake magic")
	}
	plen := int(binary.BigEndian.Uint16(header[4:6]))
	peerLen := int(binary.BigEndian.Uint16(header[6:8]))
	if plen == 0 || plen > maxProtocolLen || peerLen == 0 || peerLen > maxPeerLen {
		return "", "", errors.New("transport: invalid mux handshake lengths")
	}
	payload := make([]byte, plen+peerLen)
	if _, err = io.ReadFull(r, payload); err != nil {
		return "", "", err
	}
	return string(payload[:plen]), string(payload[plen:]), nil
}

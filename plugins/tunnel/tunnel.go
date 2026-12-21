// Package tunnel is the official decentralized TCP/UDP port forwarding and
// directed discovery-broadcast relay plugin. A remote peer opens
// /salp/official/tunnel/1.0 over the authenticated StreamMux and asks the
// host-side plugin to forward traffic to one of the configured loopback-only
// (127.0.0.1) target addresses, subject to Salp identity admission and CRL
// revocation.
package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

const (
	// DefaultUDPRateLimitPerPeer is the default sustained UDP datagram limit per peer (pkt/s).
	DefaultUDPRateLimitPerPeer = 200
	// DefaultDatagramBind is the default overlay UDP bind address for ListenDatagram.
	DefaultDatagramBind = "0.0.0.0:0"
)

// DialFunc opens a local/host connection to a target address.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config configures a tunnel service. Targets maps a logical name (for example
// "mc") to a local 127.0.0.1:port TCP target; UDPTargets maps a logical name to
// a local 127.0.0.1:port UDP target. Authorize is mandatory and receives the
// authenticated Salp peer ID.
type Config struct {
	Targets          map[string]string
	UDPTargets       map[string]string
	Authorize        func(peerID string) bool
	Dialer           DialFunc
	DialPacket       func(ctx context.Context, addr string) (net.Conn, error)
	Datagrams        transport.DatagramTransport
	DatagramBind     string
	MaxDatagramBytes int
	UDPRateLimit     int
	BroadcastRelay   BroadcastRelayConfig
	Now              func() time.Time
}

type request struct {
	Version      int    `json:"v"`
	Target       string `json:"target"`
	Proto        string `json:"proto,omitempty"`         // "" or "tcp" (default), "udp"
	DatagramAddr string `json:"datagram_addr,omitempty"` // optional client overlay UDP addr
}

type response struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	MaxDatagram  int    `json:"max_datagram,omitempty"`
	DatagramAddr string `json:"datagram_addr,omitempty"`
}

type activeSession struct {
	cancel context.CancelFunc
	close  func()
}

// ServiceStatus captures runtime tunnel state for diagnostics and APIs.
type ServiceStatus struct {
	TCPTargets          []string       `json:"tcp_targets"`
	UDPTargets          []string       `json:"udp_targets"`
	ActiveTCPSessions   int            `json:"active_tcp_sessions"`
	ActiveUDPSessions   int            `json:"active_udp_sessions"`
	DatagramLocalAddr   string         `json:"datagram_local_addr,omitempty"`
	MaxDatagramBytes    int            `json:"max_datagram_bytes"`
	Broadcast           BroadcastStats `json:"broadcast"`
	RevokedTerminations uint64         `json:"revoked_terminations"`
}

// Service handles inbound tunnel streams, UDP datagram forwarding, and
// directed discovery-broadcast relay.
type Service struct {
	cfg        Config
	maxPayload int
	now        func() time.Time

	mu          sync.RWMutex
	tcpTargets  map[string]string
	udpTargets  map[string]string
	activeTCP   map[string]map[uint64]activeSession
	udpSessions map[[16]byte]*hostUDPSession
	peerUDP     map[string]map[[16]byte]*hostUDPSession
	nextID      atomic.Uint64
	closed      bool

	dgMu       sync.Mutex
	dgConn     transport.DatagramConn
	dgCancel   context.CancelFunc
	dgDone     chan struct{}
	dgLocalStr string

	udpLimit  *peerRateLimiter
	broadcast *broadcastRelay

	revokedTerminations atomic.Uint64
}

// ValidateLoopbackTarget ensures a tunnel target address explicitly binds to
// numeric IPv4 loopback 127.0.0.1 with a valid non-zero port. Hostnames,
// wildcard addresses, LAN IPs, and non-127.0.0.1 loopback variants are rejected.
func ValidateLoopbackTarget(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("tunnel: empty target address")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("tunnel: invalid target address %q: %w", addr, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("tunnel: invalid target port in %q", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() || ip != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return fmt.Errorf("tunnel: target %q must use loopback 127.0.0.1", addr)
	}
	return nil
}

func validateTargetMap(kind string, in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for name, addr := range in {
		trimmedName := strings.TrimSpace(name)
		if trimmedName == "" {
			return nil, fmt.Errorf("tunnel: empty %s target name", kind)
		}
		trimmedAddr := strings.TrimSpace(addr)
		if err := ValidateLoopbackTarget(trimmedAddr); err != nil {
			return nil, fmt.Errorf("tunnel: %s target %q: %w", kind, trimmedName, err)
		}
		out[trimmedName] = trimmedAddr
	}
	return out, nil
}

// NewService validates cfg and creates a tunnel service.
func NewService(cfg Config) (*Service, error) {
	if cfg.Authorize == nil {
		return nil, errors.New("tunnel: authorize callback is required")
	}
	if len(cfg.Targets) == 0 && len(cfg.UDPTargets) == 0 && cfg.Datagrams == nil && !cfg.BroadcastRelay.Enabled {
		return nil, errors.New("tunnel: at least one target is required")
	}
	tcpTargets, err := validateTargetMap("tcp", cfg.Targets)
	if err != nil {
		return nil, err
	}
	udpTargets, err := validateTargetMap("udp", cfg.UDPTargets)
	if err != nil {
		return nil, err
	}
	maxPayload := cfg.MaxDatagramBytes
	if maxPayload <= 0 {
		maxPayload = transport.DefaultMaxDatagramPayload
	}
	if maxPayload > transport.MaxDatagramPayload {
		return nil, fmt.Errorf("tunnel: max_datagram_bytes %d exceeds %d", maxPayload, transport.MaxDatagramPayload)
	}
	udpRate := cfg.UDPRateLimit
	if udpRate <= 0 {
		udpRate = DefaultUDPRateLimitPerPeer
	}
	if cfg.Dialer == nil {
		var d net.Dialer
		cfg.Dialer = d.DialContext
	}
	if cfg.DialPacket == nil {
		var d net.Dialer
		cfg.DialPacket = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "udp4", addr)
		}
	}
	if strings.TrimSpace(cfg.DatagramBind) == "" {
		cfg.DatagramBind = DefaultDatagramBind
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cfg.Targets = tcpTargets
	cfg.UDPTargets = udpTargets
	s := &Service{
		cfg:         cfg,
		maxPayload:  maxPayload,
		now:         nowFn,
		tcpTargets:  tcpTargets,
		udpTargets:  udpTargets,
		activeTCP:   make(map[string]map[uint64]activeSession),
		udpSessions: make(map[[16]byte]*hostUDPSession),
		peerUDP:     make(map[string]map[[16]byte]*hostUDPSession),
		udpLimit:    newPeerRateLimiter(udpRate, max(udpRate, 20), nowFn),
	}
	s.broadcast = newBroadcastRelay(cfg.BroadcastRelay, maxPayload, nowFn, cfg.Authorize, s.writeDatagramRaw)
	return s, nil
}

// SetTargets atomically replaces the TCP and UDP whitelists after validating
// that every target uses numeric loopback 127.0.0.1.
func (s *Service) SetTargets(tcp, udp map[string]string) error {
	nextTCP, err := validateTargetMap("tcp", tcp)
	if err != nil {
		return err
	}
	nextUDP, err := validateTargetMap("udp", udp)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("tunnel: service closed")
	}
	s.tcpTargets = nextTCP
	s.udpTargets = nextUDP
	s.mu.Unlock()
	return nil
}

// Status returns a snapshot of configured targets and active sessions.
func (s *Service) Status() ServiceStatus {
	s.mu.RLock()
	tcpNames := make([]string, 0, len(s.tcpTargets))
	for k := range s.tcpTargets {
		tcpNames = append(tcpNames, k)
	}
	udpNames := make([]string, 0, len(s.udpTargets))
	for k := range s.udpTargets {
		udpNames = append(udpNames, k)
	}
	tcpCount := 0
	for _, m := range s.activeTCP {
		tcpCount += len(m)
	}
	udpCount := len(s.udpSessions)
	s.mu.RUnlock()
	sort.Strings(tcpNames)
	sort.Strings(udpNames)

	s.dgMu.Lock()
	dgLocal := s.dgLocalStr
	s.dgMu.Unlock()

	return ServiceStatus{
		TCPTargets:          tcpNames,
		UDPTargets:          udpNames,
		ActiveTCPSessions:   tcpCount,
		ActiveUDPSessions:   udpCount,
		DatagramLocalAddr:   dgLocal,
		MaxDatagramBytes:    s.maxPayload,
		Broadcast:           s.broadcast.stats(),
		RevokedTerminations: s.revokedTerminations.Load(),
	}
}

// HandleStream serves one inbound tunnel stream (TCP forwarding or UDP session setup).
func (s *Service) HandleStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("tunnel: nil stream")
	}
	peerID := stream.PeerID()
	if !s.cfg.Authorize(peerID) {
		_ = stream.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_ = writeResponse(stream, response{OK: false, Error: "admission denied"})
		return errors.New("tunnel: peer not admitted")
	}
	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReaderSize(stream, 4096)
	line, err := r.ReadSlice('\n')
	if err != nil {
		return err
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeResponse(stream, response{OK: false, Error: "bad request"})
		return err
	}
	if req.Version != 1 {
		_ = writeResponse(stream, response{OK: false, Error: "unsupported version"})
		return errors.New("tunnel: unsupported version")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	if proto == "" || proto == "tcp" {
		return s.handleTCPStream(ctx, stream, r, peerID, req.Target)
	}
	if proto == "udp" {
		return s.handleUDPControlStream(ctx, stream, peerID, req.Target, req.DatagramAddr)
	}
	_ = writeResponse(stream, response{OK: false, Error: "unsupported protocol"})
	return fmt.Errorf("tunnel: unsupported proto %q", req.Proto)
}

func (s *Service) handleTCPStream(ctx context.Context, stream transport.Stream, r *bufio.Reader, peerID, targetName string) error {
	addr, ok := s.targetAddr(targetName)
	if !ok {
		_ = writeResponse(stream, response{OK: false, Error: "unknown target"})
		return fmt.Errorf("tunnel: unknown target %q", targetName)
	}
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	id := s.nextID.Add(1)
	if !s.registerTCPSession(peerID, id, activeSession{cancel: cancel, close: func() { _ = stream.Close() }}) {
		_ = writeResponse(stream, response{OK: false, Error: "service closed"})
		return errors.New("tunnel: service closed")
	}
	defer s.unregisterTCPSession(peerID, id)

	// Re-verify authorization after registration so a concurrent revocation
	// cannot leave an unrevoked live stream behind.
	if !s.cfg.Authorize(peerID) {
		_ = stream.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_ = writeResponse(stream, response{OK: false, Error: "admission denied"})
		return errors.New("tunnel: peer not admitted")
	}

	target, err := s.cfg.Dialer(sessCtx, "tcp", addr)
	if err != nil {
		_ = writeResponse(stream, response{OK: false, Error: "target unavailable"})
		return err
	}
	defer target.Close()
	if err := writeResponse(stream, response{OK: true}); err != nil {
		return err
	}
	_ = stream.SetDeadline(time.Time{})
	// Any bytes already buffered by the request reader must reach the target.
	if r.Buffered() > 0 {
		buffered, _ := r.Peek(r.Buffered())
		if _, err := target.Write(buffered); err != nil {
			return err
		}
		_, _ = r.Discard(len(buffered))
	}
	return pipeBoth(sessCtx, stream, target)
}

func (s *Service) registerTCPSession(peerID string, id uint64, sess activeSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	m := s.activeTCP[peerID]
	if m == nil {
		m = make(map[uint64]activeSession)
		s.activeTCP[peerID] = m
	}
	m[id] = sess
	return true
}

func (s *Service) unregisterTCPSession(peerID string, id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.activeTCP[peerID]; m != nil {
		delete(m, id)
		if len(m) == 0 {
			delete(s.activeTCP, peerID)
		}
	}
}

// RevokePeer immediately terminates all live TCP streams and UDP forwarding
// sessions for peerID and removes it from directed broadcast relay membership.
func (s *Service) RevokePeer(peerID string) int {
	if peerID == "" {
		return 0
	}
	s.broadcast.removeMember(peerID)

	var toStop []activeSession
	s.mu.Lock()
	if m := s.activeTCP[peerID]; m != nil {
		for _, sess := range m {
			toStop = append(toStop, sess)
		}
		delete(s.activeTCP, peerID)
	}
	if um := s.peerUDP[peerID]; um != nil {
		for sid, sess := range um {
			toStop = append(toStop, activeSession{cancel: sess.cancel, close: sess.closeAll})
			delete(s.udpSessions, sid)
		}
		delete(s.peerUDP, peerID)
	}
	s.mu.Unlock()

	for _, sess := range toStop {
		if sess.cancel != nil {
			sess.cancel()
		}
		if sess.close != nil {
			sess.close()
		}
	}
	if len(toStop) > 0 {
		s.revokedTerminations.Add(uint64(len(toStop)))
	}
	return len(toStop)
}

// Close shuts down the datagram listener and terminates all live sessions.
func (s *Service) Close() error {
	var toStop []activeSession
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	for _, m := range s.activeTCP {
		for _, sess := range m {
			toStop = append(toStop, sess)
		}
	}
	s.activeTCP = make(map[string]map[uint64]activeSession)
	for _, sess := range s.udpSessions {
		toStop = append(toStop, activeSession{cancel: sess.cancel, close: sess.closeAll})
	}
	s.udpSessions = make(map[[16]byte]*hostUDPSession)
	s.peerUDP = make(map[string]map[[16]byte]*hostUDPSession)
	s.mu.Unlock()

	for _, sess := range toStop {
		if sess.cancel != nil {
			sess.cancel()
		}
		if sess.close != nil {
			sess.close()
		}
	}
	s.dgMu.Lock()
	conn, cancel, done := s.dgConn, s.dgCancel, s.dgDone
	s.dgConn, s.dgCancel, s.dgDone = nil, nil, nil
	s.dgLocalStr = ""
	s.dgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if conn != nil {
		err = conn.Close()
	}
	if done != nil {
		<-done
	}
	return err
}

func (s *Service) targetAddr(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	addr, ok := s.tcpTargets[name]
	return addr, ok
}

func (s *Service) udpTargetAddr(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	addr, ok := s.udpTargets[name]
	return addr, ok
}

func writeResponse(w io.Writer, resp response) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

// Client dials a remote peer's tunnel protocol and requests a TCP target. On
// success it returns the stream positioned after the handshake, ready for raw
// bytes.
func Client(ctx context.Context, mux transport.StreamMux, peerID, target string) (transport.Stream, error) {
	if mux == nil || peerID == "" || target == "" {
		return nil, errors.New("tunnel: mux, peer and target are required")
	}
	stream, err := mux.OpenStream(ctx, peerID, ProtocolTunnel)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(request{Version: 1, Target: target})
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if _, err := stream.Write(append(raw, '\n')); err != nil {
		_ = stream.Close()
		return nil, err
	}
	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReaderSize(stream, 4096)
	line, err := r.ReadSlice('\n')
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if !resp.OK {
		_ = stream.Close()
		return nil, fmt.Errorf("tunnel: remote error: %s", resp.Error)
	}
	_ = stream.SetDeadline(time.Time{})
	// ReadSlice bounds the handshake without limiting the tunneled payload.
	return &bufferedStream{Stream: stream, r: r}, nil
}

type bufferedStream struct {
	transport.Stream
	r *bufio.Reader
}

func (b *bufferedStream) Read(p []byte) (int, error) { return b.r.Read(p) }

func pipeBoth(ctx context.Context, stream transport.Stream, target net.Conn) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = stream.Close()
		_ = target.Close()
	})
	defer stopCancel()

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(target, stream)
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = target.Close()
		}
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(stream, target)
		_ = stream.Close()
		errCh <- err
	}()
	var firstErr error
	for i := 0; i < 2; i++ {
		select {
		case <-ctx.Done():
			_ = stream.Close()
			_ = target.Close()
			return ctx.Err()
		case err := <-errCh:
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

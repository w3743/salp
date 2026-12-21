package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

const (
	frameUDPData   byte = 0x01
	frameBroadcast byte = 0x02

	udpSessionIDLen = 16
	udpHeaderLen    = 1 + udpSessionIDLen
)

type hostUDPSession struct {
	id           [udpSessionIDLen]byte
	peerID       string // authenticated Salp peer ID from StreamMux
	localConn    net.Conn
	stream       transport.Stream
	cancel       context.CancelFunc
	datagramPeer string // locked datagram transport address/peer ID
	mu           sync.Mutex
	closeOnce    sync.Once
}

func (u *hostUDPSession) closeAll() {
	u.closeOnce.Do(func() {
		if u.localConn != nil {
			_ = u.localConn.Close()
		}
		if u.stream != nil {
			_ = u.stream.Close()
		}
	})
}

func (u *hostUDPSession) bindOrMatchDatagramPeer(from string) bool {
	if from == "" {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.datagramPeer == "" {
		u.datagramPeer = from
		return true
	}
	return u.datagramPeer == from
}

func (u *hostUDPSession) currentDatagramPeer() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.datagramPeer
}

// StartDatagrams binds the configured DatagramTransport socket and starts the
// receive loop for UDP port forwarding and directed broadcast relay. Calling
// it multiple times is safe and idempotent.
func (s *Service) StartDatagrams(ctx context.Context) error {
	if s.cfg.Datagrams == nil {
		return errors.New("tunnel: datagram transport not configured")
	}
	s.dgMu.Lock()
	defer s.dgMu.Unlock()
	if s.dgConn != nil {
		return nil
	}
	conn, err := s.cfg.Datagrams.ListenDatagram(ctx, s.cfg.DatagramBind, s.maxPayload+udpHeaderLen+maxBroadcastHeaderLen)
	if err != nil {
		return err
	}
	loopCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.dgConn = conn
	s.dgCancel = cancel
	s.dgDone = done
	if addr := conn.LocalAddr(); addr != nil {
		s.dgLocalStr = addr.String()
	}
	go s.datagramLoop(loopCtx, conn, done)
	return nil
}

// DatagramLocalAddr returns the bound overlay UDP address, if active.
func (s *Service) DatagramLocalAddr() string {
	s.dgMu.Lock()
	defer s.dgMu.Unlock()
	return s.dgLocalStr
}

func (s *Service) writeDatagramRaw(ctx context.Context, peer string, frame []byte) error {
	s.dgMu.Lock()
	conn := s.dgConn
	s.dgMu.Unlock()
	if conn == nil {
		return errors.New("tunnel: datagram socket not started")
	}
	return conn.WriteDatagram(ctx, peer, frame)
}

func (s *Service) datagramLoop(ctx context.Context, conn transport.DatagramConn, done chan struct{}) {
	defer close(done)
	buf := make([]byte, s.maxPayload+udpHeaderLen+maxBroadcastHeaderLen)
	for {
		n, meta, err := conn.ReadDatagram(ctx, buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Drop oversized or transient bad datagrams without killing the loop.
			if errors.Is(err, transport.ErrDatagramTooLarge) {
				continue
			}
			continue
		}
		if n < 1 {
			continue
		}
		switch buf[0] {
		case frameUDPData:
			s.handleInboundUDPData(meta, buf[:n])
		case frameBroadcast:
			s.handleInboundBroadcast(ctx, meta, buf[:n])
		}
	}
}

func (s *Service) handleInboundUDPData(meta transport.DatagramMeta, frame []byte) {
	if len(frame) < udpHeaderLen {
		return
	}
	var sid [udpSessionIDLen]byte
	copy(sid[:], frame[1:udpHeaderLen])
	payload := frame[udpHeaderLen:]
	if len(payload) > s.maxPayload {
		return
	}
	s.mu.RLock()
	sess := s.udpSessions[sid]
	s.mu.RUnlock()
	if sess == nil {
		return
	}
	if !s.cfg.Authorize(sess.peerID) {
		s.RevokePeer(sess.peerID)
		return
	}
	if !sess.bindOrMatchDatagramPeer(meta.PeerID) {
		return
	}
	if !s.udpLimit.allow(sess.peerID) {
		return
	}
	_, _ = sess.localConn.Write(payload)
}

func (s *Service) handleUDPControlStream(ctx context.Context, stream transport.Stream, peerID, targetName, datagramAddr string) error {
	if s.cfg.Datagrams == nil {
		_ = writeResponse(stream, response{OK: false, Error: "udp transport unavailable"})
		return errors.New("tunnel: datagram transport not configured")
	}
	addr, ok := s.udpTargetAddr(targetName)
	if !ok {
		_ = writeResponse(stream, response{OK: false, Error: "unknown udp target"})
		return fmt.Errorf("tunnel: unknown udp target %q", targetName)
	}
	if err := s.StartDatagrams(ctx); err != nil {
		_ = writeResponse(stream, response{OK: false, Error: "udp bind failed"})
		return err
	}
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	localConn, err := s.cfg.DialPacket(sessCtx, addr)
	if err != nil {
		_ = writeResponse(stream, response{OK: false, Error: "target unavailable"})
		return err
	}
	var sid [udpSessionIDLen]byte
	if _, err := rand.Read(sid[:]); err != nil {
		_ = localConn.Close()
		_ = writeResponse(stream, response{OK: false, Error: "session error"})
		return err
	}
	sess := &hostUDPSession{
		id:           sid,
		peerID:       peerID,
		localConn:    localConn,
		stream:       stream,
		cancel:       cancel,
		datagramPeer: strings.TrimSpace(datagramAddr),
	}
	if !s.registerUDPSession(sess) {
		sess.closeAll()
		_ = writeResponse(stream, response{OK: false, Error: "service closed"})
		return errors.New("tunnel: service closed")
	}
	defer s.unregisterUDPSession(sess)

	// Re-check authorization after registration against concurrent revocation.
	if !s.cfg.Authorize(peerID) {
		_ = stream.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_ = writeResponse(stream, response{OK: false, Error: "admission denied"})
		return errors.New("tunnel: peer not admitted")
	}

	if sess.datagramPeer != "" {
		s.broadcast.addMember(peerID, sess.datagramPeer)
		defer s.broadcast.removeMember(peerID)
	}

	if err := writeResponse(stream, response{
		OK:           true,
		SessionID:    hex.EncodeToString(sid[:]),
		MaxDatagram:  s.maxPayload,
		DatagramAddr: s.DatagramLocalAddr(),
	}); err != nil {
		return err
	}
	_ = stream.SetDeadline(time.Time{})

	stopCancel := context.AfterFunc(sessCtx, sess.closeAll)
	defer stopCancel()

	// Forward replies from local 127.0.0.1 UDP target back to the peer.
	replyDone := make(chan struct{})
	go func() {
		defer close(replyDone)
		buf := make([]byte, s.maxPayload+1)
		frame := make([]byte, udpHeaderLen+s.maxPayload)
		frame[0] = frameUDPData
		copy(frame[1:udpHeaderLen], sid[:])
		for {
			n, err := localConn.Read(buf)
			if err != nil {
				return
			}
			if sessCtx.Err() != nil {
				return
			}
			if n > s.maxPayload {
				continue
			}
			if !s.cfg.Authorize(peerID) {
				s.RevokePeer(peerID)
				return
			}
			dest := sess.currentDatagramPeer()
			if dest == "" {
				continue
			}
			copy(frame[udpHeaderLen:], buf[:n])
			_ = s.writeDatagramRaw(sessCtx, dest, frame[:udpHeaderLen+n])
		}
	}()

	// Hold control stream open until peer disconnects, ctx cancels, or peer is revoked.
	var drain [64]byte
	for {
		if _, err := stream.Read(drain[:]); err != nil {
			break
		}
	}
	cancel()
	sess.closeAll()
	<-replyDone
	return nil
}

func (s *Service) registerUDPSession(sess *hostUDPSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.udpSessions[sess.id] = sess
	pm := s.peerUDP[sess.peerID]
	if pm == nil {
		pm = make(map[[udpSessionIDLen]byte]*hostUDPSession)
		s.peerUDP[sess.peerID] = pm
	}
	pm[sess.id] = sess
	return true
}

func (s *Service) unregisterUDPSession(sess *hostUDPSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.udpSessions, sess.id)
	if pm := s.peerUDP[sess.peerID]; pm != nil {
		delete(pm, sess.id)
		if len(pm) == 0 {
			delete(s.peerUDP, sess.peerID)
		}
	}
}

// UDPSession represents an authenticated client-side UDP forwarding session.
// Closing the session closes both the DatagramConn and the StreamMux tether.
//
// Per easytier-go KNOWN_LIMITATIONS.md (§9.1), the client should send the first
// datagram after opening the session so the underlying ListenPacket socket
// installs the reciprocal flow before expecting replies.
type UDPSession struct {
	stream       transport.Stream
	dgConn       transport.DatagramConn
	hostDatagram string
	sessionID    [udpSessionIDLen]byte
	maxPayload   int
	closeOnce    sync.Once
}

// OpenUDPSession negotiates a UDP forwarding session over mux and binds a
// local DatagramConn on dt using bindAddr.
func OpenUDPSession(ctx context.Context, mux transport.StreamMux, dt transport.DatagramTransport, peerID, target, bindAddr string) (*UDPSession, error) {
	if mux == nil || dt == nil || peerID == "" || target == "" {
		return nil, errors.New("tunnel: mux, datagram transport, peer and target are required")
	}
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = DefaultDatagramBind
	}
	dgConn, err := dt.ListenDatagram(ctx, bindAddr, transport.DefaultMaxDatagramPayload+udpHeaderLen+maxBroadcastHeaderLen)
	if err != nil {
		return nil, err
	}
	dgAddr := ""
	if local := dgConn.LocalAddr(); local != nil {
		dgAddr = local.String()
	}
	stream, err := mux.OpenStream(ctx, peerID, ProtocolTunnel)
	if err != nil {
		_ = dgConn.Close()
		return nil, err
	}
	raw, err := json.Marshal(request{
		Version:      1,
		Target:       target,
		Proto:        "udp",
		DatagramAddr: dgAddr,
	})
	if err != nil {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, err
	}
	if _, err := stream.Write(append(raw, '\n')); err != nil {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, err
	}
	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReaderSize(stream, 4096)
	line, err := r.ReadSlice('\n')
	if err != nil {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, err
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, err
	}
	if !resp.OK {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, fmt.Errorf("tunnel: remote error: %s", resp.Error)
	}
	sidBytes, err := hex.DecodeString(resp.SessionID)
	if err != nil || len(sidBytes) != udpSessionIDLen {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, errors.New("tunnel: invalid session id from host")
	}
	if resp.DatagramAddr == "" {
		_ = stream.Close()
		_ = dgConn.Close()
		return nil, errors.New("tunnel: missing host datagram address")
	}
	_ = stream.SetDeadline(time.Time{})
	maxPayload := resp.MaxDatagram
	if maxPayload <= 0 {
		maxPayload = transport.DefaultMaxDatagramPayload
	}
	var sid [udpSessionIDLen]byte
	copy(sid[:], sidBytes)
	return &UDPSession{
		stream:       stream,
		dgConn:       dgConn,
		hostDatagram: resp.DatagramAddr,
		sessionID:    sid,
		maxPayload:   maxPayload,
	}, nil
}

// MaxPayload returns the negotiated maximum UDP payload size in bytes.
func (c *UDPSession) MaxPayload() int { return c.maxPayload }

// Write sends one UDP datagram to the whitelisted remote target.
func (c *UDPSession) Write(ctx context.Context, payload []byte) error {
	if len(payload) > c.maxPayload {
		return transport.ErrDatagramTooLarge
	}
	frame := make([]byte, udpHeaderLen+len(payload))
	frame[0] = frameUDPData
	copy(frame[1:udpHeaderLen], c.sessionID[:])
	copy(frame[udpHeaderLen:], payload)
	return c.dgConn.WriteDatagram(ctx, c.hostDatagram, frame)
}

// Read receives one reply datagram matching this session.
func (c *UDPSession) Read(ctx context.Context, buf []byte) (int, transport.DatagramMeta, error) {
	scratch := make([]byte, udpHeaderLen+c.maxPayload)
	for {
		n, meta, err := c.dgConn.ReadDatagram(ctx, scratch)
		if err != nil {
			return 0, transport.DatagramMeta{}, err
		}
		if n < udpHeaderLen || scratch[0] != frameUDPData {
			continue
		}
		var sid [udpSessionIDLen]byte
		copy(sid[:], scratch[1:udpHeaderLen])
		if sid != c.sessionID {
			continue
		}
		payloadLen := n - udpHeaderLen
		if len(buf) < payloadLen {
			return 0, meta, transport.ErrDatagramTooLarge
		}
		copy(buf, scratch[udpHeaderLen:n])
		return payloadLen, meta, nil
	}
}

// Close tears down the client UDP session and its control tether.
func (c *UDPSession) Close() error {
	var err1, err2 error
	c.closeOnce.Do(func() {
		err1 = c.stream.Close()
		err2 = c.dgConn.Close()
	})
	if err1 != nil {
		return err1
	}
	return err2
}

// peerRateLimiter is a simple per-peer token bucket with lazy stale cleanup.
type peerRateLimiter struct {
	mu      sync.Mutex
	rate    int
	burst   int
	now     func() time.Time
	buckets map[string]*tokenBucket
}

type tokenBucket struct {
	tokens   float64
	lastTime time.Time
}

func newPeerRateLimiter(rate, burst int, now func() time.Time) *peerRateLimiter {
	if rate <= 0 {
		rate = 1
	}
	if burst < 1 {
		burst = 1
	}
	if now == nil {
		now = time.Now
	}
	return &peerRateLimiter{
		rate:    rate,
		burst:   burst,
		now:     now,
		buckets: make(map[string]*tokenBucket),
	}
}

func (l *peerRateLimiter) allow(peerID string) bool {
	if l == nil {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 1024 {
		cutoff := now.Add(-2 * time.Minute)
		for k, b := range l.buckets {
			if b.lastTime.Before(cutoff) {
				delete(l.buckets, k)
			}
		}
	}
	b := l.buckets[peerID]
	if b == nil {
		l.buckets[peerID] = &tokenBucket{tokens: float64(l.burst - 1), lastTime: now}
		return true
	}
	elapsed := now.Sub(b.lastTime).Seconds()
	if elapsed > 0 {
		b.tokens = min(float64(l.burst), b.tokens+elapsed*float64(l.rate))
		b.lastTime = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

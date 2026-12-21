// Package tunnel is the official demonstration decentralized TCP port
// forwarding plugin. A remote peer opens /salp/official/tunnel/1.0 and asks
// the host-side plugin to forward traffic to one of the configured local
// target addresses, subject to Salp identity admission.
package tunnel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

// DialFunc opens a local/host connection to a target address.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config configures a tunnel service. Targets maps a logical name (for example
// "ssh") to a local host:port. Authorize is mandatory and receives the
// authenticated Salp peer ID.
type Config struct {
	Targets   map[string]string
	Authorize func(peerID string) bool
	Dialer    DialFunc
}

type request struct {
	Version int    `json:"v"`
	Target  string `json:"target"`
}

type response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Service handles inbound tunnel streams.
type Service struct {
	cfg Config
	mu  sync.RWMutex
}

// NewService validates cfg and creates a tunnel service.
func NewService(cfg Config) (*Service, error) {
	if cfg.Authorize == nil {
		return nil, errors.New("tunnel: authorize callback is required")
	}
	if len(cfg.Targets) == 0 {
		return nil, errors.New("tunnel: at least one target is required")
	}
	targets := make(map[string]string, len(cfg.Targets))
	for name, addr := range cfg.Targets {
		if strings.TrimSpace(addr) == "" {
			return nil, fmt.Errorf("tunnel: empty address for target %q", name)
		}
		targets[name] = addr
	}
	cfg.Targets = targets
	if cfg.Dialer == nil {
		var d net.Dialer
		cfg.Dialer = d.DialContext
	}
	return &Service{cfg: cfg}, nil
}

// HandleStream serves one inbound tunnel stream.
func (s *Service) HandleStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("tunnel: nil stream")
	}
	if !s.cfg.Authorize(stream.PeerID()) {
		_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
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
	addr, ok := s.targetAddr(req.Target)
	if !ok {
		_ = writeResponse(stream, response{OK: false, Error: "unknown target"})
		return fmt.Errorf("tunnel: unknown target %q", req.Target)
	}
	target, err := s.cfg.Dialer(ctx, "tcp", addr)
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
	return pipeBoth(ctx, stream, target)
}

func (s *Service) targetAddr(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	addr, ok := s.cfg.Targets[name]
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

// Client dials a remote peer's tunnel protocol and requests target. On success
// it returns the stream positioned after the handshake, ready for raw bytes.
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

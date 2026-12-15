// Package socks5 is the official permission-controlled decentralized egress
// proxy plugin. A remote admitted peer opens /salp/official/socks5/1.0 and
// speaks standard SOCKS5 (no-auth, CONNECT only); the plugin dials the target
// and pipes bytes.
package socks5

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

// DialFunc opens an outbound connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config controls which peers and destination ports may be used.
type Config struct {
	Authorize    func(peerID string) bool
	AllowedPorts map[uint16]bool // empty = all ports
	AllowPrivate bool            // allow RFC1918/loopback destinations
	Dialer       DialFunc
}

// Handler serves inbound SOCKS5 streams.
type Handler struct {
	cfg Config
	mu  sync.RWMutex
}

// NewHandler validates cfg and builds a SOCKS5 handler.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Authorize == nil {
		return nil, errors.New("socks5: authorize callback is required")
	}
	if cfg.Dialer == nil {
		var d net.Dialer
		cfg.Dialer = d.DialContext
	}
	return &Handler{cfg: cfg}, nil
}

const (
	socksVersion   = 0x05
	cmdConnect     = 0x01
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	repSuccess     = 0x00
	repNotAllowed  = 0x02
	repUnreachable = 0x04
)

// HandleStream performs the SOCKS5 handshake and proxies the connection.
func (h *Handler) HandleStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("socks5: nil stream")
	}
	if !h.cfg.Authorize(stream.PeerID()) {
		_ = stream.Close()
		return errors.New("socks5: peer not admitted")
	}
	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReader(stream)

	// Greeting: VER NMETHODS METHODS...
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return err
	}
	if header[0] != socksVersion {
		return errors.New("socks5: unsupported version")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return err
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = stream.Write([]byte{0x05, 0xff})
		return errors.New("socks5: no acceptable auth method")
	}
	if _, err := stream.Write([]byte{0x05, 0x00}); err != nil {
		return err
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil {
		return err
	}
	if req[0] != socksVersion || req[1] != cmdConnect || req[2] != 0x00 {
		_ = writeReply(stream, repNotAllowed, "0.0.0.0", 0)
		return errors.New("socks5: only CONNECT is supported")
	}
	addr, err := readAddress(r, req[3])
	if err != nil {
		_ = writeReply(stream, repNotAllowed, "0.0.0.0", 0)
		return err
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		_ = writeReply(stream, repNotAllowed, "0.0.0.0", 0)
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		_ = writeReply(stream, repNotAllowed, "0.0.0.0", 0)
		return errors.New("socks5: invalid port")
	}
	if !h.portAllowed(uint16(port)) {
		_ = writeReply(stream, repNotAllowed, "0.0.0.0", 0)
		return fmt.Errorf("socks5: port %d not allowed", port)
	}
	if !h.cfg.AllowPrivate && isPrivateHost(host) {
		_ = writeReply(stream, repNotAllowed, "0.0.0.0", 0)
		return errors.New("socks5: private destination blocked")
	}
	target, err := h.cfg.Dialer(ctx, "tcp", addr)
	if err != nil {
		_ = writeReply(stream, repUnreachable, "0.0.0.0", 0)
		return err
	}
	defer target.Close()
	if err := writeReply(stream, repSuccess, "0.0.0.0", 0); err != nil {
		return err
	}
	_ = stream.SetDeadline(time.Time{})
	// Preserve any payload buffered together with the request.
	if r.Buffered() > 0 {
		buf := make([]byte, r.Buffered())
		if _, err := io.ReadFull(r, buf); err == nil {
			if _, err := target.Write(buf); err != nil {
				return err
			}
		}
	}
	return proxyBoth(ctx, stream, target)
}

func (h *Handler) portAllowed(port uint16) bool {
	if len(h.cfg.AllowedPorts) == 0 {
		return true
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.cfg.AllowedPorts[port]
}

func readAddress(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case atypIPv4:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		port, err := readPort(r)
		return net.JoinHostPort(net.IP(ip).String(), strconv.Itoa(int(port))), err
	case atypIPv6:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		port, err := readPort(r)
		return net.JoinHostPort(net.IP(ip).String(), strconv.Itoa(int(port))), err
	case atypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		host := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, host); err != nil {
			return "", err
		}
		port, err := readPort(r)
		return net.JoinHostPort(string(host), strconv.Itoa(int(port))), err
	default:
		return "", errors.New("socks5: unsupported address type")
	}
}

func readPort(r io.Reader) (uint16, error) {
	raw := make([]byte, 2)
	if _, err := io.ReadFull(r, raw); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(raw), nil
}

func writeReply(w io.Writer, rep byte, bindHost string, bindPort uint16) error {
	ip := net.ParseIP(bindHost).To4()
	if ip == nil {
		ip = net.IPv4zero
	}
	raw := []byte{0x05, rep, 0x00, atypIPv4, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(raw[8:10], bindPort)
	_, err := w.Write(raw)
	return err
}

func isPrivateHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" || host == "" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return false
}

func proxyBoth(ctx context.Context, stream transport.Stream, target net.Conn) error {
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

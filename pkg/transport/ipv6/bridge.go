package ipv6

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/egress"
)

// DualStackBridgeProtocolID is served by dual-stack RoleEdgeRelay terminals so
// IPv4-only island nodes can reach IPv6-only peers without burdening RoleCoreSeed.
const DualStackBridgeProtocolID = "/salp/core/dualstack-bridge/1.0"

// DialFunc dials a target "[ipv6]:port" address.
type DialFunc func(ctx context.Context, targetAddr string) (net.Conn, error)

// ServeDualStackBridge registers DualStackBridgeProtocolID on mux and bridges
// incoming streams from IPv4-only peers to validated IPv6 destinations.
func ServeDualStackBridge(_ context.Context, mux transport.StreamMux, dialIPv6 DialFunc, destinations ...string) error {
	if mux == nil {
		return errors.New("ipv6: nil StreamMux for dual-stack bridge")
	}
	allowed := make(map[string]bool, len(destinations))
	for _, dest := range destinations {
		target, err := egress.IPv6Target(dest)
		if err != nil {
			return fmt.Errorf("ipv6 bridge allowlist: %w", err)
		}
		allowed[target] = true
	}
	if len(allowed) == 0 {
		return errors.New("ipv6 bridge: destination allowlist required")
	}
	if dialIPv6 == nil {
		dialIPv6 = func(ctx context.Context, targetAddr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp6", targetAddr)
		}
	}
	return mux.RegisterProtocol(DualStackBridgeProtocolID, func(ctx context.Context, stream transport.Stream) error {
		defer stream.Close()
		_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(io.LimitReader(stream, 1024))
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		target, err := egress.IPv6Target(strings.TrimSpace(line))
		if err != nil || !allowed[target] {
			_, _ = io.WriteString(stream, "ERR target not allowed\n")
			return egress.ErrDestination
		}
		_ = stream.SetReadDeadline(time.Time{})

		dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		upstream, err := dialIPv6(dialCtx, target)
		cancel()
		if err != nil {
			_, _ = io.WriteString(stream, "ERR dial failed\n")
			return err
		}
		defer upstream.Close()

		if _, err := io.WriteString(stream, "OK\n"); err != nil {
			return err
		}
		// Flush any buffered bytes already read after the newline header.
		if buffered := br.Buffered(); buffered > 0 {
			extra := make([]byte, buffered)
			n, _ := br.Read(extra)
			if n > 0 {
				if _, err := upstream.Write(extra[:n]); err != nil {
					return err
				}
			}
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upstream, stream)
			_ = upstream.SetReadDeadline(time.Now())
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(stream, upstream)
			_ = stream.SetReadDeadline(time.Now())
		}()
		wg.Wait()
		return nil
	})
}

// DialViaDualStackBridge opens a bridged stream through a dual-stack EdgeRelay
// peer to reach an IPv6 target from an IPv4-only network island.
func DialViaDualStackBridge(ctx context.Context, mux transport.StreamMux, bridgePeerID string, targetIPv6Addr string) (net.Conn, error) {
	if mux == nil || bridgePeerID == "" || targetIPv6Addr == "" {
		return nil, errors.New("ipv6: bridge mux, bridgePeerID, and targetIPv6Addr are required")
	}
	stream, err := mux.OpenStream(ctx, bridgePeerID, DualStackBridgeProtocolID)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(stream, targetIPv6Addr+"\n"); err != nil {
		_ = stream.Close()
		return nil, err
	}
	br := bufio.NewReader(stream)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if strings.TrimSpace(status) != "OK" {
		_ = stream.Close()
		return nil, fmt.Errorf("ipv6: dual-stack bridge rejected dial: %s", strings.TrimSpace(status))
	}
	return &bufferedStreamConn{Conn: stream, r: br}, nil
}

type bufferedStreamConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedStreamConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

//go:build !windows

package easytier

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"

	"github.com/easytier/easytier/easytier-go/platform"
)

// listenExclusiveTCP prevents active listener port sharing on non-Windows
// platforms while binding only the requested address family.
//
// We intentionally do not delegate to netstd.SocketFactory.ListenTCP because it
// unconditionally passes network="tcp" to net.ListenConfig.Listen; on Linux,
// that promotes 0.0.0.0:P (including EasyTier's 16-byte ::ffff:0.0.0.0) into a
// dual-stack [::]:P socket, which fails IPv4 listener verification and collides
// with EasyTier's companion [::]:P (OnlyV6=true) listener.
//
// On Unix (Linux/macOS/BSD), SO_REUSEADDR only allows reusing TIME_WAIT sockets
// (not active LISTENING sockets), whereas SO_REUSEPORT allows multiple active
// listeners on the same port. We leave SO_REUSEPORT disabled and default
// SO_REUSEADDR enabled so restarts are not blocked by TIME_WAIT while any
// active conflicting listener returns EADDRINUSE.
func listenExclusiveTCP(ctx context.Context, opts platform.TCPListenOptions) (net.Listener, error) {
	if err := validateExclusiveTCPBindOptions(opts.Bind); err != nil {
		return nil, err
	}
	network, addr := tcpListenNetworkAndAddr(opts)
	reuseAddr := 1
	if opts.Bind.ReuseAddr != nil && !*opts.Bind.ReuseAddr {
		reuseAddr = 0
	}
	lc := net.ListenConfig{
		Control: func(netName, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, reuseAddr); err != nil {
					sockErr = err
					return
				}
				if opts.Bind.OnlyV6 && netName == "tcp6" {
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
						sockErr = err
					}
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(ctx, network, addr)
}

func isBindAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
}

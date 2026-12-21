//go:build windows

package easytier

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"

	"github.com/easytier/easytier/easytier-go/platform"
)

// soExclusiveAddrUse is Winsock's SO_EXCLUSIVEADDRUSE = (int)(~SO_REUSEADDR) = -5.
//
// Windows 10/11 Winsock2 semantics (verified empirically on Windows 11 ARM64):
//   - SO_REUSEADDR + SO_REUSEADDR on 0.0.0.0:P silently succeeds, leaving two
//     LISTENING sockets with ambiguous delivery ownership.
//   - SO_EXCLUSIVEADDRUSE on 0.0.0.0:P fails with WSAEADDRINUSE (10048) if any
//     other socket (default, SO_REUSEADDR, or SO_EXCLUSIVEADDRUSE) already holds
//     0.0.0.0:P or a specific IP (e.g. 127.0.0.1:P) on the same port.
//   - Once SO_EXCLUSIVEADDRUSE succeeds on 0.0.0.0:P, a competing SO_REUSEADDR
//     socket fails with WSAEACCES (10013) and a default socket fails with
//     WSAEADDRINUSE (10048), preventing delivery hijacking.
//   - Note: WSAEACCES (10013) on our own bind can mean permissions or excluded
//     port ranges, so it is NOT treated as a confirmed address-in-use conflict.
const soExclusiveAddrUse = ^syscall.SO_REUSEADDR

const wsaeAddrInUse syscall.Errno = 10048

func listenExclusiveTCP(ctx context.Context, opts platform.TCPListenOptions) (net.Listener, error) {
	network := "tcp"
	addr := ""
	if opts.Bind.LocalAddr != nil {
		addr = opts.Bind.LocalAddr.String()
		if opts.Bind.LocalAddr.IP.To4() != nil {
			network = "tcp4"
		} else if opts.Bind.OnlyV6 || len(opts.Bind.LocalAddr.IP) > 0 {
			network = "tcp6"
		}
	}
	lc := net.ListenConfig{
		Control: func(netName, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				h := syscall.Handle(fd)
				if err := syscall.SetsockoptInt(h, syscall.SOL_SOCKET, soExclusiveAddrUse, 1); err != nil {
					sockErr = err
					return
				}
				if opts.Bind.OnlyV6 && netName == "tcp6" {
					if err := syscall.SetsockoptInt(h, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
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
	if errors.Is(err, wsaeAddrInUse) || errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
}

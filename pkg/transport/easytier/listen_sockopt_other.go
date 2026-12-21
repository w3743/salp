//go:build !windows

package easytier

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"

	"github.com/easytier/easytier/easytier-go/platform"
	"github.com/easytier/easytier/easytier-go/platform/netstd"
)

// listenExclusiveTCP prevents active listener port sharing on non-Windows
// platforms. On Unix (Linux/macOS/BSD), SO_REUSEADDR only allows reusing
// TIME_WAIT sockets (not active LISTENING sockets), whereas SO_REUSEPORT allows
// multiple active listeners on the same port. We disable SO_REUSEPORT and keep
// SO_REUSEADDR enabled so restarts are not blocked by TIME_WAIT while any
// active conflicting listener returns EADDRINUSE.
func listenExclusiveTCP(ctx context.Context, opts platform.TCPListenOptions) (net.Listener, error) {
	opts.Bind.ReusePort = false
	if opts.Bind.ReuseAddr == nil {
		enabled := true
		opts.Bind.ReuseAddr = &enabled
	}
	return netstd.SocketFactory{}.ListenTCP(ctx, opts)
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

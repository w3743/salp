//go:build windows

package pluginhost

import (
	"context"
	"net"
	"os/user"
	"strings"

	"github.com/Microsoft/go-winio"
)

func pipePath(endpoint string) string {
	if strings.HasPrefix(endpoint, `\\.\pipe\`) {
		return endpoint
	}
	return `\\.\pipe\salp-` + endpoint
}

func listenIPC(endpoint string) (net.Listener, error) {
	cfg := &winio.PipeConfig{}
	// Restrict the pipe to the current user's SID when it can be resolved.
	if u, err := user.Current(); err == nil && u.Uid != "" {
		cfg.SecurityDescriptor = "D:P(A;;GA;;;" + u.Uid + ")"
	}
	return winio.ListenPipe(pipePath(endpoint), cfg)
}

func dialIPC(ctx context.Context, endpoint string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, pipePath(endpoint))
}

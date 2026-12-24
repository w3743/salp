//go:build windows

package pluginhost

import (
	"context"
	"fmt"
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
	// SALP-L34: fail closed when the current user cannot be resolved, rather
	// than falling back to the winio default SD (SYSTEM+Administrators).
	u, err := user.Current()
	if err != nil || u.Uid == "" {
		return nil, fmt.Errorf("pluginhost: cannot resolve current user for pipe SD: %w", err)
	}
	cfg.SecurityDescriptor = "D:P(A;;GA;;;" + u.Uid + ")"
	return winio.ListenPipe(pipePath(endpoint), cfg)
}

func dialIPC(ctx context.Context, endpoint string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, pipePath(endpoint))
}

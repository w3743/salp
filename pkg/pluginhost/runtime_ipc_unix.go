//go:build !windows

package pluginhost

import (
	"context"
	"net"
	"os"
	"strings"
)

func listenIPC(endpoint string) (net.Listener, error) {
	if !strings.Contains(endpoint, "/") && !strings.HasPrefix(endpoint, "@") {
		endpoint = "/tmp/salp-" + endpoint + ".sock"
	}
	_ = os.Remove(endpoint)
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func dialIPC(ctx context.Context, endpoint string) (net.Conn, error) {
	if !strings.Contains(endpoint, "/") && !strings.HasPrefix(endpoint, "@") {
		endpoint = "/tmp/salp-" + endpoint + ".sock"
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", endpoint)
}

//go:build !windows

package pluginhost

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
)

func listenIPC(endpoint string) (net.Listener, error) {
	if !strings.Contains(endpoint, "/") && !strings.HasPrefix(endpoint, "@") {
		endpoint = "/tmp/salp-" + endpoint + ".sock"
	}
	// SALP-L34: refuse a pre-planted directory, symlink or regular file at
	// the endpoint instead of silently removing it; only a stale socket is
	// replaced. The mode window between Listen and chmod is the umask
	// default and is narrowed immediately below.
	if fi, lerr := os.Lstat(endpoint); lerr == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("pluginhost: ipc endpoint %s is not a socket (mode %v)", endpoint, fi.Mode())
		}
		if err := os.Remove(endpoint); err != nil {
			return nil, err
		}
	}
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

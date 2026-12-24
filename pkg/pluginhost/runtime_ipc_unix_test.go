//go:build !windows

package pluginhost

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// SALP-L34: the unix endpoint Lstat guard of the dormant IPC runtime.
func TestIPCEndpointGuardRejectsNonSockets(t *testing.T) {
	dir := t.TempDir()
	plant := dir + "/planted.sock"
	if err := os.Mkdir(plant, 0o700); err != nil {
		t.Fatal(err)
	}
	r := NewIPCRuntime()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := r.Serve(ctx, plant, "tok", func(ctx context.Context, c net.Conn) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("directory endpoint: err=%v", err)
	}
	// A stale socket endpoint is replaced and serves until the ctx ends.
	sock := dir + "/stale.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	err = r.Serve(ctx, sock, "tok", func(ctx context.Context, c net.Conn) error { return nil })
	if err != nil && strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("stale socket endpoint rejected: %v", err)
	}
}

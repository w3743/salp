package pluginhost

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GenerateIPCToken returns a ≥128-bit random startup token (SALP-L34).
// Wiring layers pass it to the plugin through fd inheritance or a 0600 file
// (WriteIPCTokenFile), never through argv or env.
func GenerateIPCToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// WriteIPCTokenFile atomically writes the token to path with 0600
// permissions so a non-owner cannot read the startup secret (SALP-L34).
func WriteIPCTokenFile(path, token string) error {
	if path == "" || token == "" {
		return errors.New("pluginhost: token file path and token are required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".token-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(token); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// IPCHandler serves a plugin connection after successful token authentication.
type IPCHandler func(ctx context.Context, conn net.Conn) error

// IPCRuntime manages process-outside plugin IPC listeners and dialers. On
// Linux/macOS the endpoint is a Unix domain socket created with mode 0600; on
// Windows it is an ACL-restricted Named Pipe. Every connection must present
// the one-time startup token before any plugin protocol bytes are exchanged.
type IPCRuntime struct {
	mu        sync.Mutex
	listeners map[string]net.Listener
	closed    bool
}

// NewIPCRuntime creates an empty IPC runtime.
func NewIPCRuntime() *IPCRuntime {
	return &IPCRuntime{listeners: make(map[string]net.Listener)}
}

// Serve listens on endpoint, authenticates each connection with token and
// hands it to handler. It blocks until ctx is cancelled or the listener fails.
func (r *IPCRuntime) Serve(ctx context.Context, endpoint, token string, handler IPCHandler) error {
	if endpoint == "" || token == "" {
		return errors.New("pluginhost: IPC endpoint and token are required")
	}
	ln, err := listenIPC(endpoint)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = ln.Close()
		return errors.New("pluginhost: IPC runtime closed")
	}
	r.listeners[endpoint] = ln
	r.mu.Unlock()
	defer func() {
		_ = ln.Close()
		r.mu.Lock()
		delete(r.listeners, endpoint)
		r.mu.Unlock()
	}()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			if err := authenticateIPC(c, token); err != nil {
				return
			}
			_ = handler(ctx, c)
		}(conn)
	}
}

// Dial connects to an IPC plugin endpoint and performs the token handshake.
func (r *IPCRuntime) Dial(ctx context.Context, endpoint, token string) (net.Conn, error) {
	if endpoint == "" || token == "" {
		return nil, errors.New("pluginhost: IPC endpoint and token are required")
	}
	conn, err := dialIPC(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	if err := writeToken(conn, token); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Close closes all active IPC listeners.
func (r *IPCRuntime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	var firstErr error
	for endpoint, ln := range r.listeners {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(r.listeners, endpoint)
	}
	return firstErr
}

func writeToken(conn net.Conn, token string) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, token+"\n")
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func authenticateIPC(conn net.Conn, token string) error {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	// Read strictly up to the newline delimiter without over-reading subsequent
	// application payload bytes from the underlying stream socket.
	var line []byte
	var one [1]byte
	for len(line) < 1024 {
		n, err := conn.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				if subtle.ConstantTimeCompare(line, []byte(token)) != 1 {
					return errors.New("pluginhost: IPC token mismatch")
				}
				return nil
			}
			line = append(line, one[0])
		}
		if err != nil {
			return fmt.Errorf("pluginhost: IPC token read: %w", err)
		}
	}
	return errors.New("pluginhost: IPC token too long")
}

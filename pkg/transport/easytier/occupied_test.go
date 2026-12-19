package easytier

import (
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"

	"github.com/w3743/salp/pkg/transport"
)

// Exercise a real collision without using a well-known port or touching LAN services.
func TestOccupiedLoopbackListener(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a := NewAdapter()
	defer a.Close()
	cfg := transport.GlobalMeshConfig{NetworkName: "salp-bind-test", IPv4: "100.64.71.1/10", Listeners: []string{"tcp://" + l.Addr().String()}}
	if err := a.Start(t.Context(), cfg); err == nil {
		t.Fatal("Start returned success for an occupied loopback listener")
	} else {
		want := syscall.EADDRINUSE
		if runtime.GOOS == "windows" {
			want = syscall.Errno(10048) // WSAEADDRINUSE
		}
		if !errors.Is(err, want) || !errors.Is(err, ErrListenerInUse) {
			t.Fatalf("expected address in use, got %v", err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	retry := NewAdapter()
	defer retry.Close()
	if err := retry.Start(t.Context(), cfg); err != nil {
		t.Fatalf("same listener after release: %v", err)
	}
}

func TestListenerConflictClassification(t *testing.T) {
	const target = "tcp://127.0.0.1:11010"
	const other = "tcp://127.0.0.1:11011"
	occupied := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		occupied = syscall.Errno(10048)
	}
	for _, tc := range []struct {
		name         string
		addr         string
		cause        error
		listeners    []string
		wantConflict bool
	}{
		{"wrapped collision", target, &net.OpError{Op: "listen", Err: occupied}, []string{target}, true},
		{"permission", target, syscall.EACCES, []string{target}, false},
		{"not local", target, syscall.EADDRNOTAVAIL, []string{target}, false},
		{"unrelated socket", other, occupied, []string{target}, false},
		{"multiple listeners", target, occupied, []string{target, other}, false},
		{"message only", target, errors.New(occupied.Error()), []string{target}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startupSockets{failures: map[string]error{tc.addr: tc.cause}}
			err := s.finish(tc.listeners)
			if errors.Is(err, ErrListenerInUse) != tc.wantConflict {
				t.Fatalf("unexpected classification: %v", err)
			}
			if tc.addr == target && !errors.Is(err, tc.cause) {
				t.Fatalf("lost cause: %v", err)
			}
			if tc.addr != target && err != nil {
				t.Fatalf("unrelated error: %v", err)
			}
			if s.finish(tc.listeners) != nil {
				t.Fatal("retained stale bind error")
			}
		})
	}
}

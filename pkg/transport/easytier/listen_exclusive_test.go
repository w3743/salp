package easytier

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

func TestExpectedTCPListenerAddrsAndMatch(t *testing.T) {
	got := expectedTCPListenerAddrs([]string{
		"tcp://0.0.0.0:11010",
		"tcp://[::]:11011",
		"udp://0.0.0.0:11012",
		"tcp://192.168.1.5:11013",
		"tcp://0.0.0.0:0",
		"invalid",
	})
	if len(got) != 3 {
		t.Fatalf("expected 3 tcp listeners, got %+v", got)
	}
	bound := []netip.AddrPort{
		netip.MustParseAddrPort("0.0.0.0:11010"),
		netip.MustParseAddrPort("[::]:11011"),
		netip.MustParseAddrPort("192.168.1.5:11013"),
	}
	for _, want := range got {
		if !matchBoundAddr(bound, want) {
			t.Fatalf("expected %s to match %+v", want, bound)
		}
	}
	if matchBoundAddr(bound, netip.MustParseAddrPort("0.0.0.0:11011")) {
		t.Fatal("IPv6 listener must not satisfy wildcard IPv4 expectation")
	}
	if matchBoundAddr(bound, netip.MustParseAddrPort("127.0.0.1:11010")) {
		t.Fatal("wildcard listener must not falsely match specific IP expectation")
	}
}

func TestExclusiveSocketFactoryErrorWrapping(t *testing.T) {
	f := newExclusiveSocketFactory()
	f.firstErr = fmt.Errorf("bind: %w", syscall.EADDRINUSE)
	f.addrInUseErr = f.firstErr
	err := f.wrapStartError(errors.New("status=-4: required listener failed to start"))
	if !errors.Is(err, transport.ErrAddrInUse) {
		t.Fatalf("expected transport.ErrAddrInUse, got %v", err)
	}

	// Non-conflict (permission) error must NOT be classified as ErrAddrInUse.
	fPerm := newExclusiveSocketFactory()
	permErr := errors.New("permission denied")
	fPerm.firstErr = permErr
	err = fPerm.wrapStartError(errors.New("status=-4: required listener failed to start"))
	if errors.Is(err, transport.ErrAddrInUse) || !errors.Is(err, permErr) {
		t.Fatalf("expected unwrapped permission error without ErrAddrInUse, got %v", err)
	}

	// verifyBound returns ErrListenerStateUnknown if nothing confirmed bound.
	fUnknown := newExclusiveSocketFactory()
	err = fUnknown.verifyBound([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:11010")})
	if !errors.Is(err, transport.ErrListenerStateUnknown) {
		t.Fatalf("expected transport.ErrListenerStateUnknown, got %v", err)
	}

	// verifyBound returns ErrAddrInUse if conflict error was captured.
	fConflict := newExclusiveSocketFactory()
	fConflict.addrInUseErr = errors.New("Only one usage of each socket address")
	err = fConflict.verifyBound([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:11010")})
	if !errors.Is(err, transport.ErrAddrInUse) {
		t.Fatalf("expected transport.ErrAddrInUse, got %v", err)
	}

	// verifyBound succeeds when expected wildcard IPv4 port is recorded bound.
	fOK := newExclusiveSocketFactory()
	fOK.bound = []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:11011")}
	if err := fOK.verifyBound([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:11011")}); err != nil {
		t.Fatalf("expected nil error when bound matches, got %v", err)
	}
}

func listenReuseAddr(t *testing.T, addr string) net.Listener {
	t.Helper()
	lc := reuseAddrListenConfig()
	ln, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		t.Fatalf("listenReuseAddr(%s): %v", addr, err)
	}
	return ln
}

func findFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("findFreeTCPPort: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func TestAdapterExclusiveListenerDetectsReuseAddrConflict(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live socket EasyTier adapter test in -short mode")
	}

	// Occupy a free port with a competing SO_REUSEADDR listener.
	busyPort := findFreeTCPPort(t)
	competing := listenReuseAddr(t, fmt.Sprintf("0.0.0.0:%d", busyPort))
	defer competing.Close()

	a1 := NewAdapter()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := a1.Start(ctx, transport.GlobalMeshConfig{
		NetworkName:        fmt.Sprintf("salp-f2-busy-%d", busyPort),
		IPv4:               "100.64.251.1/10",
		Listeners:          []string{fmt.Sprintf("tcp://0.0.0.0:%d", busyPort)},
		ExclusiveListeners: true,
	})
	if err == nil {
		_ = a1.Close()
		t.Fatalf("expected ExclusiveListeners start on occupied port %d to fail", busyPort)
	}
	if !errors.Is(err, transport.ErrAddrInUse) {
		t.Fatalf("expected transport.ErrAddrInUse on occupied port %d, got: %v", busyPort, err)
	}

	// A free port must bind cleanly and reject subsequent SO_REUSEADDR hijack on Windows.
	freePort := findFreeTCPPort(t)
	a2 := NewAdapter()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	if err := a2.Start(ctx2, transport.GlobalMeshConfig{
		NetworkName:        fmt.Sprintf("salp-f2-free-%d", freePort),
		IPv4:               "100.64.251.2/10",
		Listeners:          []string{fmt.Sprintf("tcp://0.0.0.0:%d", freePort)},
		ExclusiveListeners: true,
	}); err != nil {
		t.Fatalf("expected ExclusiveListeners start on free port %d to succeed, got: %v", freePort, err)
	}
	defer a2.Close()

	if runtime.GOOS == "windows" {
		hijackLC := reuseAddrListenConfig()
		hijack, hijackErr := hijackLC.Listen(context.Background(), "tcp4", fmt.Sprintf("0.0.0.0:%d", freePort))
		if hijackErr == nil {
			_ = hijack.Close()
			t.Fatalf("competing SO_REUSEADDR bind on exclusive port %d unexpectedly succeeded on Windows", freePort)
		}
	}
}

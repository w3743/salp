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

	corehost "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"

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

	// Conflict error captured before deadline must still surface as ErrAddrInUse.
	fDeadline := newExclusiveSocketFactory()
	fDeadline.firstErr = fmt.Errorf("bind: %w", syscall.EADDRINUSE)
	fDeadline.addrInUseErr = fDeadline.firstErr
	err = fDeadline.wrapStartError(context.DeadlineExceeded)
	if !errors.Is(err, transport.ErrAddrInUse) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected wrapped ErrAddrInUse + DeadlineExceeded, got %v", err)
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

func TestTCPListenNetworkAndAddr(t *testing.T) {
	mappedV4 := net.IPv4zero.To16() // 16-byte ::ffff:0.0.0.0, matching EasyTier wire decoding
	cases := []struct {
		name     string
		opts     platform.TCPListenOptions
		wantNet  string
		wantAddr string
	}{
		{
			name:     "ipv4_4byte_unspecified",
			opts:     platform.TCPListenOptions{Bind: platform.TCPBindOptions{LocalAddr: &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 11010}}},
			wantNet:  "tcp4",
			wantAddr: "0.0.0.0:11010",
		},
		{
			name:     "ipv4_mapped_16byte_unspecified",
			opts:     platform.TCPListenOptions{Bind: platform.TCPBindOptions{LocalAddr: &net.TCPAddr{IP: mappedV4, Port: 11010}}},
			wantNet:  "tcp4",
			wantAddr: "0.0.0.0:11010",
		},
		{
			name:     "ipv4_specific",
			opts:     platform.TCPListenOptions{Bind: platform.TCPBindOptions{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 11011}}},
			wantNet:  "tcp4",
			wantAddr: "127.0.0.1:11011",
		},
		{
			name:     "ipv6_unspecified_onlyv6",
			opts:     platform.TCPListenOptions{Bind: platform.TCPBindOptions{LocalAddr: &net.TCPAddr{IP: net.IPv6unspecified, Port: 11010}, OnlyV6: true}},
			wantNet:  "tcp6",
			wantAddr: "[::]:11010",
		},
		{
			name:     "ipv6_unspecified_default",
			opts:     platform.TCPListenOptions{Bind: platform.TCPBindOptions{LocalAddr: &net.TCPAddr{IP: net.IPv6unspecified, Port: 11012}}},
			wantNet:  "tcp6",
			wantAddr: "[::]:11012",
		},
		{
			name:     "nil_local_addr",
			opts:     platform.TCPListenOptions{},
			wantNet:  "tcp",
			wantAddr: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotNet, gotAddr := tcpListenNetworkAndAddr(tc.opts)
			if gotNet != tc.wantNet || gotAddr != tc.wantAddr {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotNet, gotAddr, tc.wantNet, tc.wantAddr)
			}
		})
	}
}

func TestListenExclusiveTCPDirect(t *testing.T) {
	// Permission errors must never be classified as address-in-use conflicts.
	if isBindAddrInUse(syscall.EACCES) || isBindAddrInUse(syscall.EPERM) || isBindAddrInUse(errors.New("access permissions")) {
		t.Fatal("permission errors must not match isBindAddrInUse")
	}

	// (1) Occupied port (including SO_REUSEADDR on Windows) must fail immediately with address-in-use.
	busyPort := findFreeTCPPort(t)
	competing := listenReuseAddr(t, fmt.Sprintf("0.0.0.0:%d", busyPort))
	defer competing.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	fBusy := newExclusiveSocketFactory()
	lnBusy, err := fBusy.ListenTCP(ctx, platform.TCPListenOptions{
		Purpose: platform.TCPListenDirect,
		Bind: platform.TCPBindOptions{
			LocalAddr: &net.TCPAddr{IP: net.IPv4zero.To16(), Port: int(busyPort)},
		},
	})
	if err == nil {
		_ = lnBusy.Close()
		t.Fatalf("expected exclusive ListenTCP on occupied port %d to fail", busyPort)
	}
	if !isBindAddrInUse(err) {
		t.Fatalf("expected address-in-use error on occupied port %d, got: %v", busyPort, err)
	}
	if wrapped := fBusy.wrapStartError(errors.New("start failed")); !errors.Is(wrapped, transport.ErrAddrInUse) {
		t.Fatalf("expected wrapStartError to return ErrAddrInUse, got: %v", wrapped)
	}

	// (2) Free port passed as 16-byte ::ffff:0.0.0.0 (matching EasyTier) must bind IPv4 0.0.0.0:P,
	// never dual-stack [::]:P, and must allow a companion [::]:P (OnlyV6=true) bind without self-collision.
	freePort := findFreeTCPPort(t)
	fFree := newExclusiveSocketFactory()
	lnV4, err := fFree.ListenTCP(ctx, platform.TCPListenOptions{
		Purpose: platform.TCPListenDirect,
		Bind: platform.TCPBindOptions{
			LocalAddr: &net.TCPAddr{IP: net.IPv4zero.To16(), Port: int(freePort)},
		},
	})
	if err != nil {
		t.Fatalf("expected exclusive IPv4 ListenTCP on free port %d to succeed, got: %v", freePort, err)
	}
	defer lnV4.Close()

	if err := fFree.verifyBound([]netip.AddrPort{netip.AddrPortFrom(netip.IPv4Unspecified(), freePort)}); err != nil {
		t.Fatalf("expected verifyBound for 0.0.0.0:%d to pass (actual bound=%v), got: %v", freePort, lnV4.Addr(), err)
	}

	if runtime.GOOS == "windows" {
		hijackLC := reuseAddrListenConfig()
		hijack, hijackErr := hijackLC.Listen(context.Background(), "tcp4", fmt.Sprintf("0.0.0.0:%d", freePort))
		if hijackErr == nil {
			_ = hijack.Close()
			t.Fatalf("competing SO_REUSEADDR bind on exclusive port %d unexpectedly succeeded on Windows", freePort)
		}
	}

	// Companion IPv6-only listener on the same port must not self-collide.
	lnV6, err := fFree.ListenTCP(ctx, platform.TCPListenOptions{
		Purpose: platform.TCPListenDirect,
		Bind: platform.TCPBindOptions{
			LocalAddr: &net.TCPAddr{IP: net.IPv6unspecified, Port: int(freePort)},
			OnlyV6:    true,
		},
	})
	if err != nil {
		if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Logf("IPv6 unavailable on host, skipping companion [::]:%d check: %v", freePort, err)
		} else {
			t.Fatalf("companion [::]:%d (OnlyV6=true) collided with 0.0.0.0:%d: %v", freePort, freePort, err)
		}
	} else {
		defer lnV6.Close()
		if err := fFree.verifyBound([]netip.AddrPort{
			netip.AddrPortFrom(netip.IPv4Unspecified(), freePort),
			netip.AddrPortFrom(netip.IPv6Unspecified(), freePort),
		}); err != nil {
			t.Fatalf("expected dual IPv4+IPv6 verifyBound on port %d to pass, got: %v", freePort, err)
		}
	}
}

func TestAdapterExclusiveListenerDetectsReuseAddrConflict(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live socket EasyTier adapter test in -short mode")
	}

	// Pre-warm EasyTier's in-process WASM compilation cache so the 5s start
	// deadline below tests conflict fail-fast behavior rather than cold compile
	// latency on CI runners.
	warmStart := time.Now()
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 60*time.Second)
	warmHost, err := corehost.New(warmCtx, corehost.Options{})
	warmCancel()
	if err != nil {
		t.Fatalf("pre-warm EasyTier WASM core: %v", err)
	}
	_ = warmHost.Close(context.Background())
	t.Logf("EasyTier WASM core pre-warm took %v", time.Since(warmStart))

	// Occupy a free port with a competing SO_REUSEADDR listener.
	busyPort := findFreeTCPPort(t)
	competing := listenReuseAddr(t, fmt.Sprintf("0.0.0.0:%d", busyPort))
	defer competing.Close()

	a1 := NewAdapter()
	t1 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = a1.Start(ctx, transport.GlobalMeshConfig{
		NetworkName:        fmt.Sprintf("salp-f2-busy-%d", busyPort),
		IPv4:               "100.64.251.1/10",
		Listeners:          []string{fmt.Sprintf("tcp://0.0.0.0:%d", busyPort)},
		ExclusiveListeners: true,
	})
	t.Logf("occupied port %d Start returned in %v: %v", busyPort, time.Since(t1), err)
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
	t2 := time.Now()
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
	t.Logf("free port %d Start succeeded in %v", freePort, time.Since(t2))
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

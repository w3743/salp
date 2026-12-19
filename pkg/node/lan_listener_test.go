package node

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
)

type lanProbe struct {
	transport.OverlayBackend
	start func(string) error
}

func (p lanProbe) Start(_ context.Context, c transport.GlobalMeshConfig) error {
	return p.start(c.Listeners[0])
}
func (lanProbe) Close() error { return nil }

func TestDesktopLANListener(t *testing.T) {
	busy := easytier.ErrListenerInUse
	denied := errors.New("permission denied")
	for _, tc := range []struct {
		name     string
		outcomes []error
		want     error
		port     uint16
	}{
		{"first", []error{nil}, nil, 11010},
		{"fallback", []error{busy, nil}, nil, 11011},
		{"last", []error{busy, busy, nil}, nil, 11012},
		{"exhausted", []error{busy, busy, busy}, busy, 0},
		{"stop", []error{busy, denied}, denied, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := sharedFabricBackend
			t.Cleanup(func() { sharedFabricBackend = old })
			var calls []string
			sharedFabricBackend = func() transport.OverlayBackend {
				return lanProbe{start: func(addr string) error {
					calls = append(calls, addr)
					return tc.outcomes[len(calls)-1]
				}}
			}
			d := &Node{cfg: Config{Mode: "desktop"}}
			ep, err := d.bootDesktopLAN(transport.GlobalMeshConfig{NetworkName: sharedFabricName}, []desktopLANLink{testLANLink()})
			if d.stopFabric != nil {
				defer d.stopFabric()
			}
			want := []string{"tcp://192.168.1.2:11010", "tcp://192.168.1.2:11011", "tcp://192.168.1.2:11012"}
			if !errors.Is(err, tc.want) || ep.Port() != tc.port || !reflect.DeepEqual(calls, want[:len(tc.outcomes)]) || (d.fabric != nil) != (tc.want == nil) {
				t.Fatalf("endpoint=%v err=%v calls=%v", ep, err, calls)
			}
		})
	}
}

func testLANLink() desktopLANLink {
	return desktopLANLink{index: 1, flags: net.FlagRunning | net.FlagBroadcast | net.FlagUp, physical: true, privateProfile: true, addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")}}
}

func TestDesktopLANSelection(t *testing.T) {
	good := testLANLink()
	for name, change := range map[string]func(*desktopLANLink){
		"public or unknown": func(l *desktopLANLink) { l.privateProfile = false },
		"virtual":           func(l *desktopLANLink) { l.physical = false },
		"down":              func(l *desktopLANLink) { l.flags &^= net.FlagRunning },
		"loopback":          func(l *desktopLANLink) { l.flags |= net.FlagLoopback },
		"tunnel":            func(l *desktopLANLink) { l.flags |= net.FlagPointToPoint },
		"no broadcast":      func(l *desktopLANLink) { l.flags &^= net.FlagBroadcast },
		"unknown index":     func(l *desktopLANLink) { l.index = 0 },
		"no private IPv4": func(l *desktopLANLink) {
			l.addresses = []netip.Prefix{netip.Prefix{}, netip.MustParsePrefix("fd00::1/64"), netip.MustParsePrefix("203.0.113.2/24")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			change(&bad)
			if ip, err := selectDesktopLAN([]desktopLANLink{bad}); err == nil || ip.IsValid() {
				t.Fatal("accepted unsuitable link")
			}
			if ip, err := selectDesktopLAN([]desktopLANLink{bad, good}); err != nil || ip != good.addresses[0] {
				t.Fatalf("selection: %v %v", ip, err)
			}
		})
	}
	other := good
	other.index++
	if _, err := selectDesktopLAN([]desktopLANLink{good, other}); err == nil {
		t.Fatal("ambiguous interface")
	}
	other.addresses = append(other.addresses, netip.MustParsePrefix("10.0.0.1/24"))
	if _, err := selectDesktopLAN([]desktopLANLink{other}); err == nil {
		t.Fatal("ambiguous address")
	}
}

func TestDesktopLANSetupRestart(t *testing.T) {
	oldRead, oldBackend := readDesktopLANLinks, sharedFabricBackend
	t.Cleanup(func() { readDesktopLANLinks, sharedFabricBackend = oldRead, oldBackend })
	reads := 0
	readDesktopLANLinks = func(context.Context) ([]desktopLANLink, error) {
		reads++
		link := testLANLink()
		if reads == 2 {
			return nil, nil
		}
		if reads > 2 {
			link.addresses = []netip.Prefix{netip.MustParsePrefix("192.168.1.3/24")}
		}
		return []desktopLANLink{link}, nil
	}
	sharedFabricBackend = func() transport.OverlayBackend { return loopbackOverlayBackend{} }
	cfg := Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()}
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := func(body string, status int) {
		t.Helper()
		r := httptest.NewRequest("POST", "http://127.0.0.1/api/network/fabric", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
	request("{\"lan\":true,\"relays\":\"tcp://10.0.0.1:11010\"}", 400)
	request("{\"lan\":true}", 200)
	if n.lanEndpoint != "192.168.1.2:11010" || reads != 1 {
		t.Fatal("incorrect initial selection")
	}
	ip := n.fabricIPv4
	if err := n.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	n, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !n.lanWaiting || n.fabric != nil || n.lanEndpoint != "" {
		t.Fatal("offline restore must not start a listener")
	}
	request("{\"relays\":\"tcp://10.0.0.1:11010\"}", 409)
	if err := n.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	restored, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close(t.Context())
	if restored.fabricIPv4 != ip || restored.lanEndpoint != "192.168.1.3:11010" || reads != 3 {
		t.Fatal("failed to restore identity and refresh physical address")
	}
}

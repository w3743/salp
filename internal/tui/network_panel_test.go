package tui

import (
	"bytes"
	"strings"
	"testing"
)

func TestNetworkPanelShowsListenPortAndPath(t *testing.T) {
	cli, err := NewClient("http://127.0.0.1:8848", "tok")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	var out bytes.Buffer
	app := NewApp(cli, &out, LangZH)
	app.connected = true
	app.status = NodeStatus{
		PeerID:           "peer-self",
		FabricReady:      true,
		FabricIPv4:       "100.64.10.2",
		FabricListenPort: 11011,
	}
	app.networkPath = NetworkPathStatus{
		Mode:       "relay",
		ActiveAddr: "relay-backup:11010",
		IsPrimary:  false,
		ListenPort: 11011,
	}

	nm := &networkModule{}
	zhOut := strings.Join(nm.Render(app, 100, 20), "\n")
	for _, want := range []string{":11011", "当前路径：中继(备)", "relay-backup:11010"} {
		if !strings.Contains(zhOut, want) {
			t.Fatalf("expected %q in ZH network panel, got:\n%s", want, zhOut)
		}
	}

	app.lang = LangEN
	app.networkPath = NetworkPathStatus{Mode: "direct", ActiveAddr: "192.168.1.5:11011", IsPrimary: true, ListenPort: 11011}
	enOut := strings.Join(nm.Render(app, 100, 20), "\n")
	for _, want := range []string{"Path: direct", "192.168.1.5:11011", ":11011"} {
		if !strings.Contains(enOut, want) {
			t.Fatalf("expected %q in EN network panel, got:\n%s", want, enOut)
		}
	}
}

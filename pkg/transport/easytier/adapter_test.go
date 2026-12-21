package easytier

import (
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/transport"
)

func TestBuildInstanceTOMLAndAddPeers(t *testing.T) {
	enc := true
	toml, err := buildInstanceTOML(transport.GlobalMeshConfig{
		NetworkName:   "salp-public-v1",
		NetworkSecret: "s\"e\ncret",
		Hostname:      "node-a",
		IPv4:          "100.64.10.2/10",
		Listeners:     []string{"tcp://0.0.0.0:11011"},
		Peers:         []string{"tcp://192.168.1.5:11011"},
		Encryption:    &enc,
		DisableP2P:    true,
		SecureMode:    true,
	})
	if err != nil {
		t.Fatalf("buildInstanceTOML: %v", err)
	}
	for _, want := range []string{
		`ipv4 = "100.64.10.2/10"`,
		`listeners = ["tcp://0.0.0.0:11011"]`,
		`network_name = "salp-public-v1"`,
		`network_secret = "s\"e\ncret"`,
		`uri = "tcp://192.168.1.5:11011"`,
		`enable_encryption = true`,
		`disable_p2p = true`,
		`[secure_mode]`,
		`local_private_key = `,
		`local_public_key = `,
	} {
		if !strings.Contains(toml, want) {
			t.Fatalf("missing %q in generated TOML:\n%s", want, toml)
		}
	}

	// AddPeers deduplicates and ignores empty strings.
	a := NewAdapter()
	if err := a.AddPeers([]string{"", "tcp://192.168.1.5:11011", "tcp://192.168.1.5:11011", "tcp://192.168.1.6:11012"}); err != nil {
		t.Fatalf("AddPeers: %v", err)
	}
	peers := a.Peers()
	if len(peers) != 2 || peers[0] != "tcp://192.168.1.5:11011" || peers[1] != "tcp://192.168.1.6:11012" {
		t.Fatalf("unexpected peers: %+v", peers)
	}
}

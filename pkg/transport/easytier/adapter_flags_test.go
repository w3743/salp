package easytier

import (
	"github.com/w3743/salp/pkg/transport"
	"strings"
	"testing"
)

func TestExplicitOverlayEncryptionTOML(t *testing.T) {
	encryption := true
	config, err := buildInstanceTOML(transport.GlobalMeshConfig{NetworkName: "test", IPv4: "100.64.0.1/10", Peers: []string{"tcp://relay.example:11010"}, Encryption: &encryption})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(config, "[flags]\nenable_encryption = true\n") || strings.Contains(config, "disable_p2p") {
		t.Fatalf("incorrect overlay flags: %s", config)
	}
}

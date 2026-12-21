// Package tunnel is the official demonstration decentralized TCP port
// forwarding plugin.
package tunnel

import (
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const ProtocolTunnel = "/salp/official/tunnel/1.0"

// Manifest returns the official tunnel plugin metadata.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "tunnel", Name: "Salp Tunnel", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolTunnel},
		Capabilities: []*pb.Capability{
			{Type: "net:dial", Scope: "/salp/official/tunnel/"},
			{Type: "net:listen", Scope: "/salp/official/tunnel/"},
			{Type: "kv:rw", Scope: "/salp/official/tunnel/"},
			{Type: "ui:mount", Scope: "/salp/official/tunnel/"},
		},
		MinCoreVersion: pluginhost.DefaultMinCoreVersion,
	}
}

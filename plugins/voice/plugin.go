// Package voice is the official low-latency group voice plugin.
package voice

import (
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const ProtocolVoice = "/salp/official/voice/1.0"

// Manifest returns the official voice plugin metadata.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "voice", Name: "Salp Voice", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolVoice},
		Capabilities: []*pb.Capability{
			{Type: "net:dial", Scope: "/salp/official/"},
			{Type: "net:listen", Scope: "/salp/official/"},
			{Type: "kv:rw", Scope: "/salp/official/voice/"},
			{Type: "ui:mount", Scope: "/salp/official/voice/"},
		},
		MinCoreVersion: pluginhost.DefaultMinCoreVersion,
	}
}

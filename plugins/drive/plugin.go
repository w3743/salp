// Package drive is the official encrypted cloud-drive and multi-relay file
// transfer plugin.
package drive

import (
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const ProtocolDrive = "/salp/official/drive/1.0"

// Manifest returns the official drive plugin metadata.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "drive", Name: "Salp Drive", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolDrive},
		Capabilities: []*pb.Capability{
			{Type: "net:dial", Scope: "/salp/official/"},
			{Type: "net:listen", Scope: "/salp/official/"},
			{Type: "mailbox:put", Scope: "/salp/official/drive/"},
			{Type: "mailbox:pull", Scope: "/salp/official/drive/"},
			{Type: "kv:rw", Scope: "/salp/official/drive/"},
			{Type: "ui:mount", Scope: "/salp/official/drive/"},
		},
		MinCoreVersion: pluginhost.DefaultMinCoreVersion,
	}
}

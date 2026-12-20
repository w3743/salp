// Package ledger is the official experimental contribution ledger and quota
// policy plugin.
package ledger

import (
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const ProtocolLedger = "/salp/official/ledger/1.0"

// Manifest returns the official ledger plugin metadata.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "ledger", Name: "Salp Ledger", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolLedger},
		Capabilities: []*pb.Capability{
			{Type: "net:dial", Scope: "/salp/official/"},
			{Type: "net:listen", Scope: "/salp/official/"},
			{Type: "quota:hook", Scope: "*"},
			{Type: "kv:rw", Scope: "/salp/official/ledger/"},
		},
		MinCoreVersion: pluginhost.DefaultMinCoreVersion,
	}
}

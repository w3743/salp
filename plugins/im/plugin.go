// Package im is the official instant-messaging and group-chat plugin.
//
// The legacy ratchet.go/groups.go/syncbackup.go implementation in the root
// package is still being migrated; this package exposes the plugin manifest
// and protocol contract used by the plugin host.
package im

import (
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const (
	ProtocolIM    = "/salp/official/im/1.0"
	ProtocolGroup = "/salp/official/group/1.0"
)

// Manifest returns the signed metadata contract for the official IM plugin.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "im", Name: "Salp IM", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolIM, ProtocolGroup},
		Capabilities: []*pb.Capability{
			{Type: "net:dial", Scope: "/salp/official/"},
			{Type: "net:listen", Scope: "/salp/official/"},
			{Type: "mailbox:put", Scope: "/salp/official/"},
			{Type: "mailbox:pull", Scope: "/salp/official/"},
			{Type: "kv:rw", Scope: "/salp/official/im/"},
			{Type: "ui:mount", Scope: "/salp/official/im/"},
		},
		MinCoreVersion: pluginhost.DefaultMinCoreVersion,
	}
}

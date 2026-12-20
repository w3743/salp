// Package socks5 is the official permission-controlled decentralized egress
// proxy plugin.
package socks5

import (
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const ProtocolSocks5 = "/salp/official/socks5/1.0"

// Manifest returns the official SOCKS5 plugin metadata.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "socks5", Name: "Salp SOCKS5", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolSocks5},
		Capabilities: []*pb.Capability{
			{Type: "net:dial", Scope: "/salp/official/socks5/"},
			{Type: "net:listen", Scope: "/salp/official/socks5/"},
			{Type: "kv:rw", Scope: "/salp/official/socks5/"},
			{Type: "ui:mount", Scope: "/salp/official/socks5/"},
		},
		MinCoreVersion: pluginhost.DefaultMinCoreVersion,
	}
}

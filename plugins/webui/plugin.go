// Package webui is the host-controlled console shell and plugin UI reverse
// proxy. The shell (not plugin code) owns the top bar, sidebar, trust badges
// and permission prompts.
package webui

import "github.com/w3743/salp/pkg/pluginhost/pb"

const ProtocolWebUI = "/salp/official/webui/1.0"

// Manifest returns the official web UI plugin metadata.
func Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId: "webui", Name: "Salp Console", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{ProtocolWebUI},
		Capabilities: []*pb.Capability{
			{Type: "ui:mount", Scope: "*"},
		},
		MinCoreVersion: "2.0.0",
	}
}

package main

import (
	"github.com/w3743/salp/internal/agentcli"
	"github.com/w3743/salp/internal/appctl"
	"github.com/w3743/salp/internal/appnode"
	"github.com/w3743/salp/internal/tui"
	"os"
	"strings"
)

var EmbeddedReleaseTrustRootB64 string

// DesktopGUI is only set on the optional Windows GUI-subsystem artifact;
// the default console executable continues to offer CLI and MCP stdio.
var DesktopGUI string

func main() { os.Exit(run(os.Args[1:])) }
func run(a []string) int {
	if DesktopGUI == "1" {
		if len(a) > 0 && a[0] == "desktop" {
			a = a[1:]
		}
		return appnode.Run("desktop", a, EmbeddedReleaseTrustRootB64)
	}
	if len(a) == 0 {
		return appnode.Run("desktop", nil, EmbeddedReleaseTrustRootB64)
	}
	switch a[0] {
	case "tui":
		return tui.Run(a[1:])
	case "mcp":
		return agentcli.RunMCP(a[1:], os.Stdin, os.Stdout, os.Stderr)
	case "serve", "desktop":
		return appnode.Run(a[0], a[1:], EmbeddedReleaseTrustRootB64)
	case "fallback":
		return appctl.Run(a)
	case "plugin":
		if len(a) > 1 && strings.Contains("|init|pack|publish|revoke|official-sign|official-verify|official-stage|official-activate|official-rollback|grant|", "|"+a[1]+"|") {
			return appctl.Run(a)
		}
	}
	return agentcli.Run(a, os.Stdout, os.Stderr)
}

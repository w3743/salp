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

func main() { os.Exit(run(os.Args[1:])) }
func run(a []string) int {
	if len(a) == 0 {
		return appnode.Run("desktop", nil, EmbeddedReleaseTrustRootB64)
	}
	switch a[0] {
	case "tui":
		tui.SetReleaseInfo(agentcli.Version, appnode.ReleaseUpdateRoots)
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

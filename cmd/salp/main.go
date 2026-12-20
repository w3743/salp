package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/w3743/salp/internal/agentcli"
	"github.com/w3743/salp/internal/appctl"
	"github.com/w3743/salp/internal/appnode"
	"github.com/w3743/salp/internal/tui"
	"github.com/w3743/salp/pkg/selfinstall"
)

var EmbeddedReleaseTrustRootB64 string

func main() { os.Exit(run(os.Args[1:])) }
func run(a []string) int {
	if len(a) == 0 {
		return appnode.Run("desktop", nil, EmbeddedReleaseTrustRootB64)
	}
	switch a[0] {
	case "install":
		res, err := selfinstall.Install("")
		if err != nil {
			fmt.Fprintln(os.Stderr, "salp install:", err)
			return 1
		}
		fmt.Fprintf(os.Stdout, "salp installed at %s\n", res.InstalledPath)
		if res.PathUpdated {
			fmt.Fprintf(os.Stdout, "added %s to your user PATH (open a new terminal to run 'salp' anywhere)\n", res.BinDir)
		} else {
			fmt.Fprintf(os.Stdout, "%s is already configured on your PATH\n", res.BinDir)
		}
		return 0
	case "uninstall":
		res, err := selfinstall.Uninstall()
		if err != nil {
			fmt.Fprintln(os.Stderr, "salp uninstall:", err)
			return 1
		}
		if res.RemovedBinary {
			fmt.Fprintf(os.Stdout, "removed %s\n", res.RemovedPath)
		} else {
			fmt.Fprintf(os.Stdout, "%s was not present\n", res.RemovedPath)
		}
		if res.PathUpdated {
			fmt.Fprintf(os.Stdout, "removed %s from your user PATH\n", res.BinDir)
		}
		return 0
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

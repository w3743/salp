//go:build !builtin_official_plugins

package node

import (
	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/plugins/ledger"
	"net/http"
)

type builtinBundle struct {
	Plugins []pluginhost.BuiltinPlugin
	API     map[string]http.Handler
	Ledger  *ledger.Service
}

func buildBuiltinBundle(ident *identity.NodeIdentity, _ *mailbox.Store, rtr *routing.Router) *builtinBundle {
	ledgerSvc := ledger.NewService(ledger.NewLedger())
	if rtr != nil {
		rtr.RegisterQuotaHook(ledgerSvc.Ledger)
	}
	return &builtinBundle{
		API:    map[string]http.Handler{"ledger": ledgerSvc},
		Ledger: ledgerSvc,
	}
}

// builtinPlugins returns no static plugins in a community/headless build.
func builtinPlugins() []pluginhost.BuiltinPlugin { return nil }

func (*builtinBundle) configureStores(string) error { return nil }

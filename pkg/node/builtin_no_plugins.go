//go:build !builtin_official_plugins

package node

import (
	"net/http"
	"path/filepath"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/plugins/drive"
	"github.com/w3743/salp/plugins/im"
	"github.com/w3743/salp/plugins/ledger"
	"github.com/w3743/salp/plugins/voice"
)

type builtinBundle struct {
	Plugins []pluginhost.BuiltinPlugin
	API     map[string]http.Handler
	Ledger  *ledger.Service
	// Voice is nil in the default (non-official-plugins) build; the voice
	// room-state gossip path guards on it.
	Voice *voice.Service
	// Drive is nil in the default (non-official-plugins) build; the refresh
	// entry guards on it.
	Drive *drive.Service
	// IM is nil in the default (non-official-plugins) build; the background
	// drive directory sync has no group source then.
	IM *im.Service
}

func buildBuiltinBundle(ident *identity.NodeIdentity, _ *mailbox.Store, rtr *routing.Router) *builtinBundle {
	ledgerSvc := ledger.NewService(ledger.NewLedger())
	if ident != nil && ident.SignPublic != "" && ident.SignPrivate != "" {
		ledgerSvc.ConfigureAckSigner(ident.SignPublic, func(msg []byte) (string, error) {
			return ledger.SignBytesB64(ident.SignPrivate, msg)
		})
	}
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

func (b *builtinBundle) configureStores(dataDir string) error {
	if b == nil || dataDir == "" || b.Ledger == nil {
		return nil
	}
	return b.Ledger.ConfigureStore(filepath.Join(dataDir, "plugins", "ledger"))
}

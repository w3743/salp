//go:build builtin_official_plugins

package node

import (
	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/plugins/drive"
	"github.com/w3743/salp/plugins/im"
	"github.com/w3743/salp/plugins/ledger"
	"github.com/w3743/salp/plugins/voice"
	"net/http"
)

type builtinBundle struct {
	Plugins []pluginhost.BuiltinPlugin
	API     map[string]http.Handler
	Ledger  *ledger.Service
}

func buildBuiltinBundle(ident *identity.NodeIdentity, _ *mailbox.Store, rtr *routing.Router) *builtinBundle {
	peerID := ""
	if ident != nil {
		peerID = ident.PeerID
	}
	imSvc := im.NewService(ident)
	voiceSvc := voice.NewService(peerID, peerID, func(groupID string, epoch uint64) ([]byte, bool) {
		return nil, false
	})
	driveSvc := drive.NewService(nil)
	ledgerSvc := ledger.NewService(ledger.NewLedger())
	if rtr != nil {
		rtr.RegisterQuotaHook(ledgerSvc.Ledger)
	}
	return &builtinBundle{
		Plugins: []pluginhost.BuiltinPlugin{imSvc, voiceSvc, driveSvc, ledgerSvc},
		API:     map[string]http.Handler{"drive": driveSvc, "voice": voiceSvc, "ledger": ledgerSvc},
		Ledger:  ledgerSvc,
	}
}

func builtinPlugins() []pluginhost.BuiltinPlugin {
	return buildBuiltinBundle(nil, nil, nil).Plugins
}

//go:build builtin_official_plugins

package main

import (
	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/plugins/drive"
	"github.com/w3743/salp/plugins/im"
	"github.com/w3743/salp/plugins/ledger"
	"github.com/w3743/salp/plugins/voice"
	"github.com/w3743/salp/plugins/webui"
)

type builtinBundle struct {
	Plugins []pluginhost.BuiltinPlugin
	Shell   *webui.Shell
	Ledger  *ledger.Service
}

func buildBuiltinBundle(ident *identity.NodeIdentity, mb *mailbox.Store, rtr *routing.Router) *builtinBundle {
	peerID := ""
	if ident != nil {
		peerID = ident.PeerID
	}
	imSvc := im.NewService(ident, mb)
	voiceSvc := voice.NewService(peerID, peerID, func(groupID string, epoch uint64) ([]byte, bool) {
		return nil, false
	})
	driveSvc := drive.NewService(nil)
	ledgerSvc := ledger.NewService(ledger.NewLedger())
	if rtr != nil {
		rtr.RegisterQuotaHook(ledgerSvc.Ledger)
	}
	shell := webui.NewShell(peerID)
	_ = shell.Mount(webui.MountedPlugin{
		PluginID: "im", Name: "Salp IM", Version: "1.0.0",
		TrustTier: pb.TrustTier_TRUST_TIER_OFFICIAL, Handler: imSvc,
	})
	_ = shell.Mount(webui.MountedPlugin{
		PluginID: "voice", Name: "Salp Voice", Version: "1.0.0",
		TrustTier: pb.TrustTier_TRUST_TIER_OFFICIAL, Handler: voiceSvc,
	})
	_ = shell.Mount(webui.MountedPlugin{
		PluginID: "drive", Name: "Salp Drive", Version: "1.0.0",
		TrustTier: pb.TrustTier_TRUST_TIER_OFFICIAL, Handler: driveSvc,
	})
	_ = shell.Mount(webui.MountedPlugin{
		PluginID: "ledger", Name: "Salp Ledger", Version: "1.0.0",
		TrustTier: pb.TrustTier_TRUST_TIER_OFFICIAL, Handler: ledgerSvc,
	})
	return &builtinBundle{
		Plugins: []pluginhost.BuiltinPlugin{imSvc, voiceSvc, driveSvc, ledgerSvc, shell},
		Shell:   shell,
		Ledger:  ledgerSvc,
	}
}

func builtinPlugins() []pluginhost.BuiltinPlugin {
	return buildBuiltinBundle(nil, nil, nil).Plugins
}

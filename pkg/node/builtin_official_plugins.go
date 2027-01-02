//go:build builtin_official_plugins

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
	IM      *im.Service
	Drive   *drive.Service
	Voice   *voice.Service
}

func buildBuiltinBundle(ident *identity.NodeIdentity, _ *mailbox.Store, rtr *routing.Router) *builtinBundle {
	peerID := ""
	if ident != nil {
		peerID = ident.PeerID
	}
	imSvc := im.NewService(ident)
	voiceSvc := voice.NewService(peerID, peerID, imSvc.GroupEpochKey)
	driveSvc := drive.NewService(nil)
	// Every drive wire op (list / get_chunk / put_chunk / has_chunks) is
	// authorized against the live IM group membership: a peer must be an
	// active member of the group carrying the request. Revoked members are
	// removed from GroupState.Members, so they fail here immediately. Without
	// this authorizer the drive service rejects all wire traffic.
	driveSvc.SetWireAuthorizer(imSvc.IsGroupMember)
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
		Plugins: []pluginhost.BuiltinPlugin{imSvc, voiceSvc, driveSvc, ledgerSvc},
		API:     map[string]http.Handler{"drive": driveSvc, "voice": voiceSvc, "ledger": ledgerSvc},
		Ledger:  ledgerSvc,
		IM:      imSvc,
		Drive:   driveSvc,
		Voice:   voiceSvc,
	}
}

func (b *builtinBundle) configureStores(dataDir string) error {
	if b == nil || dataDir == "" {
		return nil
	}
	if b.IM != nil {
		if err := b.IM.ConfigureStore(filepath.Join(dataDir, "plugins", "im")); err != nil {
			return err
		}
	}
	if b.Drive != nil {
		if err := b.Drive.ConfigureStore(filepath.Join(dataDir, "plugins", "drive")); err != nil {
			return err
		}
	}
	if b.Ledger != nil {
		if err := b.Ledger.ConfigureStore(filepath.Join(dataDir, "plugins", "ledger")); err != nil {
			return err
		}
	}
	return nil
}

func builtinPlugins() []pluginhost.BuiltinPlugin {
	return buildBuiltinBundle(nil, nil, nil).Plugins
}

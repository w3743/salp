//go:build !builtin_official_plugins

package node

import "errors"

func (d *Node) configureOfflineIM(_ *builtinBundle) error {
	if d.cfg.OfflineContactsFile != "" || len(d.cfg.OfflineMailboxPeers) > 0 {
		return errors.New("offline IM requires the built-in IM plugin")
	}
	return nil
}

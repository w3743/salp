package node

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/routing"
)

func (d *Node) configureOffline(bundle *builtinBundle, role routing.NodeRole) error {
	if d.cfg.ServeOfflineMailbox {
		mux := d.activeMux()
		if mux == nil || role != routing.RoleEdgeRelay {
			return errors.New("offline mailbox service requires an admitted edge relay")
		}
		store, err := mailbox.OpenSlotStore(filepath.Join(d.cfg.DataDir, "blind-mail"))
		if err != nil {
			return err
		}
		if err = mailbox.RegisterSlotRPC(mux, store); err != nil {
			return err
		}
	}
	return d.configureOfflineIM(bundle)
}

func (d *Node) startOfflineLoop(ctx context.Context) {
	if d.pollOffline == nil {
		return
	}
	go func() {
		timer := time.NewTimer(jitteredSync(5 * time.Second))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				attempt, cancel := context.WithTimeout(ctx, 25*time.Second)
				_, _ = d.pollOffline(attempt)
				cancel()
				timer.Reset(jitteredSync(60 * time.Second))
			}
		}
	}()
}

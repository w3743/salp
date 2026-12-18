package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/updater"
)

func (d *Node) startUpdateCheck(ctx context.Context) {
	if d.startupUpdater == nil {
		return
	}
	version, localSeq := d.cfg.RunningVersion, d.cfg.CoreSequence
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		result, err := d.startupUpdater.StartupStage(ctx, version, localSeq)
		if err != nil && ctx.Err() == nil {
			log.Printf("salp startup update: %v", err)
		}
		if result != nil {
			log.Printf("salp startup update: verified %s staged at %s", result.CoreVersion, result.StagedPath)
		}
	}()
}

func configureStartupUpdater(cfg Config, mirrors []string, chunks *updater.ChunkStore) *updater.FallbackClient {
	if cfg.DisableStartupUpdate || len(cfg.UpdateRootPublicKeys) < 3 {
		return nil
	}
	trust := identity.NewTrustStore()
	for _, encoded := range cfg.UpdateRootPublicKeys {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			log.Print("salp startup update disabled: invalid release root public key")
			return nil
		}
		_ = trust.AddRoot(ed25519.PublicKey(raw))
	}
	if len(trust.Roots()) < 3 {
		return nil
	}
	return &updater.FallbackClient{Trust: trust, Mirrors: mirrors, ChunkStore: chunks, StageDir: filepath.Join(cfg.DataDir, "update-stage")}
}

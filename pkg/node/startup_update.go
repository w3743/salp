package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/updater"
)

// UpdateStatus exposes startup update check, staged artifact, and rollback state.
type UpdateStatus struct {
	Enabled        bool   `json:"enabled"`
	CurrentVersion string `json:"current_version"`
	CoreSequence   uint64 `json:"core_sequence"`
	Checking       bool   `json:"checking"`
	StagedVersion  string `json:"staged_version,omitempty"`
	StagedSequence uint64 `json:"staged_sequence,omitempty"`
	StagedPath     string `json:"staged_path,omitempty"`
	MirrorUsed     string `json:"mirror_used,omitempty"`
	AppliedVersion string `json:"applied_version,omitempty"`
	BackupPath     string `json:"backup_path,omitempty"`
	NeedsRestart   bool   `json:"needs_restart"`
	LastCheckedAt  int64  `json:"last_checked_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

func (d *Node) updateStageDir() string {
	return filepath.Join(d.cfg.DataDir, "update-stage")
}

func (d *Node) currentExecutable() (string, error) {
	fn := d.executablePath
	if fn == nil {
		fn = os.Executable
	}
	return fn()
}

func (d *Node) initUpdateStatus() {
	st := UpdateStatus{
		Enabled:        d.startupUpdater != nil,
		CurrentVersion: d.cfg.RunningVersion,
		CoreSequence:   d.cfg.CoreSequence,
	}
	if staged, err := updater.LoadStagedUpdate(d.updateStageDir()); err == nil && staged != nil {
		st.StagedVersion = staged.CoreVersion
		st.StagedSequence = staged.Sequence
		st.StagedPath = staged.StagedPath
		st.MirrorUsed = staged.MirrorUsed
	}
	if exe, err := d.currentExecutable(); err == nil && exe != "" {
		updater.CleanupFailedUpdateArtifact(exe)
		st.BackupPath = updater.BackupExecutablePath(exe)
	}
	d.updateMu.Lock()
	d.updateStatus = st
	d.updateMu.Unlock()
}

func (d *Node) updateStatusSnapshot() UpdateStatus {
	d.updateMu.Lock()
	defer d.updateMu.Unlock()
	return d.updateStatus
}

func (d *Node) checkAndStageUpdate(ctx context.Context) (UpdateStatus, error) {
	if d.startupUpdater == nil {
		return d.updateStatusSnapshot(), errors.New("startup updater not enabled")
	}
	d.updateMu.Lock()
	if d.updateStatus.Checking {
		snap := d.updateStatus
		d.updateMu.Unlock()
		return snap, nil
	}
	d.updateStatus.Checking = true
	d.updateMu.Unlock()

	version, localSeq := d.cfg.RunningVersion, d.cfg.CoreSequence
	result, err := d.startupUpdater.StartupStage(ctx, version, localSeq)

	d.updateMu.Lock()
	d.updateStatus.Checking = false
	d.updateStatus.LastCheckedAt = time.Now().Unix()
	if err != nil {
		if ctx.Err() == nil {
			d.updateStatus.LastError = err.Error()
		}
	} else {
		d.updateStatus.LastError = ""
	}
	if result != nil {
		d.updateStatus.StagedVersion = result.CoreVersion
		d.updateStatus.StagedSequence = result.Sequence
		d.updateStatus.StagedPath = result.StagedPath
		d.updateStatus.MirrorUsed = result.MirrorUsed
	}
	snap := d.updateStatus
	d.updateMu.Unlock()
	return snap, err
}

func (d *Node) applyStagedUpdate() (UpdateStatus, error) {
	exe, err := d.currentExecutable()
	if err != nil {
		return d.updateStatusSnapshot(), err
	}
	staged, err := updater.LoadStagedUpdate(d.updateStageDir())
	if err != nil {
		return d.updateStatusSnapshot(), err
	}
	if staged == nil {
		return d.updateStatusSnapshot(), errors.New("no verified update staged")
	}
	res, err := updater.ApplyStagedUpdate(exe, staged)
	if err != nil {
		d.updateMu.Lock()
		d.updateStatus.LastError = err.Error()
		snap := d.updateStatus
		d.updateMu.Unlock()
		return snap, err
	}
	d.updateMu.Lock()
	d.updateStatus.StagedVersion = ""
	d.updateStatus.StagedSequence = 0
	d.updateStatus.StagedPath = ""
	d.updateStatus.AppliedVersion = res.CoreVersion
	d.updateStatus.BackupPath = res.BackupPath
	d.updateStatus.NeedsRestart = true
	d.updateStatus.LastError = ""
	snap := d.updateStatus
	d.updateMu.Unlock()
	return snap, nil
}

func (d *Node) rollbackAppliedUpdate() (UpdateStatus, error) {
	exe, err := d.currentExecutable()
	if err != nil {
		return d.updateStatusSnapshot(), err
	}
	if _, err := updater.RollbackAppliedUpdate(exe); err != nil {
		d.updateMu.Lock()
		d.updateStatus.LastError = err.Error()
		snap := d.updateStatus
		d.updateMu.Unlock()
		return snap, err
	}
	d.updateMu.Lock()
	d.updateStatus.AppliedVersion = ""
	d.updateStatus.BackupPath = ""
	d.updateStatus.NeedsRestart = true
	d.updateStatus.LastError = ""
	snap := d.updateStatus
	d.updateMu.Unlock()
	return snap, nil
}

func (d *Node) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, d.updateStatusSnapshot())
}

func (d *Node) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	st, err := d.checkAndStageUpdate(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, st)
}

func (d *Node) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := d.applyStagedUpdate()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, st)
}

func (d *Node) handleUpdateRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := d.rollbackAppliedUpdate()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, st)
}

func (d *Node) cleanupPreviousExecutableBackup() {
	exe, err := d.currentExecutable()
	if err != nil || exe == "" {
		return
	}
	removed := updater.CleanupBackupExecutable(exe)
	stillExists := updater.BackupExecutablePath(exe) != ""
	if removed || !stillExists {
		d.updateMu.Lock()
		if !d.updateStatus.NeedsRestart {
			d.updateStatus.BackupPath = ""
		}
		d.updateMu.Unlock()
	}
}

func (d *Node) startUpdateCheck(ctx context.Context) {
	if d.startupUpdater == nil {
		return
	}
	go func() {
		autoApply := d.cfg.AutoApplyUpdate && !d.cfg.DisableAutoApplyUpdate
		if autoApply {
			if snap := d.updateStatusSnapshot(); snap.StagedPath != "" {
				if applied, err := d.applyStagedUpdate(); err != nil {
					log.Printf("salp startup update: auto-apply pre-staged failed: %v", err)
				} else {
					log.Printf("salp startup update: auto-applied %s (active on next launch)", applied.AppliedVersion)
				}
			}
		}
		checkCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
		defer cancel()
		st, err := d.checkAndStageUpdate(checkCtx)
		if err != nil && checkCtx.Err() == nil {
			log.Printf("salp startup update: %v", err)
		}
		if st.StagedVersion != "" && st.StagedPath != "" {
			if autoApply {
				if applied, err := d.applyStagedUpdate(); err != nil {
					log.Printf("salp startup update: verified %s staged at %s (auto-apply failed: %v)", st.StagedVersion, st.StagedPath, err)
				} else {
					log.Printf("salp startup update: auto-applied %s (active on next launch)", applied.AppliedVersion)
				}
			} else {
				log.Printf("salp startup update: verified %s staged at %s", st.StagedVersion, st.StagedPath)
			}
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

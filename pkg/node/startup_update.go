package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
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

// cachedChunkCount reports ChunkStore resume progress: chunks already stored
// for the pending artifact. Zero when no store is configured.
func (d *Node) cachedChunkCount() int {
	if d.startupUpdater == nil || d.startupUpdater.ChunkStore == nil {
		return 0
	}
	return d.startupUpdater.ChunkStore.Count()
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
		switch {
		case ctx.Err() == nil:
			d.updateStatus.LastError = err.Error()
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			// A budget timeout is operator-visible state: record it (with
			// resume progress) so "check timed out" is distinguishable from
			// "no update"; plain shutdown cancellation stays quiet.
			msg := fmt.Sprintf("startup update check timed out: %v", err)
			if n := d.cachedChunkCount(); n > 0 {
				msg += fmt.Sprintf(" (%d chunks cached for resume)", n)
			}
			d.updateStatus.LastError = msg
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
	d.updateStatus.MirrorUsed = ""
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
	d.updateStatus.MirrorUsed = ""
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
	if d.startupUpdater == nil {
		http.Error(w, "startup updater not enabled", http.StatusBadGateway)
		return
	}
	// Run the check/download detached from the HTTP request context so short UI
	// timeouts (e.g. TUI 8s action timeout) cannot cancel chunk downloads mid-flight
	// and silently leave LastError empty.
	d.updateMu.Lock()
	alreadyChecking := d.updateStatus.Checking
	snap := d.updateStatus
	d.updateMu.Unlock()
	if alreadyChecking {
		writeJSON(w, snap)
		return
	}
	done := make(chan struct {
		st  UpdateStatus
		err error
	}, 1)
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()
		st, err := d.checkAndStageUpdate(bgCtx)
		done <- struct {
			st  UpdateStatus
			err error
		}{st: st, err: err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			http.Error(w, res.err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, res.st)
	case <-r.Context().Done():
		// Client stopped waiting; report the in-progress status snapshot honestly.
		writeJSON(w, d.updateStatusSnapshot())
	case <-time.After(120 * time.Second):
		writeJSON(w, d.updateStatusSnapshot())
	}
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

func (d *Node) handleUpdateRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.updateMu.Lock()
	stop := d.stopFn
	d.updateMu.Unlock()
	if stop == nil {
		http.Error(w, "node restart handler unavailable", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "restarting": true})
	go func() {
		time.Sleep(150 * time.Millisecond)
		d.applyPendingUpdateOnExit()
		stop()
	}()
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

func (d *Node) applyPendingUpdateOnExit() {
	if !d.cfg.AutoApplyUpdate || d.cfg.DisableAutoApplyUpdate {
		return
	}
	snap := d.updateStatusSnapshot()
	if snap.StagedPath == "" || snap.NeedsRestart {
		return
	}
	applied, err := d.applyStagedUpdate()
	if err != nil {
		log.Printf("salp startup update: auto-apply on exit failed: %v", err)
		return
	}
	log.Printf("salp startup update: auto-applied %s on exit", applied.AppliedVersion)
}

func (d *Node) startUpdateCheck(ctx context.Context) {
	if d.startupUpdater == nil {
		return
	}
	go func() {
		// Contain internal panics the way every other background goroutine
		// here does (recoverNodePanic convention): the #186 CI flake was a
		// rare Go 1.26.0 regexp one-pass index panic inside the startup
		// update path, and without this defer it killed the whole process.
		defer recoverNodePanic("startup-update-check")
		autoApply := d.cfg.AutoApplyUpdate && !d.cfg.DisableAutoApplyUpdate
		checkCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
		defer cancel()
		st, err := d.checkAndStageUpdate(checkCtx)
		if err != nil {
			if checkCtx.Err() == nil {
				log.Printf("salp startup update: %v", err)
			} else if errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
				log.Printf("salp startup update: %s", st.LastError)
			}
		}
		if st.StagedVersion != "" && st.StagedPath != "" {
			if autoApply {
				log.Printf("salp startup update: verified %s staged at %s (will auto-apply on exit)", st.StagedVersion, st.StagedPath)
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

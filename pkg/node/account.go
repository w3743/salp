package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/sealer"
)

const (
	accountCertLabel       = "identity/device-cert-v1"
	accountCertFile        = "device-cert.sealed"
	accountRevokeLabel     = "identity/device-revocations-v1"
	accountRevokeFile      = "device-revocations.sealed"
	accountStateLabel      = "identity/account-state-v1"
	accountStateFile       = "account-state.sealed"
	defaultDeviceCertValid = 365 * 24 * time.Hour
)

type persistedAccountState struct {
	// NextSeq is the live counter of the currently loaded account root,
	// kept for backward compatibility and as the legacy fallback for
	// pre-M8 state files.
	NextSeq uint64 `json:"next_seq"`
	// NextSeqByRoot persists the seq counter per account root
	// (SALP-M8 item 4): the counter is an attribute of the account, not of
	// the device slot, so switching roots on one device neither leaks nor
	// loses counters. Seq is an account-root-scoped event counter;
	// cross-device ordering is resolved by the per-PeerID monotonic merge
	// in mergeRemoteRevocations, never by seq equality across devices.
	NextSeqByRoot map[string]uint64 `json:"next_seq_by_root,omitempty"`
	// RevocationsSynced marks that revocation records arrived over gossip
	// (SALP #115 follow-up); status reporting must not claim network-wide
	// revocation while this is false.
	RevocationsSynced bool `json:"revocations_synced,omitempty"`
	// RevokedSeqByPeer persists the per-PeerID maximum revocation sequence
	// ever committed on this device (SALP §4 W3): the sealed baseline that
	// keeps a restored-older revocation file from silently un-revoking a
	// peer. It mirrors the private CRL sealed-sequence pattern (SALP-L6,
	// private_crl.go): the sealed anchor wins over the durable file, and
	// allow_account_revocation_reset confirms an intentional reset.
	RevokedSeqByPeer map[string]uint64 `json:"revoked_seq_by_peer,omitempty"`
}

// accountStore manages the optional root human AccountIdentity, this device's
// signed DeviceCert, and any signed DeviceRevocations issued by this node.
type accountStore struct {
	mu          sync.RWMutex
	dir         string
	seal        sealer.Sealer
	ident       *identity.NodeIdentity
	account     *identity.AccountIdentity
	deviceCert  *identity.DeviceCert
	revocations []identity.DeviceRevocation
	// revocationsSynced is true once any revocation record has been merged
	// from gossip or saved; status reporting keys off it.
	revocationsSynced bool
	// revokedSeqByPeer holds the sealed per-PeerID revocation baseline
	// (SALP §4 W3); a peer present here stays revoked even if its signed
	// record was lost by a partial restore.
	revokedSeqByPeer map[string]uint64
	nextSeq          uint64
	// seqByRoot holds the persisted per-account-root seq counters
	// (SALP-M8 item 4); nextSeq is the live counter of s.account.
	seqByRoot map[string]uint64
}

func openAccountStore(ctx context.Context, dataDir string, seal sealer.Sealer, ident *identity.NodeIdentity, allowRevocationReset bool) *accountStore {
	s := &accountStore{
		dir:     filepath.Join(dataDir, "account"),
		seal:    seal,
		ident:   ident,
		nextSeq: 1,
	}
	if seal == nil || dataDir == "" {
		return s
	}
	if acc, err := identity.LoadSealedAccount(ctx, seal, s.dir); err == nil {
		s.account = acc
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, accountCertFile)); err == nil {
		if plain, err := seal.Unseal(ctx, accountCertLabel, raw); err == nil {
			var cert identity.DeviceCert
			if json.Unmarshal(plain, &cert) == nil && identity.VerifyDeviceCert(&cert, nil, time.Now()) == nil {
				if ident == nil || cert.PeerID == ident.PeerID {
					s.deviceCert = &cert
				}
			}
			clear(plain)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, accountRevokeFile)); err == nil {
		if plain, err := seal.Unseal(ctx, accountRevokeLabel, raw); err == nil {
			var revs []identity.DeviceRevocation
			if json.Unmarshal(plain, &revs) == nil {
				s.revocations = revs
				// Disk files written by older binaries can carry duplicate
				// records for one PeerID; sanitize on load.
				s.dedupRevocationsLocked()
			}
			clear(plain)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, accountStateFile)); err == nil {
		if plain, err := seal.Unseal(ctx, accountStateLabel, raw); err == nil {
			var st persistedAccountState
			if json.Unmarshal(plain, &st) == nil {
				s.nextSeq = st.NextSeq
				s.revocationsSynced = st.RevocationsSynced
				if len(st.NextSeqByRoot) > 0 {
					s.seqByRoot = make(map[string]uint64, len(st.NextSeqByRoot))
					for k, v := range st.NextSeqByRoot {
						s.seqByRoot[k] = v
					}
				}
				if len(st.RevokedSeqByPeer) > 0 {
					s.revokedSeqByPeer = make(map[string]uint64, len(st.RevokedSeqByPeer))
					for k, v := range st.RevokedSeqByPeer {
						s.revokedSeqByPeer[k] = v
					}
				}
				// SALP-M8 item 4: the per-root entry of the loaded
				// account wins over the legacy flat counter.
				if s.account != nil && s.account.AccountID != "" {
					if v, ok := s.seqByRoot[s.account.AccountID]; ok && v > 0 {
						s.nextSeq = v
					}
				}
			}
			clear(plain)
		}
	}
	// SALP §4 W3: reconcile the sealed revocation baseline against the
	// record file loaded above (construction-time, no lock held — the same
	// convention as dedupRevocationsLocked on load).
	s.reconcileRevocationBaselineLocked(allowRevocationReset)
	return s
}

// reconcileRevocationBaselineLocked applies the sealed per-PeerID revocation
// baseline (SALP §4 W3) to the records loaded from disk. A record file that
// lost a peer or carries a lower sequence than the baseline was restored
// from an older backup: the baseline wins and the peer stays revoked as a
// tombstone even though its signed record is gone. An explicit
// allow-account-revocation-reset makes the file authoritative again and
// re-baselines to it, mirroring the private CRL reset semantics (SALP-L6:
// the confirmed sequence becomes durable instead of flip-flopping). A full
// old-directory restore carries no external anchor in either scope and
// remains a documented limitation.
func (s *accountStore) reconcileRevocationBaselineLocked(allowReset bool) {
	if len(s.revokedSeqByPeer) == 0 {
		return
	}
	fileMax := make(map[string]uint64, len(s.revocations))
	for _, rec := range s.revocations {
		if rec.Seq > fileMax[rec.PeerID] {
			fileMax[rec.PeerID] = rec.Seq
		}
	}
	regressed := 0
	for peerID, baseSeq := range s.revokedSeqByPeer {
		if fileMax[peerID] < baseSeq {
			regressed++
		}
	}
	if regressed == 0 {
		return
	}
	if allowReset {
		s.revokedSeqByPeer = fileMax
		log.Printf("SALPDEBUG account rev baseline reset to file (allow_account_revocation_reset); tombstones cleared=%d", regressed)
		if err := s.saveStateLocked(context.Background()); err != nil {
			log.Printf("SALPDEBUG account rev baseline reset persist err=%v", err)
		}
		return
	}
	log.Printf("SALPDEBUG account rev baseline wins over restored file; %d peer(s) remain revoked via tombstone; set allow_account_revocation_reset to confirm a reset", regressed)
}

// setAccountLocked installs a new account root and switches the live seq
// counter to that root's persisted space (SALP-M8 item 4). A root never
// seen on this device starts at 1; a root used here before resumes its own
// counter instead of inheriting the previous root's.
func (s *accountStore) setAccountLocked(acc *identity.AccountIdentity) {
	s.account = acc
	if v, ok := s.seqByRoot[acc.AccountID]; ok && v > 0 {
		s.nextSeq = v
		return
	}
	s.nextSeq = 1
}

func (s *accountStore) saveStateLocked(ctx context.Context) error {
	// SALP-M8 item 4: keep the per-root map in step with the live counter
	// on every save. The previous root's entry stays untouched, so
	// switching roots resumes its own seq space.
	if s.account != nil && s.account.AccountID != "" && s.nextSeq > 0 {
		if s.seqByRoot == nil {
			s.seqByRoot = make(map[string]uint64)
		}
		s.seqByRoot[s.account.AccountID] = s.nextSeq
	}
	if s.seal == nil {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedAccountState{NextSeq: s.nextSeq, RevocationsSynced: s.revocationsSynced, NextSeqByRoot: s.seqByRoot, RevokedSeqByPeer: s.revokedSeqByPeer})
	if err != nil {
		return err
	}
	defer clear(raw)
	return sealer.AtomicWriteSealedFile(ctx, s.seal, filepath.Join(s.dir, accountStateFile), accountStateLabel, raw, 0o600)
}

func (s *accountStore) saveCertLocked(ctx context.Context, cert *identity.DeviceCert) error {
	if s.seal == nil {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(cert)
	if err != nil {
		return err
	}
	defer clear(raw)
	return sealer.AtomicWriteSealedFile(ctx, s.seal, filepath.Join(s.dir, accountCertFile), accountCertLabel, raw, 0o600)
}

// isRevokedDeviceLocked reports whether the account revoked this device peer
// id (SALP-M8 read side: the sealed revocation list must gate reads, not just
// be written by the revoke endpoint).
// dedupRevocationsLocked enforces at most one revocation record per PeerID,
// keeping the newest sequence, in first-appearance order. Callers hold s.mu.
func (s *accountStore) dedupRevocationsLocked() {
	if len(s.revocations) < 2 {
		return
	}
	keep := make(map[string]int, len(s.revocations))
	for i := range s.revocations {
		id := s.revocations[i].PeerID
		if j, ok := keep[id]; !ok || s.revocations[i].Seq > s.revocations[j].Seq {
			keep[id] = i
		}
	}
	out := make([]identity.DeviceRevocation, 0, len(keep))
	for i := range s.revocations {
		if keep[s.revocations[i].PeerID] == i {
			out = append(out, s.revocations[i])
		}
	}
	s.revocations = out
}

// mergeRemoteRevocations merges propagated revocations: each record is
// verified against the local account root key, deduplicated by (PeerID, Seq)
// and monotonic per PeerID. It returns the number applied and reports
// whether the node has now seen propagated revocations.
func (s *accountStore) mergeRemoteRevocations(recs []identity.DeviceRevocation) int {
	if s == nil || len(recs) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Sanitize before merging so duplicates loaded from disk cannot survive.
	s.dedupRevocationsLocked()
	// Verification anchor (SALP §4 W2): the locally loaded account root, or
	// — for a device bound without the root — the account key embedded in
	// this device's own signed DeviceCert. VerifyDeviceCert already bound
	// AccountID to AccountPubKey and checked the cert signature under that
	// key at load/bind time, so a revocation record signed under it is
	// exactly as trustworthy as the cert this device already trusts. The
	// root path is unchanged; the rootless path lets a revoked device learn
	// its own revocation over gossip instead of re-binding blind.
	var anchorID string
	var anchorKey string
	switch {
	case s.account != nil && s.account.PublicKey != "":
		anchorID = s.account.AccountID
		anchorKey = s.account.PublicKey
	case s.deviceCert != nil:
		anchorID = s.deviceCert.AccountID
		anchorKey = s.deviceCert.AccountPubKey
	default:
		log.Printf("SALPDEBUG merge rev: no anchor (no account, no device cert)")
		return 0
	}
	rootRaw, err := base64.RawURLEncoding.DecodeString(anchorKey)
	if err != nil || len(rootRaw) != ed25519.PublicKeySize {
		return 0
	}
	rootPub := ed25519.PublicKey(rootRaw)
	applied := 0
	for i := range recs {
		rec := recs[i]
		if rec.AccountID != anchorID {
			log.Printf("SALPDEBUG merge rev skip account peer=%s", rec.PeerID)
			continue
		}
		if err := identity.VerifyDeviceRevocation(&rec, rootPub); err != nil {
			log.Printf("SALPDEBUG merge rev verify peer=%s err=%v", rec.PeerID, err)
			continue
		}
		dup := false
		existing := -1
		replaced := false
		for j := range s.revocations {
			if s.revocations[j].PeerID != rec.PeerID {
				continue
			}
			existing = j
			if s.revocations[j].Seq == rec.Seq {
				dup = true
				break
			}
			if rec.Seq > s.revocations[j].Seq {
				s.revocations[j] = rec
				replaced = true
			}
		}
		if dup {
			continue
		}
		if existing >= 0 && !replaced {
			// Monotonic per PeerID: an older seq for a known peer is ignored.
			continue
		}
		if existing < 0 {
			s.revocations = append(s.revocations, rec)
		}
		applied++
	}
	if applied > 0 {
		s.revocationsSynced = true
		if err := s.saveRevocationsLocked(context.Background()); err != nil {
			log.Printf("SALPDEBUG merge rev persist revocations err=%v", err)
		}
		if err := s.saveStateLocked(context.Background()); err != nil {
			log.Printf("SALPDEBUG merge rev persist state err=%v", err)
		}
	}
	return applied
}

func (s *accountStore) isRevokedDeviceLocked(devicePeerID string) bool {
	for i := range s.revocations {
		if s.revocations[i].PeerID == devicePeerID {
			return true
		}
	}
	// The sealed baseline keeps a peer revoked after a partial restore lost
	// its signed record (SALP §4 W3).
	return s.revokedSeqByPeer[devicePeerID] > 0
}

// tombstoneCountLocked counts peers held revoked by the sealed baseline but
// absent from the current record list (SALP §4 W3).
func (s *accountStore) tombstoneCountLocked() int {
	if len(s.revokedSeqByPeer) == 0 {
		return 0
	}
	present := make(map[string]bool, len(s.revocations))
	for i := range s.revocations {
		present[s.revocations[i].PeerID] = true
	}
	n := 0
	for peerID := range s.revokedSeqByPeer {
		if !present[peerID] {
			n++
		}
	}
	return n
}

func (s *accountStore) saveRevocationsLocked(ctx context.Context) error {
	if s.seal == nil {
		return nil
	}
	// Keep the sealed per-PeerID baseline in step (SALP §4 W3): the maximum
	// sequence ever committed per peer never shrinks, so a restored-older
	// record file cannot silently un-revoke a peer on the next open.
	if len(s.revocations) > 0 {
		if s.revokedSeqByPeer == nil {
			s.revokedSeqByPeer = make(map[string]uint64, len(s.revocations))
		}
		for _, rec := range s.revocations {
			if rec.Seq > s.revokedSeqByPeer[rec.PeerID] {
				s.revokedSeqByPeer[rec.PeerID] = rec.Seq
			}
		}
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(s.revocations)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := sealer.AtomicWriteSealedFile(ctx, s.seal, filepath.Join(s.dir, accountRevokeFile), accountRevokeLabel, raw, 0o600); err != nil {
		return err
	}
	return s.saveStateLocked(ctx)
}

// statusSummary returns safe, non-secret account status metadata for APIs.
func (s *accountStore) statusSummary() map[string]any {
	if s == nil {
		return map[string]any{"has_account": false, "bound": false}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]any{
		"has_account": s.account != nil,
		"bound":       s.deviceCert != nil,
		"next_seq":    s.nextSeq,
	}
	if s.ident != nil {
		out["device_peer_id"] = s.ident.PeerID
		if pub, err := s.ident.PublicKey(); err == nil {
			out["device_pubkey"] = base64.RawURLEncoding.EncodeToString(pub)
		}
	}
	if s.account != nil {
		out["account_id"] = s.account.AccountID
		out["account_pubkey"] = s.account.PublicKey
		out["display_name"] = s.account.DisplayName
	}
	if s.deviceCert != nil {
		if _, ok := out["account_id"]; !ok {
			out["account_id"] = s.deviceCert.AccountID
		}
		out["device_name"] = s.deviceCert.DeviceName
		out["device_cert"] = s.deviceCert
		out["cert_expires_at"] = s.deviceCert.ExpiresAt
	}
	if len(s.revocations) > 0 {
		out["revocations"] = append([]identity.DeviceRevocation(nil), s.revocations...)
		out["revocations_synced"] = s.revocationsSynced
	}
	if n := s.tombstoneCountLocked(); n > 0 {
		// Peers the sealed baseline keeps revoked after a partial restore
		// lost their signed records (SALP §4 W3).
		out["revocation_tombstones"] = n
	}
	return out
}

func (s *accountStore) identityHint() (accountID, deviceName string, cert *identity.DeviceCert) {
	if s == nil {
		return "", "", nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	// SALP-L7: statusSummary and identityHint agree on account priority.
	if s.account != nil {
		if s.deviceCert != nil {
			c := *s.deviceCert
			return s.account.AccountID, c.DeviceName, &c
		}
		return s.account.AccountID, "", nil
	}
	if s.deviceCert != nil {
		c := *s.deviceCert
		return c.AccountID, c.DeviceName, &c
	}
	return "", "", nil
}

func (d *Node) handleAccountStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, d.account.statusSummary())
}

func (d *Node) handleAccountCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DisplayName string `json:"display_name"`
		DeviceName  string `json:"device_name"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	d.account.mu.Lock()
	defer d.account.mu.Unlock()
	if d.account.account != nil {
		http.Error(w, "account already exists on this device", http.StatusConflict)
		return
	}
	acc, err := identity.GenerateAccount(req.DisplayName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	code, err := acc.RecoveryCode()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := acc.SaveSealed(r.Context(), d.account.seal, d.account.dir); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d.account.setAccountLocked(acc)
	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName, _ = os.Hostname()
	}
	if d.account.ident != nil {
		if pub, err := d.account.ident.PublicKey(); err == nil {
			if cert, err := acc.IssueDeviceCert(pub, devName, d.account.nextSeq, defaultDeviceCertValid); err == nil {
				// F9 (REPORT-4): persist the intent (advanced counter) before
				// the result (cert file), so a crash in between leaves a seq
				// gap instead of a seq reuse on the next boot.
				d.account.nextSeq++
				_ = d.account.saveStateLocked(r.Context())
				if err := d.account.saveCertLocked(r.Context(), cert); err == nil {
					d.account.deviceCert = cert
				}
			}
		}
	}
	_ = d.account.saveStateLocked(r.Context())
	d.refreshPublicRosterCert(d.account.deviceCert)
	writeJSON(w, map[string]any{
		"ok":            true,
		"account_id":    acc.AccountID,
		"display_name":  acc.DisplayName,
		"recovery_code": code,
		"device_name":   devName,
	})
}

func (d *Node) handleAccountRecover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		RecoveryCode string `json:"recovery_code"`
		DisplayName  string `json:"display_name"`
		DeviceName   string `json:"device_name"`
		// Replace allows an explicit overwrite when an account is loaded.
		Replace bool `json:"replace"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	acc, err := identity.RecoverAccountFromCode(req.RecoveryCode, req.DisplayName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.account.mu.Lock()
	defer d.account.mu.Unlock()
	// SALP-L7: recovery must not silently replace a loaded account.
	if d.account.account != nil && !req.Replace {
		http.Error(w, errors.New("account already present; retry with replace true").Error(), http.StatusConflict)
		return
	}
	if err := acc.SaveSealed(r.Context(), d.account.seal, d.account.dir); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d.account.setAccountLocked(acc)
	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName, _ = os.Hostname()
	}
	if d.account.ident != nil {
		if pub, err := d.account.ident.PublicKey(); err == nil {
			if cert, err := acc.IssueDeviceCert(pub, devName, d.account.nextSeq, defaultDeviceCertValid); err == nil {
				// F9 (REPORT-4): persist the intent (advanced counter) before
				// the result (cert file), so a crash in between leaves a seq
				// gap instead of a seq reuse on the next boot.
				d.account.nextSeq++
				_ = d.account.saveStateLocked(r.Context())
				if err := d.account.saveCertLocked(r.Context(), cert); err == nil {
					d.account.deviceCert = cert
				}
			}
		}
	}
	_ = d.account.saveStateLocked(r.Context())
	d.refreshPublicRosterCert(d.account.deviceCert)
	writeJSON(w, map[string]any{
		"ok":           true,
		"account_id":   acc.AccountID,
		"display_name": acc.DisplayName,
		"device_name":  devName,
	})
}

func (d *Node) handleAccountDeviceIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DevicePubKey string `json:"device_pubkey"`
		DeviceName   string `json:"device_name"`
		ValidDays    int    `json:"valid_days"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	pubRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.DevicePubKey))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		http.Error(w, "invalid device_pubkey", http.StatusBadRequest)
		return
	}
	validFor := defaultDeviceCertValid
	if req.ValidDays > 0 && req.ValidDays <= 3650 {
		validFor = time.Duration(req.ValidDays) * 24 * time.Hour
	}
	d.account.mu.Lock()
	defer d.account.mu.Unlock()
	if d.account.account == nil {
		http.Error(w, "no root account loaded on this device", http.StatusConflict)
		return
	}
	seq := d.account.nextSeq
	if seq == 0 {
		seq = 1
	}
	// F9 (REPORT-4): persist the intent (advanced counter) before the result
	// leaves via the response, so a crash cannot reuse the seq. An
	// IssueDeviceCert failure after the flush consumes the seq as a gap
	// (never a reuse); its failure modes are pre-validated (pubkey size,
	// seq >= 1, clamped validity).
	d.account.nextSeq = seq + 1
	_ = d.account.saveStateLocked(r.Context())
	cert, err := d.account.account.IssueDeviceCert(ed25519.PublicKey(pubRaw), req.DeviceName, seq, validFor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "cert": cert})
}

func (d *Node) handleAccountDeviceBind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cert identity.DeviceCert
	if err := onboardingJSON(w, r, &cert); err != nil {
		http.Error(w, "invalid device cert json", http.StatusBadRequest)
		return
	}
	if err := identity.VerifyDeviceCert(&cert, nil, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if d.account.ident == nil || cert.PeerID != d.account.ident.PeerID {
		http.Error(w, errors.New("device cert does not match this device peer id").Error(), http.StatusBadRequest)
		return
	}
	// SALP-L7: cross-check the cert account against a loaded local account.
	if d.account.account != nil && cert.AccountID != "" && cert.AccountID != d.account.account.AccountID {
		http.Error(w, errors.New("device cert account does not match local account").Error(), http.StatusConflict)
		return
	}
	d.account.mu.Lock()
	defer d.account.mu.Unlock()
	if d.account.isRevokedDeviceLocked(cert.PeerID) {
		http.Error(w, errors.New("device has been revoked; rebind rejected").Error(), http.StatusConflict)
		return
	}
	if err := d.account.saveCertLocked(r.Context(), &cert); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d.account.deviceCert = &cert
	d.refreshPublicRosterCert(&cert)
	writeJSON(w, map[string]any{
		"ok":          true,
		"account_id":  cert.AccountID,
		"device_name": cert.DeviceName,
		"peer_id":     cert.PeerID,
	})
}

func (d *Node) handleAccountDeviceRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID string `json:"peer_id"`
		Reason string `json:"reason"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	d.account.mu.Lock()
	defer d.account.mu.Unlock()
	if d.account.account == nil {
		http.Error(w, "no root account loaded on this device", http.StatusConflict)
		return
	}
	seq := d.account.nextSeq
	if seq == 0 {
		seq = 1
	}
	rev, err := d.account.account.RevokeDevice(req.PeerID, seq, req.Reason)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.account.revocations = append(d.account.revocations, *rev)
	d.account.nextSeq = seq + 1
	d.account.dedupRevocationsLocked()
	// F9 (REPORT-4): intent (counter) first, result (revocation file) second
	// — a crash in between loses the record (visible, retryable with a fresh
	// seq) instead of reusing its seq for the next revocation.
	_ = d.account.saveStateLocked(r.Context())
	_ = d.account.saveRevocationsLocked(r.Context())
	writeJSON(w, map[string]any{"ok": true, "revocation": rev})
}

func (d *Node) refreshPublicRosterCert(cert *identity.DeviceCert) {
	d.privateMu.Lock()
	r := d.publicRoster
	d.privateMu.Unlock()
	if r == nil {
		return
	}
	c := cert
	if c != nil {
		cc := *c
		c = &cc
	}
	// Off the caller's lock path: create/recover/rebind hold account.mu across
	// this call while the roster gossip callbacks take account.mu again under
	// roster.mu — setting the cert synchronously deadlocked that cycle on
	// Linux runners (create → roster.mu; gossip → account.mu).
	go func() {
		r.setSelfCert(c)
	}()
}

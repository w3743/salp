package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	NextSeq uint64 `json:"next_seq"`
	// RevocationsSynced marks that revocation records arrived over gossip
	// (SALP #115 follow-up); status reporting must not claim network-wide
	// revocation while this is false.
	RevocationsSynced bool `json:"revocations_synced,omitempty"`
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
	nextSeq           uint64
}

func openAccountStore(ctx context.Context, dataDir string, seal sealer.Sealer, ident *identity.NodeIdentity) *accountStore {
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
			}
			clear(plain)
		}
	}
	return s
}

func (s *accountStore) saveStateLocked(ctx context.Context) error {
	if s.seal == nil {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedAccountState{NextSeq: s.nextSeq, RevocationsSynced: s.revocationsSynced})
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
// mergeRemoteRevocations applies account-root-signed revocation records
// received over gossip (SALP #115 follow-up): only records for the local
// account, verified against the local account root key, deduplicated by
// (PeerID, Seq) and monotonic per PeerID. Returns the number applied and
// whether the node has now seen propagated revocations.
func (s *accountStore) mergeRemoteRevocations(recs []identity.DeviceRevocation) int {
	if s == nil || len(recs) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.account == nil || s.account.PublicKey == "" {
		log.Printf("SALPDEBUG merge rev: no account loaded")
		return 0
	}
	rootRaw, err := base64.RawURLEncoding.DecodeString(s.account.PublicKey)
	if err != nil || len(rootRaw) != ed25519.PublicKeySize {
		return 0
	}
	rootPub := ed25519.PublicKey(rootRaw)
	applied := 0
	for i := range recs {
		rec := recs[i]
		if rec.AccountID != s.account.AccountID {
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
		log.Printf("SALPDEBUG merge rev applied=%d storeLen=%d synced=%v", applied, len(s.revocations), s.revocationsSynced)
	} else {
		tag := func(id string) string {
			if len(id) > 8 {
				id = id[:8]
			}
			return id
		}
		storeDesc := make([]string, 0, len(s.revocations))
		for _, r := range s.revocations {
			storeDesc = append(storeDesc, tag(r.PeerID)+"/"+fmt.Sprint(r.Seq))
		}
		recDesc := make([]string, 0, len(recs))
		for _, r := range recs {
			recDesc = append(recDesc, tag(r.PeerID)+"/"+fmt.Sprint(r.Seq))
		}
		log.Printf("SALPDEBUG merge rev applied=0 store=[%s] recs=[%s]", strings.Join(storeDesc, ","), strings.Join(recDesc, ","))
	}
	return applied
}

func (s *accountStore) isRevokedDeviceLocked(devicePeerID string) bool {
	for i := range s.revocations {
		if s.revocations[i].PeerID == devicePeerID {
			return true
		}
	}
	return false
}

func (s *accountStore) saveRevocationsLocked(ctx context.Context) error {
	if s.seal == nil {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(s.revocations)
	if err != nil {
		return err
	}
	defer clear(raw)
	return sealer.AtomicWriteSealedFile(ctx, s.seal, filepath.Join(s.dir, accountRevokeFile), accountRevokeLabel, raw, 0o600)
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
	d.account.account = acc
	d.account.nextSeq = 1
	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName, _ = os.Hostname()
	}
	if d.account.ident != nil {
		if pub, err := d.account.ident.PublicKey(); err == nil {
			if cert, err := acc.IssueDeviceCert(pub, devName, d.account.nextSeq, defaultDeviceCertValid); err == nil {
				if err := d.account.saveCertLocked(r.Context(), cert); err == nil {
					d.account.deviceCert = cert
					d.account.nextSeq++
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
	d.account.account = acc
	if d.account.nextSeq == 0 {
		d.account.nextSeq = 1
	}
	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName, _ = os.Hostname()
	}
	if d.account.ident != nil {
		if pub, err := d.account.ident.PublicKey(); err == nil {
			if cert, err := acc.IssueDeviceCert(pub, devName, d.account.nextSeq, defaultDeviceCertValid); err == nil {
				if err := d.account.saveCertLocked(r.Context(), cert); err == nil {
					d.account.deviceCert = cert
					d.account.nextSeq++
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
	cert, err := d.account.account.IssueDeviceCert(ed25519.PublicKey(pubRaw), req.DeviceName, seq, validFor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.account.nextSeq = seq + 1
	_ = d.account.saveStateLocked(r.Context())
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
	_ = d.account.saveRevocationsLocked(r.Context())
	_ = d.account.saveStateLocked(r.Context())
	writeJSON(w, map[string]any{"ok": true, "revocation": rev})
}

func (d *Node) refreshPublicRosterCert(cert *identity.DeviceCert) {
	d.privateMu.Lock()
	r := d.publicRoster
	d.privateMu.Unlock()
	if r == nil {
		return
	}
	if cert != nil {
		c := *cert
		r.setSelfCert(&c)
		return
	}
	r.setSelfCert(nil)
}

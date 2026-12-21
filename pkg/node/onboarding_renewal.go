package node

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

const defaultAdmissionRenewWindow = 7 * 24 * time.Hour

// admissionExpiry returns the expiration timestamp embedded in a serialized
// AdmissionCert without bypassing full signature validation elsewhere.
func admissionExpiry(raw []byte) (time.Time, error) {
	if len(raw) == 0 {
		return time.Time{}, errors.New("onboarding: empty admission certificate")
	}
	var cert identity.AdmissionCert
	if err := json.Unmarshal(raw, &cert); err != nil {
		return time.Time{}, err
	}
	if cert.ExpiresAt <= 0 {
		return time.Time{}, errors.New("onboarding: admission certificate missing expires_at")
	}
	return time.Unix(cert.ExpiresAt, 0), nil
}

// needsAdmissionRenewal reports whether raw will expire within window from now
// (or has already expired).
func needsAdmissionRenewal(raw []byte, now time.Time, window time.Duration) (bool, error) {
	if window <= 0 {
		window = defaultAdmissionRenewWindow
	}
	exp, err := admissionExpiry(raw)
	if err != nil {
		return false, err
	}
	return exp.Sub(now) <= window, nil
}

// renewMemberAdmission issues a fresh AdmissionCert for an existing member
// using the network owner's issuer seed. Non-owners cannot renew certificates.
func renewMemberAdmission(n privateNetwork, memberSignPub string, ttl time.Duration, now time.Time) ([]byte, error) {
	if len(n.Issuer) != ed25519.SeedSize {
		return nil, errors.New("onboarding: only the network owner can renew admission certificates")
	}
	memberSignPub = strings.TrimSpace(memberSignPub)
	if memberSignPub == "" {
		return nil, errors.New("onboarding: member public key required")
	}
	if ttl <= 0 {
		return nil, errors.New("onboarding: renewal TTL must be positive")
	}
	root := ed25519.NewKeyFromSeed(n.Issuer)
	defer clear(root)
	return signedAdmission(n.ID, memberSignPub, root, ttl, now)
}

// handleNetworkCertStatus returns read-only admission certificate expiration
// and renewal-window status for the active private network.
func (d *Node) handleNetworkCertStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.privateMu.Lock()
	netProf := d.privateNet
	d.privateMu.Unlock()
	if netProf == nil {
		writeJSON(w, map[string]any{"joined": false})
		return
	}
	now := time.Now()
	exp, err := admissionExpiry(netProf.Admission)
	if err != nil {
		writeJSON(w, map[string]any{
			"joined":     true,
			"network_id": netProf.ID,
			"error":      "admission certificate unavailable",
		})
		return
	}
	need, _ := needsAdmissionRenewal(netProf.Admission, now, defaultAdmissionRenewWindow)
	remaining := int64(exp.Sub(now).Seconds())
	writeJSON(w, map[string]any{
		"joined":            true,
		"network_id":        netProf.ID,
		"is_owner":          len(netProf.Issuer) == ed25519.SeedSize,
		"expires_at":        exp.Unix(),
		"remaining_seconds": remaining,
		"needs_renewal":     need,
	})
}

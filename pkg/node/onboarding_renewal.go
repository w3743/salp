package node

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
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

// admissionRenewProtocol carries guest-originated admission certificate
// renewal requests to the network owner over the private mux (SALP §4 W1).
// Delivery mirrors the CRL sync owner channel (private_crl.go): the owner
// serves, the guest dials.
const admissionRenewProtocol = "/salp/core/admission-renew/1.0"

// admissionRenewTimeout bounds one renewal request/response exchange.
const admissionRenewTimeout = 10 * time.Second

// maxAdmissionRenewFrame caps one renewal frame; admission certs are ~600B.
const maxAdmissionRenewFrame = 64 * 1024

// memberAdmissionTTL is the validity period of member admission
// certificates: invitations and renewals alike.
const memberAdmissionTTL = 30 * 24 * time.Hour

// admissionRenewRequest carries the requester's current admission
// certificate; the owner verifies it before re-signing.
type admissionRenewRequest struct {
	Admission json.RawMessage `json:"admission"`
}

// admissionRenewResponse carries the freshly signed certificate, or the
// owner's rejection reason.
type admissionRenewResponse struct {
	Admission json.RawMessage `json:"admission,omitempty"`
	ExpiresAt int64           `json:"expires_at,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// registerAdmissionRenew installs the renewal service on the owner's mux;
// guests dial it exactly like the CRL sync channel.
func (d *Node) registerAdmissionRenew(m transport.StreamMux, n privateNetwork) error {
	return m.RegisterProtocol(admissionRenewProtocol, func(_ context.Context, s transport.Stream) error {
		return d.serveAdmissionRenew(s, n)
	})
}

// serveAdmissionRenew verifies one renewal request and answers with a
// freshly signed member certificate. The membership check: the presented
// certificate must be root-signed for this network, bind to the requesting
// stream's peer identity (the TLS handshake already verified it against the
// root and the CRL), and sit inside the renewal window — the semantics
// /api/network/cert reports (defaultAdmissionRenewWindow).
func (d *Node) serveAdmissionRenew(s transport.Stream, n privateNetwork) error {
	if s == nil {
		return errors.New("node: nil renewal stream")
	}
	_ = s.SetDeadline(time.Now().Add(admissionRenewTimeout))
	reader := bufio.NewReaderSize(io.LimitReader(s, maxAdmissionRenewFrame+1), 4096)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	if len(line) > maxAdmissionRenewFrame {
		return errors.New("admission renewal frame too large")
	}
	var req admissionRenewRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return fmt.Errorf("node: decode admission renewal request: %w", err)
	}
	resp := admissionRenewResponse{}
	fail := func(format string, args ...any) error {
		resp.Error = fmt.Sprintf(format, args...)
		raw, merr := json.Marshal(resp)
		if merr != nil {
			return merr
		}
		_, werr := s.Write(append(raw, '\n'))
		return werr
	}
	// A JSON null unmarshals into a RawMessage as the literal "null"; treat
	// it as missing.
	if len(req.Admission) == 0 || string(req.Admission) == "null" {
		return fail("incomplete renewal request")
	}
	now := time.Now()
	rootRaw, err := decode32(n.Root)
	if err != nil {
		return fail("invalid network root")
	}
	claims, err := identity.VerifyAdmissionCert(req.Admission, rootRaw[:], now)
	if err != nil {
		return fail("presented certificate invalid: %v", err)
	}
	if claims.NetworkID != n.ID {
		return fail("certificate belongs to another network")
	}
	if claims.PeerID != s.PeerID() {
		return fail("requester identity does not match the certificate subject")
	}
	if claims.ExpiresAt.Sub(now) > defaultAdmissionRenewWindow {
		return fail("certificate not in renewal window (%d seconds remaining)", int64(claims.ExpiresAt.Sub(now).Seconds()))
	}
	renewed, err := renewMemberAdmission(n, base64.RawURLEncoding.EncodeToString(claims.SubjectPubKey), memberAdmissionTTL, now)
	if err != nil {
		return fail("renewal failed: %v", err)
	}
	exp, err := admissionExpiry(renewed)
	if err != nil {
		return fail("renewed certificate unreadable: %v", err)
	}
	resp.Admission = json.RawMessage(renewed)
	resp.ExpiresAt = exp.Unix()
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = s.Write(append(raw, '\n'))
	return err
}

// requestAdmissionRenew asks the network owner to re-sign this device's
// admission certificate over the private mux. The returned certificate is
// verified by the caller before it replaces the stored admission.
func (d *Node) requestAdmissionRenew(n *privateNetwork) ([]byte, error) {
	if d.privateMux == nil {
		return nil, errors.New("no active private mux; an expired certificate needs the re-invite path")
	}
	seedPub, err := decode32(n.SeedPublic)
	if err != nil {
		return nil, err
	}
	ip, err := fabricAddr(n.FabricAddress)
	if err != nil {
		return nil, err
	}
	dest := netip.AddrPortFrom(ip, n.SeedMuxPort)
	peer := identity.PeerIDFromPublic(seedPub[:]) + "@" + dest.String()
	ctx, cancel := context.WithTimeout(context.Background(), admissionRenewTimeout)
	defer cancel()
	stream, err := d.privateMux.OpenStream(ctx, peer, admissionRenewProtocol)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(admissionRenewTimeout))
	req, err := json.Marshal(admissionRenewRequest{Admission: json.RawMessage(n.Admission)})
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(append(req, '\n')); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(io.LimitReader(stream, maxAdmissionRenewFrame+1), 4096)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	if len(line) > maxAdmissionRenewFrame {
		return nil, errors.New("admission renewal frame too large")
	}
	var resp admissionRenewResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	if len(resp.Admission) == 0 {
		return nil, errors.New("owner returned an empty renewed certificate")
	}
	return resp.Admission, nil
}

// handleNetworkRenew renews this device's admission certificate inside the
// renewal window. The owner re-signs with the member TTL (the same validity
// invitations carry); a guest reaches the owner over the private mux, the
// owner re-signs locally. The renewed certificate replaces the profile's
// admission and is sealed immediately; the running mux keeps its TLS leaf
// until the next restart — restart-with-new-credential is the acceptance
// shape (FOUNDATION_DELIVERY_PLAN §4 row 1).
func (d *Node) handleNetworkRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.privateMu.Lock()
	defer d.privateMu.Unlock()
	if d.privateNet == nil {
		http.Error(w, "no private network profile on this device", http.StatusConflict)
		return
	}
	if d.ident == nil {
		http.Error(w, "device identity unavailable", http.StatusConflict)
		return
	}
	now := time.Now()
	need, err := needsAdmissionRenewal(d.privateNet.Admission, now, defaultAdmissionRenewWindow)
	if err != nil {
		http.Error(w, "admission certificate unavailable", http.StatusConflict)
		return
	}
	if !need {
		exp, _ := admissionExpiry(d.privateNet.Admission)
		http.Error(w, fmt.Sprintf("admission certificate not in renewal window (%d seconds remaining; window %s)", int64(exp.Sub(now).Seconds()), defaultAdmissionRenewWindow), http.StatusConflict)
		return
	}
	n := *d.privateNet
	var renewed []byte
	if len(n.Issuer) > 0 {
		renewed, err = renewMemberAdmission(n, d.ident.SignPublic, memberAdmissionTTL, now)
	} else {
		renewed, err = d.requestAdmissionRenew(&n)
	}
	if err != nil {
		http.Error(w, "admission renewal failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	// The renewed certificate must bind to this device and network before it
	// replaces the stored admission (the same bindings the mux verifier
	// enforces on every handshake).
	rootRaw, err := decode32(n.Root)
	if err != nil {
		http.Error(w, "admission renewal failed: invalid network root", http.StatusBadGateway)
		return
	}
	claims, err := identity.VerifyAdmissionCert(renewed, rootRaw[:], time.Now())
	if err != nil {
		http.Error(w, "admission renewal failed: renewed certificate invalid", http.StatusBadGateway)
		return
	}
	pub, perr := d.ident.PublicKey()
	if perr != nil || claims.NetworkID != n.ID || !claims.SubjectPubKey.Equal(pub) {
		http.Error(w, "admission renewal failed: renewed certificate does not bind to this device", http.StatusBadGateway)
		return
	}
	n.Admission = renewed
	if d.sealer != nil {
		raw, merr := json.Marshal(n)
		if merr != nil {
			http.Error(w, "admission renewal failed: encode profile", http.StatusInternalServerError)
			return
		}
		if serr := sealer.AtomicWriteSealedFile(r.Context(), d.sealer, meshPath(d.cfg.DataDir), meshLabel, raw, 0o600); serr != nil {
			http.Error(w, "admission renewal failed: persist profile", http.StatusInternalServerError)
			return
		}
	}
	d.privateNet = &n
	log.Printf("admission certificate renewed (network=%s expires=%d applies_on=restart)", n.ID, claims.ExpiresAt.Unix())
	writeJSON(w, map[string]any{
		"ok":         true,
		"network_id": n.ID,
		"expires_at": claims.ExpiresAt.Unix(),
		"applies_on": "restart",
	})
}

package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/box"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/updater"
	"github.com/w3743/salp/plugins/tunnel"
)

const (
	meshLabel    = "network/managed-v1"
	devicePrefix = "SALP-DEVICE1:"
	invitePrefix = "SALP-PRIVATE1:"
	maxCode      = 16384
)

var allowLoopbackBootstrapForTest bool // set only by Go tests, never by production config

var meshID = regexp.MustCompile(`^salp-[0-9a-f]{32}$`)
var b64 = base64.RawURLEncoding

type privateNetwork struct {
	ID, Name, Root string
	Admission      []byte
	Issuer         []byte // protected owner seed; never included in an invitation
	SeedPublic     string
	SeedMuxPort    uint16
	FabricAddress  string `json:",omitempty"`
	FabricRealm    string `json:",omitempty"`
	// CRLSeq is the sealed last-known private CRL sequence (SALP-L6): an
	// openPrivateCRL whose file regressed or disappeared against it refuses
	// to start unless the operator confirms a reset.
	CRLSeq uint64 `json:",omitempty"`
}
type pairingDevice struct {
	Signing, Encryption string
	Signature           []byte
}
type signedInvitation struct{ Payload, Signature []byte }

func meshPath(dir string) string { return filepath.Join(dir, "private-network.sealed") }

func shortCode(prefix string, payload []byte) string { return prefix + b64.EncodeToString(payload) }

func decodeCode(raw, prefix string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > maxCode {
		return nil, errors.New("code too large")
	}
	remainder, ok := strings.CutPrefix(raw, prefix)
	if !ok {
		return nil, errors.New("unrecognized code type")
	}
	return b64.DecodeString(remainder)
}

func decode32(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != len(out) {
		return out, errors.New("invalid public or private key")
	}
	copy(out[:], raw)
	return out, nil
}

func deviceMessage(p pairingDevice) []byte {
	return []byte("salp/device1\x00" + p.Signing + "\x00" + p.Encryption)
}
func pairingCode(n *identity.NodeIdentity) (string, error) {
	priv, err := n.PrivateKey()
	if err != nil {
		return "", err
	}
	defer clear(priv)
	p := pairingDevice{Signing: n.SignPublic, Encryption: n.X25519Public}
	p.Signature = ed25519.Sign(priv, deviceMessage(p))
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return shortCode(devicePrefix, raw), nil
}
func verifyDevice(code string) (pairingDevice, [32]byte, error) {
	var p pairingDevice
	var empty [32]byte
	raw, err := decodeCode(code, devicePrefix)
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return p, empty, errors.New("invalid device code")
	}
	sp, err := decode32(p.Signing)
	if err != nil || !ed25519.Verify(sp[:], deviceMessage(p), p.Signature) {
		return p, empty, errors.New("invalid device signature")
	}
	dh, err := decode32(p.Encryption)
	if err != nil {
		return p, empty, err
	}
	return p, dh, nil
}

func validNetworkName(s string) bool {
	return utf8.ValidString(s) && len(s) > 0 && utf8.RuneCountInString(s) <= 48 && !strings.ContainsFunc(s, unicode.IsControl)
}
func signedAdmission(id, pub string, root ed25519.PrivateKey, ttl time.Duration, now time.Time) ([]byte, error) {
	return identity.IssueAdmissionCert(identity.AdmissionCert{NetworkID: id, SubjectPubKey: pub,
		IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(ttl).Unix()}, root)
}
func createPrivateNetwork(d *Node, name string) (privateNetwork, error) {
	var n privateNetwork
	if d.fabric == nil {
		return n, errors.New("configure the shared fabric before creating a private network")
	}
	name = strings.TrimSpace(name)
	if !validNetworkName(name) {
		return n, errors.New("network name must contain 1–48 characters")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return n, err
	}
	n.ID = "salp-" + hex.EncodeToString(id[:])
	n.Name = name
	n.FabricAddress, n.FabricRealm = d.fabricIPv4, sharedFabricName
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return n, err
	}
	defer clear(priv)
	n.Root = b64.EncodeToString(pub)
	n.Issuer = priv.Seed()
	n.SeedPublic = d.ident.SignPublic
	n.SeedMuxPort = d.cfg.OverlayPort
	if n.SeedMuxPort == 0 {
		n.SeedMuxPort = 8800
	}
	n.Admission, err = signedAdmission(n.ID, d.ident.SignPublic, priv, 365*24*time.Hour, time.Now())
	return n, err
}
func inviteDevice(n privateNetwork, deviceCode string) (string, error) {
	if len(n.Issuer) != ed25519.SeedSize {
		return "", errors.New("only the network owner can issue invitations")
	}
	p, dh, err := verifyDevice(deviceCode)
	if err != nil {
		return "", err
	}
	if p.Signing == n.SeedPublic {
		return "", errors.New("recipient device must differ from owner")
	}
	root := ed25519.NewKeyFromSeed(n.Issuer)
	defer clear(root)
	n.Issuer = nil
	n.Admission, err = signedAdmission(n.ID, p.Signing, root, memberAdmissionTTL, time.Now())
	if err != nil {
		return "", err
	}
	// Invitations expire quickly independently of the certificate validity period.
	payload, err := json.Marshal(struct {
		Network  privateNetwork
		ImportBy int64
	}{n, time.Now().Add(24 * time.Hour).Unix()})
	if err != nil {
		return "", err
	}
	defer clear(payload)
	signed, err := json.Marshal(signedInvitation{payload, ed25519.Sign(root, append([]byte("salp/private-invite1\x00"), payload...))})
	if err != nil {
		return "", err
	}
	defer clear(signed)
	ciphertext, err := box.SealAnonymous(nil, signed, &dh, rand.Reader)
	if err != nil {
		return "", err
	}
	return shortCode(invitePrefix, ciphertext), nil
}
func readInvitation(id *identity.NodeIdentity, code string, now time.Time) (privateNetwork, error) {
	var n privateNetwork
	raw, err := decodeCode(code, invitePrefix)
	if err != nil {
		return n, err
	}
	public, err := decode32(id.X25519Public)
	if err != nil {
		return n, err
	}
	private, err := decode32(id.X25519Private)
	if err != nil {
		return n, err
	}
	defer clear(private[:])
	raw, ok := box.OpenAnonymous(nil, raw, &public, &private)
	if !ok {
		return n, errors.New("invitation cannot be opened by this device")
	}
	defer clear(raw)
	var signed signedInvitation
	if json.Unmarshal(raw, &signed) != nil {
		return n, errors.New("invalid invitation")
	}
	defer clear(signed.Payload)
	var payload struct {
		Network  privateNetwork
		ImportBy int64
	}
	if json.Unmarshal(signed.Payload, &payload) != nil {
		return n, errors.New("invalid invitation payload")
	}
	n = payload.Network
	pub, err := decode32(n.Root)
	if err != nil || len(n.Issuer) != 0 || payload.ImportBy <= now.Unix() ||
		!ed25519.Verify(pub[:], append([]byte("salp/private-invite1\x00"), signed.Payload...), signed.Signature) {
		return privateNetwork{}, errors.New("invalid or expired invitation")
	}
	if _, _, err = n.validate(id, now); err != nil {
		return privateNetwork{}, err
	}
	return n, nil
}

func (n privateNetwork) validate(id *identity.NodeIdentity, now time.Time) (ed25519.PublicKey, *identity.AdmissionClaims, error) {
	root, err := decode32(n.Root)
	_, seedErr := decode32(n.SeedPublic)
	if err != nil || seedErr != nil || !meshID.MatchString(n.ID) || !validNetworkName(n.Name) || n.SeedMuxPort == 0 {
		return nil, nil, errors.New("invalid private network profile")
	}
	if _, err := fabricAddr(n.FabricAddress); err != nil || n.FabricRealm != sharedFabricName {
		return nil, nil, errors.New("private profile requires the shared fabric")
	}
	if len(n.Issuer) > 0 {
		if len(n.Issuer) != ed25519.SeedSize || n.SeedPublic != id.SignPublic {
			return nil, nil, errors.New("invalid owner profile")
		}
		key := ed25519.NewKeyFromSeed(n.Issuer)
		matches := key.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(root[:]))
		clear(key)
		if !matches {
			return nil, nil, errors.New("owner key does not match network root")
		}
	}
	claims, err := identity.VerifyAdmissionCert(n.Admission, root[:], now)
	if errors.Is(err, identity.ExpiredError) {
		return nil, nil, privateFailure{"cert_expired", err}
	}
	if err != nil {
		return nil, nil, err
	}
	pub, err := id.PublicKey()
	if err != nil || !claims.SubjectPubKey.Equal(pub) || claims.NetworkID != n.ID {
		return nil, nil, errors.New("admission belongs to another device or network")
	}
	return root[:], claims, nil
}

func (d *Node) startPrivateNetwork(n privateNetwork) (*transport.Mux, *privateCRL, error) {
	m, crl, _, _, err := d.startPrivateNetworkFull(n)
	return m, crl, err
}

func (d *Node) startPrivateNetworkFull(n privateNetwork) (*transport.Mux, *privateCRL, *identity.TrustStore, *tunnel.Service, error) {
	if err := d.validatePrivateTransport(n); err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now()
	root, _, err := n.validate(d.ident, now)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// Never give a private mesh issuer the host's plugin or update signing rights.
	trust := identity.NewTrustStore()
	if err = trust.AddRoot(root); err != nil {
		return nil, nil, nil, nil, err
	}
	crl, err := d.openPrivateCRL(n, root, trust)
	if err != nil {
		return nil, nil, nil, nil, privateFailure{"revocation_store_failed", err}
	}
	priv, err := d.ident.PrivateKey()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, verify, err := identity.AdmissionTLS(priv, n.Admission, trust, n.ID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	port := d.cfg.OverlayPort
	if port == 0 {
		port = 8800
	}
	if (n.FabricAddress == d.fabricIPv4) != (len(n.Issuer) > 0) {
		return nil, nil, nil, nil, errors.New("shared fabric address conflicts with signed owner location")
	}
	m := transport.NewStreamMux(d.fabric, port, cert, verify)
	if err = m.RegisterProtocol(transport.ProbeProtocolID, func(_ context.Context, s transport.Stream) error {
		return transport.ServeProbeStream(priv, s, false)
	}); err != nil {
		return nil, nil, nil, nil, err
	}
	if err = crl.register(m, len(n.Issuer) != 0); err != nil {
		return nil, nil, nil, nil, err
	}
	// The admission renewal service (SALP §4 W1) lives on the owner's mux;
	// guests dial it exactly like the CRL sync channel.
	if len(n.Issuer) != 0 {
		if err = d.registerAdmissionRenew(m, n); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	if err = m.RegisterProtocol(updater.PeerUpdateProtocolID, func(_ context.Context, s transport.Stream) error {
		return d.servePeerUpdateStream(s)
	}); err != nil {
		return nil, nil, nil, nil, err
	}
	if err = m.RegisterProtocol(groupStreamProtocolID, func(ctx context.Context, s transport.Stream) error {
		return d.handleGroupStream(ctx, s)
	}); err != nil {
		return nil, nil, nil, nil, err
	}
	// The drive wire protocol must exist on the private mux too: the drive
	// dialer runs over activeMux(), which is the private mux once joined
	// (SALP #107 fleet acceptance).
	if err = m.RegisterProtocol(driveStreamProtocolID, func(ctx context.Context, s transport.Stream) error {
		if d.driveSvc == nil {
			_ = s.Close()
			return nil
		}
		return d.driveSvc.Serve(ctx, s)
	}); err != nil {
		return nil, nil, nil, nil, err
	}
	tunnelSvc, err := d.buildPrivateTunnelService(m, n, trust, crl)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// EasyTier ties its instance lifetime to this context. Mux.Close is responsible
	// for cancellation; the browser's HTTP request must not own the transport.
	if err = m.Start(context.Background(), transport.GlobalMeshConfig{}); err != nil {
		if tunnelSvc != nil {
			_ = tunnelSvc.Close()
		}
		_ = m.Close()
		return nil, nil, nil, nil, privateFailure{"transport_failed", err}
	}
	return m, crl, trust, tunnelSvc, nil
}

func (d *Node) restorePrivateNetwork() error {
	blob, err := os.ReadFile(meshPath(d.cfg.DataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if d.cfg.NetworkName != "" {
		return errors.New("private profile already exists; use a separate data directory for manual overlay configuration")
	}
	raw, err := d.sealer.Unseal(context.Background(), meshLabel, blob)
	if err != nil {
		return err
	}
	defer clear(raw)
	var n privateNetwork
	if err = json.Unmarshal(raw, &n); err != nil {
		return err
	}
	d.privateNet = &n
	mux, crl, trust, tunnelSvc, err := d.startPrivateNetworkFull(n)
	if err != nil {
		// Do not discard saved membership or make the desktop inaccessible if
		// the adapter cannot bind or admission has expired.
		d.privateStartFailure = privateFailureCode(err)
		log.Printf("private network restore failed (%s, %T)", d.privateStartFailure, err)
		return nil
	}
	d.privateMux, d.privateCRL, d.privateTrust, d.tunnelSvc = mux, crl, trust, tunnelSvc
	crl.startSync(mux, len(n.Issuer) != 0)
	d.wireDrivePeerStream()
	return nil
}

// wireDrivePeerStream installs the drive plugin's group-stream dialer so the
// group-drive refresh entry and on-demand content pulls can reach an online
// member (SALP #107 follow-up).
func (d *Node) wireDrivePeerStream() {
	if d.driveSvc == nil {
		return
	}
	d.driveSvc.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		groupID = strings.TrimSpace(groupID)
		if groupID == "" {
			return nil, nil, errors.New("drive: group_id required")
		}
		// The refresh/download handlers run without privateMu, so use the
		// locking entry point rather than activeMuxLocked.
		mux := d.activeMux()
		if mux == nil {
			return nil, nil, errors.New("drive: private network not active")
		}
		selfID := ""
		if d.ident != nil {
			selfID = d.ident.PeerID
		}
		// Only online peers that are active members of the requested group
		// are candidates. The drive wire authorizer (IM group membership) is
		// the single source of truth, so peers from other groups and revoked
		// members are never dialed for this group's drive traffic.
		allowed := func(pid string) bool {
			pid = strings.TrimSpace(pid)
			if pid == "" || pid == selfID {
				return false
			}
			return d.driveSvc.WireAllows(groupID, pid)
		}
		type driveDialTarget struct{ dial, pid string }
		seen := make(map[string]bool)
		var targets []driveDialTarget
		addTarget := func(dial, pid string) {
			dial = strings.TrimSpace(dial)
			pid = strings.TrimSpace(pid)
			if dial == "" || !allowed(pid) || seen[pid] {
				return
			}
			seen[pid] = true
			targets = append(targets, driveDialTarget{dial: dial, pid: pid})
		}
		// The public group additionally uses trusted public-roster endpoints
		// as dial pins; every other group is restricted to established mux
		// peers that belong to that group.
		if groupID == "public" && d.publicRoster != nil {
			for _, ep := range d.publicRoster.publicPeerEndpoints() {
				if pid, _, ok := strings.Cut(ep, "@"); ok {
					addTarget(ep, pid)
				}
			}
		}
		for _, pid := range mux.Peers() {
			addTarget(pid, pid)
		}
		if len(targets) == 0 && d.privateNet != nil && d.privateNet.SeedPublic != "" {
			// The dialing side tracks its own outbound streams only after a
			// stream exists; fall back to the owner seed peer so a guest node
			// can still reach the network on a cold roster. The seed is still
			// subject to the same group-membership check.
			if p, perr := decode32(d.privateNet.SeedPublic); perr == nil {
				seed := identity.PeerIDFromPublic(p[:])
				addTarget(seed, seed)
			}
		}
		var conns []net.Conn
		var firstErr error
		for _, t := range targets {
			stream, err := mux.OpenStream(ctx, t.dial, driveStreamProtocolID)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			conns = append(conns, stream)
		}
		if len(conns) == 0 {
			if firstErr != nil {
				return nil, nil, fmt.Errorf("drive: no online group peer (%v)", firstErr)
			}
			return nil, nil, errors.New("drive: no online group peer")
		}
		return conns, func() {
			for _, c := range conns {
				_ = c.Close()
			}
		}, nil
	})
	// Background directory sync: every interval poll the remote file tables of
	// the groups this node is an active member of, so new files on peers show
	// up in the TUI without a manual refresh. A negative interval disables it.
	if d.cfg.DriveSyncIntervalSec >= 0 {
		interval := time.Duration(d.cfg.DriveSyncIntervalSec) * time.Second
		d.driveSvc.StartPeriodicSync(interval, d.driveGroupLister)
	}
}

// Called under privateMu. Only the first admission may change this profile.
func (d *Node) activatePrivateNetwork(ctx context.Context, n privateNetwork) error {
	if d.closing || d.privateNet != nil || d.cfg.NetworkName != "" {
		return errors.New("profile already joined or shutting down")
	}
	mux, crl, trust, tunnelSvc, err := d.startPrivateNetworkFull(n)
	if err != nil {
		return err
	}
	var previous transport.StreamMux
	if active := d.activeMuxLocked(); active != nil {
		previous = active
	}
	if err := d.manager.ConfigureRuntime(d.ident, mux, d.mailbox, nil); err != nil {
		if tunnelSvc != nil {
			_ = tunnelSvc.Close()
		}
		_ = mux.Close()
		return privateFailure{"plugin_bind_failed", err}
	}
	raw, err := json.Marshal(n)
	if err == nil {
		err = sealer.AtomicWriteSealedFile(ctx, d.sealer, meshPath(d.cfg.DataDir), meshLabel, raw, 0o600)
	}
	clear(raw)
	if err != nil {
		if rollbackErr := d.manager.ConfigureRuntime(d.ident, previous, d.mailbox, nil); rollbackErr != nil {
			err = fmt.Errorf("%w (runtime rollback: %v)", err, rollbackErr)
		}
		if tunnelSvc != nil {
			_ = tunnelSvc.Close()
		}
		_ = mux.Close()
		return privateFailure{"storage_failed", err}
	}
	d.privateNet, d.privateMux, d.privateCRL, d.privateTrust, d.tunnelSvc = &n, mux, crl, trust, tunnelSvc
	d.wireDrivePeerStream()
	crl.startSync(mux, len(n.Issuer) != 0)
	d.gateway.SetStreamMux(mux)
	return nil
}

func onboardingJSON(w http.ResponseWriter, r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCode+1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("expected exactly one JSON value")
	}
	return nil
}

func (d *Node) handlePrivateNetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	d.privateMu.Lock()
	defer d.privateMu.Unlock()
	if d.closing {
		http.Error(w, "node shutting down", 503)
		return
	}
	switch r.URL.Path {
	case "/api/network/fabric":
		d.configureDesktopFabric(w, r)
	case "/api/network/autolisten":
		d.configureDesktopAutoListen(w, r)
	case "/api/network/device":
		code, err := pairingCode(d.ident)
		if err != nil {
			http.Error(w, "could not generate device code", 500)
			return
		}
		writeJSON(w, map[string]any{"device_code": code, "peer_id": d.ident.PeerID})
	case "/api/network/create":
		var req struct {
			Name string `json:"network_name"`
		}
		if err := onboardingJSON(w, r, &req); err != nil {
			http.Error(w, "invalid network request", 400)
			return
		}
		if d.privateNet != nil || d.cfg.NetworkName != "" {
			http.Error(w, "profile already joined", 409)
			return
		}
		if d.fabric == nil {
			http.Error(w, "configure the shared fabric before creating a private network", 409)
			return
		}
		n, err := createPrivateNetwork(d, req.Name)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err = d.activatePrivateNetwork(r.Context(), n); err != nil {
			reportPrivateFailure(w, "create", privateFailureCode(err), err)
			return
		}
		writeJSON(w, map[string]any{"joined": true, "network_name": n.Name})
	case "/api/invite/create":
		var req struct {
			Device string `json:"device_code"`
		}
		if err := onboardingJSON(w, r, &req); err != nil {
			http.Error(w, "invalid invite request", 400)
			return
		}
		if d.privateNet == nil || d.privateMux == nil || len(d.privateNet.Issuer) == 0 {
			http.Error(w, "only the owner can issue invitations", 403)
			return
		}
		if d.privateCRL != nil && d.privateCRL.revokedDevice(req.Device) {
			http.Error(w, "device has been revoked", 403)
			return
		}
		code, err := inviteDevice(*d.privateNet, req.Device)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]any{"invite_code": code})
	}
}

func (d *Node) handlePrivateProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	d.privateMu.Lock()
	n, mux := d.privateNet, d.privateMux
	d.privateMu.Unlock()
	if n == nil || mux == nil || len(n.Issuer) != 0 {
		http.Error(w, "requires a joined guest profile", 409)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	writeJSON(w, d.probeLinkWith(ctx, n, mux))
}

// probeLinkWith runs the signed overlay probe against the owner fabric seed.
// Callers pass an already-copied profile; this method takes no locks so it can
// be chained from handlers that already hold privateMu.
func (d *Node) probeLinkWith(ctx context.Context, n *privateNetwork, mux *transport.Mux) map[string]any {
	seedPub, err := decode32(n.SeedPublic)
	if err != nil {
		return map[string]any{"connected": false, "stage": "invalid_profile"}
	}
	ip, err := fabricAddr(n.FabricAddress)
	if err != nil {
		return map[string]any{"connected": false, "stage": "invalid_profile"}
	}
	dest := netip.AddrPortFrom(ip, n.SeedMuxPort)
	peer := identity.PeerIDFromPublic(seedPub[:]) + "@" + dest.String()
	stream, err := mux.OpenStream(ctx, peer, transport.ProbeProtocolID)
	if err != nil {
		// The stage collapses every overlay/admission failure; log the real
		// reason so field diagnosis does not guess.
		log.Printf("SALPDEBUG probe open-stream peer=%s: %v", peer, err)
		return map[string]any{"connected": false, "stage": "overlay_or_admission"}
	}
	defer stream.Close()
	priv, err := d.ident.PrivateKey()
	if err != nil {
		log.Printf("SALPDEBUG probe private key: %v", err)
		return map[string]any{"connected": false, "stage": "invalid_identity"}
	}
	defer clear(priv)
	res, err := transport.PingDropPeer(ctx, stream, priv, seedPub[:], false)
	if err != nil {
		log.Printf("SALPDEBUG probe signed ping: %v", err)
		return map[string]any{"connected": false, "stage": "signed_probe"}
	}
	return map[string]any{"connected": true, "latency_ms": res.LatencyMs}
}

// Return only a stable category to the console. Overlay errors may embed local
// endpoints or configuration, so never send the raw error to the caller.
type privateFailure struct {
	code string
	err  error
}

func (e privateFailure) Error() string { return e.code + ": " + e.err.Error() }
func (e privateFailure) Unwrap() error { return e.err }
func privateFailureCode(err error) string {
	var known privateFailure
	if errors.As(err, &known) {
		return known.code
	}
	return "invalid_profile"
}
func reportPrivateFailure(w http.ResponseWriter, operation, code string, err error) {
	log.Printf("private network %s failed (%s, %T)", operation, code, errors.Unwrap(err))
	http.Error(w, "private network setup failed: "+code, http.StatusServiceUnavailable)
}

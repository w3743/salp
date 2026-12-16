package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	"github.com/w3743/salp/pkg/transport/easytier"
)

const (
	meshLabel    = "network/managed-v1"
	devicePrefix = "SALP-DEVICE1:"
	invitePrefix = "SALP-PRIVATE1:"
	meshPort     = 11010
	maxCode      = 16384
)

// privateOverlayBackend is replaced in tests with a loopback transport.
var privateOverlayBackend = func() transport.OverlayBackend { return easytier.NewAdapter() }

var allowLoopbackBootstrapForTest bool // set only by Go tests, never by production config

var meshID = regexp.MustCompile(`^salp-[0-9a-f]{32}$`)
var b64 = base64.RawURLEncoding

type privateNetwork struct {
	ID, Name, Secret, Root  string
	Admission               []byte
	Issuer                  []byte // protected owner seed; never included in an invitation
	SeedPublic, SeedAddress string
	SeedMuxPort             uint16
	FabricAddress           string `json:",omitempty"`
	FabricRealm             string `json:",omitempty"`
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
func validateSeed(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if allowLoopbackBootstrapForTest && err == nil && ap == netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), meshPort) {
		return ap, nil
	}
	if err != nil || !ap.Addr().Is4() || !ap.Addr().IsGlobalUnicast() || ap.Port() == 0 ||
		netip.MustParsePrefix("169.254.0.0/16").Contains(ap.Addr()) || ap.Addr().As4()[0] == 0 || ap.Addr().As4()[0] >= 224 {
		return netip.AddrPort{}, errors.New("bootstrap requires a reachable IPv4 address and TCP port")
	}
	return ap, nil
}
func localSeed() string {
	addrs, _ := net.InterfaceAddrs()
	var public string
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		candidate := netip.AddrPortFrom(p.Addr(), meshPort).String()
		if _, err := validateSeed(candidate); err != nil {
			continue
		}
		if p.Addr().IsPrivate() {
			return candidate
		}
		if public == "" {
			public = candidate
		}
	}
	return public
}
func meshIP(id, pub string) netip.Addr {
	h := sha256.Sum256([]byte(id + "\x00" + pub))
	return netip.AddrFrom4([4]byte{100, 64 + (h[0] & 63), h[1], 1 + h[2]%254})
}

func signedAdmission(id, pub string, root ed25519.PrivateKey, ttl time.Duration, now time.Time) ([]byte, error) {
	return identity.IssueAdmissionCert(identity.AdmissionCert{NetworkID: id, SubjectPubKey: pub,
		IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(ttl).Unix()}, root)
}
func createPrivateNetwork(d *Node, name string) (privateNetwork, error) {
	var n privateNetwork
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
	if d.fabric != nil {
		n.FabricAddress, n.FabricRealm = d.fabricIPv4, d.fabricRealm
	} else {
		secret, err := randomSecret()
		if err != nil {
			return n, err
		}
		n.Secret = secret
		n.SeedAddress = localSeed()
	}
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
func inviteDevice(n privateNetwork, deviceCode, address string) (string, error) {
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
	if n.FabricAddress != "" {
		if address != "" {
			return "", errors.New("shared fabric invitations use the owner's configured virtual address")
		}
	} else {
		if meshIP(n.ID, p.Signing) == meshIP(n.ID, n.SeedPublic) {
			return "", errors.New("recipient device must have a separate overlay address")
		}
		if address == "" {
			address = n.SeedAddress
		}
		ap, err := validateSeed(strings.TrimSpace(address))
		if err != nil {
			return "", err
		}
		n.SeedAddress = ap.String()
	}
	root := ed25519.NewKeyFromSeed(n.Issuer)
	defer clear(root)
	n.Issuer = nil
	n.Admission, err = signedAdmission(n.ID, p.Signing, root, 30*24*time.Hour, time.Now())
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
	secret, secretErr := b64.DecodeString(n.Secret)
	if err != nil || seedErr != nil || !meshID.MatchString(n.ID) || !validNetworkName(n.Name) || n.SeedMuxPort == 0 {
		return nil, nil, errors.New("invalid private network profile")
	}
	if n.FabricAddress != "" {
		if _, err := fabricAddr(n.FabricAddress); err != nil || n.Secret != "" || n.SeedAddress != "" || n.FabricRealm == "" {
			return nil, nil, errors.New("invalid private profile for the shared fabric")
		}
	} else if n.FabricRealm != "" || secretErr != nil || len(secret) != 32 {
		return nil, nil, errors.New("invalid private network secret")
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
	} else if n.FabricAddress == "" {
		if _, err = validateSeed(n.SeedAddress); err != nil {
			return nil, nil, err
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
	if err := d.validatePrivateTransport(n); err != nil {
		return nil, nil, err
	}
	now := time.Now()
	root, _, err := n.validate(d.ident, now)
	if err != nil {
		return nil, nil, err
	}
	// Never give a private mesh issuer the host's plugin or update signing rights.
	trust := identity.NewTrustStore()
	if err = trust.AddRoot(root); err != nil {
		return nil, nil, err
	}
	crl, err := d.openPrivateCRL(n, root, trust)
	if err != nil {
		return nil, nil, privateFailure{"revocation_store_failed", err}
	}
	priv, err := d.ident.PrivateKey()
	if err != nil {
		return nil, nil, err
	}
	cert, verify, err := identity.AdmissionTLS(priv, n.Admission, trust, n.ID)
	if err != nil {
		return nil, nil, err
	}
	port := d.cfg.OverlayPort
	if port == 0 {
		port = 8800
	}
	var cfg transport.GlobalMeshConfig
	var backend transport.OverlayBackend
	if n.FabricAddress != "" {
		if (n.FabricAddress == d.fabricIPv4) != (len(n.Issuer) > 0) {
			return nil, nil, errors.New("shared fabric address conflicts with signed owner location")
		}
		backend = d.fabric
	} else {
		backend = privateOverlayBackend()
		encryption := true
		cfg = transport.GlobalMeshConfig{
			NetworkName: n.ID, NetworkSecret: n.Secret,
			IPv4: meshIP(n.ID, d.ident.SignPublic).String() + "/10", Hostname: d.ident.PeerID[:16],
			DisableP2P: true, Encryption: &encryption,
		}
		if len(n.Issuer) > 0 {
			cfg.Listeners = []string{fmt.Sprintf("tcp://0.0.0.0:%d", meshPort)}
		} else {
			cfg.Peers = []string{"tcp://" + n.SeedAddress}
		}
	}
	m := transport.NewStreamMux(backend, port, cert, verify)
	if err = m.RegisterProtocol(transport.ProbeProtocolID, func(_ context.Context, s transport.Stream) error {
		return transport.ServeProbeStream(priv, s)
	}); err != nil {
		return nil, nil, err
	}
	if err = crl.register(m, len(n.Issuer) != 0); err != nil {
		return nil, nil, err
	}
	// EasyTier ties its instance lifetime to this context. Mux.Close is responsible
	// for cancellation; the browser's HTTP request must not own the transport.
	if err = m.Start(context.Background(), cfg); err != nil {
		_ = m.Close()
		return nil, nil, privateFailure{"transport_failed", err}
	}
	return m, crl, nil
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
	mux, crl, err := d.startPrivateNetwork(n)
	if err != nil {
		// Do not discard saved membership or make the desktop inaccessible if
		// the adapter cannot bind or admission has expired.
		d.privateStartFailure = privateFailureCode(err)
		log.Printf("private network restore failed (%s, %T)", d.privateStartFailure, err)
		return nil
	}
	d.privateMux, d.privateCRL = mux, crl
	crl.startSync(mux, len(n.Issuer) != 0)
	return nil
}

// Called under privateMu. Only the first admission may change this profile.
func (d *Node) activatePrivateNetwork(ctx context.Context, n privateNetwork) error {
	if d.closing || d.privateNet != nil || d.cfg.NetworkName != "" {
		return errors.New("profile already joined or shutting down")
	}
	mux, crl, err := d.startPrivateNetwork(n)
	if err != nil {
		return err
	}
	var previous transport.StreamMux
	if active := d.activeMuxLocked(); active != nil {
		previous = active
	}
	if err := d.manager.ConfigureRuntime(d.ident, mux, d.mailbox, nil); err != nil {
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
		_ = mux.Close()
		return privateFailure{"storage_failed", err}
	}
	d.privateNet, d.privateMux, d.privateCRL = &n, mux, crl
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
		n, err := createPrivateNetwork(d, req.Name)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err = d.activatePrivateNetwork(r.Context(), n); err != nil {
			reportPrivateFailure(w, "create", privateFailureCode(err), err)
			return
		}
		writeJSON(w, map[string]any{"joined": true, "network_name": n.Name, "seed_address": n.SeedAddress})
	case "/api/invite/create":
		var req struct {
			Device  string `json:"device_code"`
			Address string `json:"bootstrap_address"`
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
		code, err := inviteDevice(*d.privateNet, req.Device, strings.TrimSpace(req.Address))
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
	seedPub, err := decode32(n.SeedPublic)
	if err != nil {
		http.Error(w, "invalid network profile", 500)
		return
	}
	ip := meshIP(n.ID, n.SeedPublic)
	if n.FabricAddress != "" {
		ip, err = fabricAddr(n.FabricAddress)
		if err != nil {
			http.Error(w, "invalid owner fabric address", 500)
			return
		}
	}
	dest := netip.AddrPortFrom(ip, n.SeedMuxPort)
	peer := identity.PeerIDFromPublic(seedPub[:]) + "@" + dest.String()
	stream, err := mux.OpenStream(ctx, peer, transport.ProbeProtocolID)
	if err != nil {
		writeJSON(w, map[string]any{"connected": false, "stage": "overlay_or_admission"})
		return
	}
	defer stream.Close()
	priv, err := d.ident.PrivateKey()
	if err != nil {
		http.Error(w, "invalid local identity", 500)
		return
	}
	defer clear(priv)
	res, err := transport.PingDropPeer(ctx, stream, priv, seedPub[:])
	if err != nil {
		writeJSON(w, map[string]any{"connected": false, "stage": "signed_probe"})
		return
	}
	writeJSON(w, map[string]any{"connected": true, "latency_ms": res.LatencyMs})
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

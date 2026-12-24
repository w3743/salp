package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
)

const privateCRLProtocol = "/salp/core/private-crl/1.0"
const privateCRLSyncTimeout = 8 * time.Second

type privateCRL struct {
	mu         sync.Mutex
	network    string
	path       string
	root       ed25519.PublicKey
	owner      [ed25519.PublicKeySize]byte
	ownerAt    string
	trust      *identity.TrustStore
	snapshot   identity.PrivateCRL
	raw        []byte
	onRevoke   []func(peerID string)
	cancelSync context.CancelFunc
	syncDone   chan struct{}
}

func (c *privateCRL) addOnRevoke(fn func(peerID string)) {
	if c == nil || fn == nil {
		return
	}
	c.mu.Lock()
	c.onRevoke = append(c.onRevoke, fn)
	c.mu.Unlock()
}

func (c *privateCRL) notifyRevoked(peerIDs []string) {
	if c == nil || len(peerIDs) == 0 {
		return
	}
	c.mu.Lock()
	cbs := slices.Clone(c.onRevoke)
	c.mu.Unlock()
	for _, id := range peerIDs {
		for _, fn := range cbs {
			fn(id)
		}
	}
}

func (d *Node) openPrivateCRL(n privateNetwork, root ed25519.PublicKey, trust *identity.TrustStore) (*privateCRL, error) {
	p, err := decode32(n.SeedPublic)
	if err != nil {
		return nil, err
	}
	ip, err := fabricAddr(n.FabricAddress)
	if err != nil {
		return nil, err
	}
	c := &privateCRL{
		network: n.ID, path: filepath.Join(d.cfg.DataDir, "private-crl-"+n.ID+".signed"),
		root: slices.Clone(root), owner: p, ownerAt: identity.PeerIDFromPublic(p[:]) + "@" + netip.AddrPortFrom(ip, n.SeedMuxPort).String(),
		trust: trust,
	}
	f, err := os.Open(c.path)
	switch {
	case err == nil:
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, int64(identity.MaxPrivateCRLSize+1)))
		if err != nil {
			return nil, err
		}
		c.snapshot, err = identity.VerifyPrivateCRL(raw, c.network, c.root)
		if err != nil {
			return nil, err
		}
		if c.snapshot.Contains(c.owner) {
			return nil, errors.New("private CRL cannot revoke the network owner")
		}
		// SALP-L6: a durable file that regressed against the sealed sequence
		// was replaced or rolled back; refuse instead of accepting it silently.
		if c.snapshot.Sequence < n.CRLSeq && !d.cfg.AllowCRLReset {
			return nil, fmt.Errorf("private CRL sequence %d regressed against sealed sequence %d; set allow_crl_reset to confirm", c.snapshot.Sequence, n.CRLSeq)
		}
		c.raw = raw
		c.trust.ApplyPrivateCRL(c.snapshot)
	case errors.Is(err, os.ErrNotExist):
		// SALP-L6: a missing file while the sealed sequence remembers
		// revocations would sign an empty CRL and lose that history.
		if n.CRLSeq > 0 && !d.cfg.AllowCRLReset {
			return nil, fmt.Errorf("private CRL file missing while sealed sequence is %d; set allow_crl_reset to confirm a reset", n.CRLSeq)
		}
		if len(n.Issuer) == ed25519.SeedSize {
			issuer := ed25519.NewKeyFromSeed(n.Issuer)
			defer clear(issuer)
			c.raw, err = identity.SignPrivateCRL(c.network, c.snapshot, issuer)
			if err != nil {
				return nil, err
			}
		}
	default:
		return nil, err
	}
	// Seal the observed sequence so the next open can detect a reset. A
	// confirmed reset (AllowCRLReset) makes the accepted sequence durable
	// too: the operator confirmation sticks instead of flip-flopping on the
	// next open without the flag.
	if d.sealer != nil && n.CRLSeq != c.snapshot.Sequence {
		n.CRLSeq = c.snapshot.Sequence
		if profile, merr := json.Marshal(n); merr == nil {
			_ = sealer.AtomicWriteSealedFile(context.Background(), d.sealer, meshPath(d.cfg.DataDir), meshLabel, profile, 0o600)
		}
	}
	return c, nil
}

// applyLocked installs an authenticated full snapshot after a durable atomic
// replacement. A crash after replacing the file is recovered at the next open.
// It returns newly revoked peer IDs so callers can notify listeners after
// releasing c.mu.
func (c *privateCRL) applyLocked(raw []byte) error {
	_, err := c.applyLockedDiff(raw)
	return err
}

func (c *privateCRL) applyLockedDiff(raw []byte) ([]string, error) {
	next, err := identity.VerifyPrivateCRL(raw, c.network, c.root)
	if err != nil {
		return nil, err
	}
	if next.Contains(c.owner) {
		return nil, errors.New("private CRL cannot revoke the network owner")
	}
	if bytes.Equal(raw, c.raw) {
		return nil, nil
	}
	if next.Sequence < c.snapshot.Sequence || (next.Sequence == c.snapshot.Sequence && len(c.raw) != 0) ||
		!next.Includes(c.snapshot) {
		return nil, errors.New("private CRL rollback, conflicting sequence or missing previous keys")
	}
	if err := sealer.AtomicWriteFile(c.path, raw, 0o600); err != nil {
		return nil, err
	}
	var added []string
	for _, key := range next.Keys {
		if !c.snapshot.Contains(key) {
			added = append(added, identity.PeerIDFromPublic(key[:]))
		}
	}
	c.snapshot, c.raw = next, slices.Clone(raw)
	c.trust.ApplyPrivateCRL(next)
	return added, nil
}

func (c *privateCRL) revokedDevice(code string) bool {
	p, _, err := verifyDevice(code)
	if err != nil {
		return false
	} // invitation itself validates malformed codes
	k, err := decode32(p.Signing)
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot.Contains(k)
}

func (c *privateCRL) revoke(key [ed25519.PublicKeySize]byte, seed []byte) (uint64, error) {
	c.mu.Lock()
	if len(seed) != ed25519.SeedSize || key == c.owner {
		seq := c.snapshot.Sequence
		c.mu.Unlock()
		return seq, errors.New("only the owner can revoke a different device")
	}
	if c.snapshot.Contains(key) {
		seq := c.snapshot.Sequence
		c.mu.Unlock()
		return seq, nil
	}
	issuer := ed25519.NewKeyFromSeed(seed)
	defer clear(issuer)
	next := identity.PrivateCRL{Sequence: c.snapshot.Sequence + 1, Keys: append(slices.Clone(c.snapshot.Keys), key)}
	raw, err := identity.SignPrivateCRL(c.network, next, issuer)
	if err != nil {
		seq := c.snapshot.Sequence
		c.mu.Unlock()
		return seq, err
	}
	added, err := c.applyLockedDiff(raw)
	c.mu.Unlock()
	if err == nil && len(added) > 0 {
		c.notifyRevoked(added)
	}
	return next.Sequence, err
}

func (c *privateCRL) register(m transport.StreamMux, owner bool) error {
	if !owner {
		return nil
	}
	return m.RegisterProtocol(privateCRLProtocol, func(_ context.Context, s transport.Stream) error {
		if err := s.SetWriteDeadline(time.Now().Add(privateCRLSyncTimeout)); err != nil {
			return err
		}
		c.mu.Lock()
		raw := c.raw // immutable after publication
		c.mu.Unlock()
		buf := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
		buf = append(buf, raw...)
		n, err := s.Write(buf)
		if err == nil && n != len(buf) {
			err = io.ErrShortWrite
		}
		return err
	})
}

func (c *privateCRL) sync(ctx context.Context, m transport.StreamMux) error {
	ctx, cancel := context.WithTimeout(ctx, privateCRLSyncTimeout)
	defer cancel()
	s, err := m.OpenStream(ctx, c.ownerAt, privateCRLProtocol)
	if err != nil {
		return err
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := s.SetReadDeadline(deadline); err != nil {
		return err
	}
	var size [4]byte
	if _, err := io.ReadFull(s, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > uint32(identity.MaxPrivateCRLSize) {
		return errors.New("invalid private CRL length")
	}
	raw := make([]byte, int(n))
	if _, err := io.ReadFull(s, raw); err != nil {
		return err
	}
	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	added, err := c.applyLockedDiff(raw)
	c.mu.Unlock()
	if err == nil && len(added) > 0 {
		c.notifyRevoked(added)
	}
	return err
}

// startSync runs only for installed guest profiles and pins the signed owner
// identity from the invitation. A partitioned guest can only use its last
// verified snapshot; neither transport reachability nor any peer can forge one.
func (c *privateCRL) startSync(m transport.StreamMux, owner bool) {
	if owner {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelSync = cancel
	c.syncDone = make(chan struct{})
	go func() {
		defer close(c.syncDone)
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				_ = c.sync(ctx, m)
				timer.Reset(jitteredSync(25 * time.Second))
			}
		}
	}()
}

func (c *privateCRL) stopSync() {
	if c != nil && c.cancelSync != nil {
		c.cancelSync()
		<-c.syncDone
	}
}

// handlePrivateRevoke is only installed behind Node.secure's admin/CSRF gate.
// A signed pairing code supplies the full device key without ambiguous IDs.
func (d *Node) handlePrivateRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req struct {
		Device string `json:"device_code"`
	}
	if onboardingJSON(w, r, &req) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	p, _, err := verifyDevice(req.Device)
	if err != nil {
		http.Error(w, "invalid device code", 400)
		return
	}
	key, err := decode32(p.Signing)
	if err != nil {
		http.Error(w, "invalid signing key", 400)
		return
	}
	d.privateMu.Lock()
	defer d.privateMu.Unlock()
	if d.closing || d.privateNet == nil || d.privateCRL == nil || len(d.privateNet.Issuer) != ed25519.SeedSize {
		http.Error(w, "requires an active private owner profile", 403)
		return
	}
	if key == d.privateCRL.owner {
		http.Error(w, "cannot revoke network owner", 400)
		return
	}
	seq, err := d.privateCRL.revoke(key, d.privateNet.Issuer)
	if err != nil {
		http.Error(w, "failed to persist private revocation", 500)
		return
	}
	writeJSON(w, map[string]any{"revoked": true, "sequence": seq, "peer_id": identity.PeerIDFromPublic(key[:])})
}

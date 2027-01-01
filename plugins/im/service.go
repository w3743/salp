package im

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const (
	// PublicGroupID is the built-in public group every node connected to the
	// public network automatically joins.
	PublicGroupID   = "public"
	PublicGroupName = "Public"
)

// PublicGroupEpochKey returns the deterministic 32-byte key shared by all
// devices in the public network's built-in public group. Private groups keep
// random epoch keys and MLS/signed-invite authorization.
func PublicGroupEpochKey() []byte {
	sum := sha256.Sum256([]byte("salp-public-group-v1"))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// StreamFrame is the wire packet exchanged on /salp/official/im/1.0 and
// /salp/official/group/1.0 streams.
type StreamFrame struct {
	Type    string          `json:"type"` // "dm" | "group_msg" | "group_invite"
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	GroupID string          `json:"group_id,omitempty"`
	Payload json.RawMessage `json:"payload"`
	SentAt  int64           `json:"sent_at"`
}

// DMRecord stores a decrypted 1v1 message in plugin memory.
type DMRecord struct {
	PeerID string           `json:"peer_id"`
	From   string           `json:"from"`
	Text   string           `json:"text"`
	Image  *ImageAttachment `json:"image,omitempty"`
	SentAt int64            `json:"sent_at"`
}

// GroupMessage stores a decrypted group message.
// SenderVerified is true when the message passed GRPMSG4 per-sender Ed25519
// signature and AAD verification; false indicates a legacy unsigned public-group
// transition message whose Sender field is unauthenticated.
type GroupMessage struct {
	GroupID        string           `json:"group_id"`
	Epoch          uint64           `json:"epoch"`
	Sender         string           `json:"sender"`
	SenderPub      string           `json:"sender_pub,omitempty"`
	SenderVerified bool             `json:"sender_verified,omitempty"`
	Text           string           `json:"text"`
	Image          *ImageAttachment `json:"image,omitempty"`
	SentAt         int64            `json:"sent_at"`
}

// GroupInvite carries an authenticated group invitation with OwnerProof chain
// for late-joining members.
type GroupInvite struct {
	GroupID    string   `json:"group_id"`
	Name       string   `json:"name"`
	Epoch      uint64   `json:"epoch"`
	Seq        uint64   `json:"seq"`
	EventID    string   `json:"event_id"`
	OwnerPub   string   `json:"owner_pub"`
	TargetPub  string   `json:"target_pub"`
	EpochKey   string   `json:"epoch_key"` // base64url wrapped/raw key for member
	OwnerProof []string `json:"owner_proof,omitempty"`
	Sig        string   `json:"sig"`
}

type GroupState struct {
	GroupID   string          `json:"group_id"`
	Name      string          `json:"name"`
	OwnerID   string          `json:"owner_id"`
	Epoch     uint64          `json:"epoch"`
	Seq       uint64          `json:"seq"`
	EpochKey  []byte          `json:"-"`
	Members   map[string]bool `json:"members"`
	SeenIDs   map[string]bool `json:"-"`
	Messages  []GroupMessage  `json:"messages"`
	MLS       *MLSGroup       `json:"-"`
	CreatedAt int64           `json:"created_at"`
}

type skippedKey struct {
	dh string
	n  uint32
}

// RatchetSession maintains forward-secret Double Ratchet state per peer.
type RatchetSession struct {
	PeerID  string
	RK      []byte
	DHs     *ecdh.PrivateKey
	DHr     *ecdh.PublicKey
	CKs     []byte
	CKr     []byte
	Ns      uint32
	Nr      uint32
	PN      uint32
	Skipped map[skippedKey][]byte
}

func (s *RatchetSession) Zero() {
	if s == nil {
		return
	}
	clear(s.RK)
	clear(s.CKs)
	clear(s.CKr)
	for k, mk := range s.Skipped {
		clear(mk)
		delete(s.Skipped, k)
	}
	s.RK, s.CKs, s.CKr, s.DHs, s.DHr = nil, nil, nil, nil, nil
}

// Service implements the official Salp IM & Group plugin runtime
// (BuiltinPlugin + HTTP UI/API + offline mailbox replenishment).
type Service struct {
	mu                sync.RWMutex
	ident             *identity.NodeIdentity
	offline           *offlineInbox
	store             *MessageStore
	sessions          map[string]*RatchetSession
	noise             map[string]*NoiseSession
	groups            map[string]*GroupState
	dms               []DMRecord
	media             map[string][]byte
	mediaOrder        []string
	maxMsgs           int
	changed           chan struct{}
	viewers           chan struct{}
	onGroupSend       func(groupID string, epoch uint64, sender, cipher string)
	onSignedGroupSend func(groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string)
}

const maxInMemoryMedia = 64

func (s *Service) cacheMediaLocked(id string, raw []byte) {
	if !isValidMediaID(id) || len(raw) == 0 {
		return
	}
	if s.media == nil {
		s.media = make(map[string][]byte)
	}
	if _, ok := s.media[id]; ok {
		return
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	s.media[id] = cp
	s.mediaOrder = append(s.mediaOrder, id)
	for len(s.mediaOrder) > maxInMemoryMedia {
		evict := s.mediaOrder[0]
		s.mediaOrder = s.mediaOrder[1:]
		delete(s.media, evict)
	}
}

func (s *Service) loadMedia(id string) ([]byte, error) {
	if !isValidMediaID(id) {
		return nil, errors.New("im: invalid media id")
	}
	s.mu.RLock()
	if data, ok := s.media[id]; ok {
		out := make([]byte, len(data))
		copy(out, data)
		s.mu.RUnlock()
		return out, nil
	}
	store := s.store
	s.mu.RUnlock()
	if store == nil {
		return nil, errors.New("im: media not found")
	}
	return store.LoadMedia(id)
}

func (s *Service) persistGroupsLocked() {
	store := s.store
	if store == nil {
		return
	}
	list := make([]persistedGroup, 0, len(s.groups))
	for _, g := range s.groups {
		if g.GroupID == PublicGroupID {
			continue
		}
		members := make([]string, 0, len(g.Members))
		for id, active := range g.Members {
			if active {
				members = append(members, id)
			}
		}
		sort.Strings(members)
		list = append(list, persistedGroup{
			GroupID:   g.GroupID,
			Name:      g.Name,
			OwnerID:   g.OwnerID,
			Epoch:     g.Epoch,
			Seq:       g.Seq,
			EpochKey:  base64.RawURLEncoding.EncodeToString(g.EpochKey),
			Members:   members,
			CreatedAt: g.CreatedAt,
		})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].GroupID < list[j].GroupID })
	_ = store.SaveGroups(list)
}

// SetGroupBroadcastHook registers a callback invoked after a local group message
// is encrypted and recorded so the host node can broadcast it to peers.
func (s *Service) SetGroupBroadcastHook(fn func(groupID string, epoch uint64, sender, cipher string)) {
	s.mu.Lock()
	s.onGroupSend = fn
	s.mu.Unlock()
}

// SetSignedGroupBroadcastHook registers a callback invoked with the full
// GRPMSG4 signed payload (or unsigned legacy payload when s.ident is nil on
// the built-in public group).
func (s *Service) SetSignedGroupBroadcastHook(fn func(groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string)) {
	s.mu.Lock()
	s.onSignedGroupSend = fn
	s.mu.Unlock()
}

func isActiveMemberLocked(g *GroupState, pub ed25519.PublicKey, pubB64 string) (string, bool) {
	peerID := identity.PeerIDFromPublic(pub)
	if g.Members[peerID] || (pubB64 != "" && g.Members[pubB64]) {
		return peerID, true
	}
	return peerID, false
}

func memberIDsEquivalent(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if pub, err := base64.RawURLEncoding.DecodeString(a); err == nil && len(pub) == ed25519.PublicKeySize && base64.RawURLEncoding.EncodeToString(pub) == a {
		if identity.PeerIDFromPublic(ed25519.PublicKey(pub)) == b {
			return true
		}
	}
	if pub, err := base64.RawURLEncoding.DecodeString(b); err == nil && len(pub) == ed25519.PublicKeySize && base64.RawURLEncoding.EncodeToString(pub) == b {
		if identity.PeerIDFromPublic(ed25519.PublicKey(pub)) == a {
			return true
		}
	}
	return false
}

func groupMsgDedupKey(groupID string, epoch uint64, sender, ctB64 string) string {
	sum := sha256.Sum256([]byte(ctB64))
	return fmt.Sprintf("gmsg:%s:%d:%s:%x", groupID, epoch, sender, sum[:12])
}

// NewService creates an official IM & Group plugin service and ensures
// the mandatory public group is joined on startup.
func NewService(ident *identity.NodeIdentity) *Service {
	s := &Service{
		ident:    ident,
		sessions: make(map[string]*RatchetSession),
		noise:    make(map[string]*NoiseSession),
		groups:   make(map[string]*GroupState),
		maxMsgs:  500,
		changed:  make(chan struct{}),
		viewers:  make(chan struct{}, 8),
	}
	s.EnsurePublicGroup()
	return s
}

// EnsurePublicGroup guarantees the built-in public group exists with the
// shared deterministic key and contains this node plus all supplied member IDs.
func (s *Service) EnsurePublicGroup(members ...string) *GroupState {
	key := PublicGroupEpochKey()
	s.mu.Lock()
	defer s.mu.Unlock()
	g, exists := s.groups[PublicGroupID]
	changed := false
	if !exists {
		g = &GroupState{
			GroupID:   PublicGroupID,
			Name:      PublicGroupName,
			OwnerID:   PublicGroupID,
			Epoch:     1,
			Seq:       1,
			EpochKey:  key,
			Members:   make(map[string]bool),
			SeenIDs:   make(map[string]bool),
			CreatedAt: time.Now().Unix(),
		}
		s.groups[PublicGroupID] = g
		changed = true
	} else {
		if g.Name == "" {
			g.Name = PublicGroupName
			changed = true
		}
		if g.OwnerID == "" {
			g.OwnerID = PublicGroupID
			changed = true
		}
		if g.Epoch == 0 {
			g.Epoch = 1
			changed = true
		}
		if g.Seq == 0 {
			g.Seq = 1
			changed = true
		}
		if len(g.EpochKey) != len(key) || string(g.EpochKey) != string(key) {
			g.EpochKey = key
			changed = true
		}
		if g.Members == nil {
			g.Members = make(map[string]bool)
		}
		if g.SeenIDs == nil {
			g.SeenIDs = make(map[string]bool)
		}
	}
	if s.ident != nil && s.ident.PeerID != "" && !g.Members[s.ident.PeerID] {
		g.Members[s.ident.PeerID] = true
		changed = true
	}
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m != "" && !g.Members[m] {
			g.Members[m] = true
			changed = true
		}
	}
	if changed {
		s.notifyLocked()
	}
	return g
}

// PublicGroupMembers returns the sorted member IDs of the built-in public group.
func (s *Service) PublicGroupMembers() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[PublicGroupID]
	if !ok || len(g.Members) == 0 {
		return nil
	}
	out := make([]string, 0, len(g.Members))
	for id, ok := range g.Members {
		if ok && id != "" {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// IsGroupMember reports whether peerID is an active member of groupID. The
// built-in public group is checked against its own member list, which the
// public roster keeps up to date. Revoked members disappear from Members, so
// they fail this check immediately.
func (s *Service) IsGroupMember(groupID, peerID string) bool {
	groupID = strings.TrimSpace(groupID)
	peerID = strings.TrimSpace(peerID)
	if groupID == "" || peerID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[groupID]
	if !ok || g == nil {
		return false
	}
	for id, active := range g.Members {
		if active && memberIDsEquivalent(id, peerID) {
			return true
		}
	}
	return false
}

// GroupIDsForPeer returns the sorted ids of groups in which peerID is an
// active member. The drive service uses it to pick the groups worth syncing
// in the background; revoked members drop out immediately because their
// membership entry is removed from GroupState.Members.
func (s *Service) GroupIDsForPeer(peerID string) []string {
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for gid, g := range s.groups {
		if g == nil {
			continue
		}
		for id, active := range g.Members {
			if active && memberIDsEquivalent(id, peerID) {
				out = append(out, gid)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func (s *Service) Manifest() *pb.PluginManifest { return Manifest() }

// InitRatchetPair establishes an authenticated bidirectional Double Ratchet
// session between two peers from a shared 32-byte root secret.
func (s *Service) InitRatchetInitiator(peerID string, sharedSecret []byte, remoteDH *ecdh.PublicKey) (*ecdh.PublicKey, error) {
	if len(sharedSecret) < 32 || remoteDH == nil {
		return nil, errors.New("im: invalid ratchet init parameters")
	}
	dhs, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhOut, err := dhs.ECDH(remoteDH)
	if err != nil {
		return nil, err
	}
	defer clear(dhOut)
	rk, cks, err := KdfRoot(sharedSecret[:32], dhOut)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev := s.sessions[peerID]; prev != nil {
		prev.Zero()
	}
	s.sessions[peerID] = &RatchetSession{
		PeerID:  peerID,
		RK:      rk,
		DHs:     dhs,
		DHr:     remoteDH,
		CKs:     cks,
		Skipped: make(map[skippedKey][]byte),
	}
	return dhs.PublicKey(), nil
}

func (s *Service) InitRatchetResponder(peerID string, sharedSecret []byte, localDH *ecdh.PrivateKey) error {
	if len(sharedSecret) < 32 || localDH == nil {
		return errors.New("im: invalid ratchet responder parameters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev := s.sessions[peerID]; prev != nil {
		prev.Zero()
	}
	s.sessions[peerID] = &RatchetSession{
		PeerID:  peerID,
		RK:      append([]byte(nil), sharedSecret[:32]...),
		DHs:     localDH,
		Skipped: make(map[skippedKey][]byte),
	}
	return nil
}

// EncryptDM encrypts a 1v1 message using the peer's Double Ratchet session.
func (s *Service) EncryptDM(peerID string, plaintext []byte) (*RatchetEnvelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[peerID]
	if !ok {
		return nil, fmt.Errorf("im: no ratchet session for %s", peerID)
	}
	nextCK, mk := KdfChain(sess.CKs)
	clear(sess.CKs)
	sess.CKs = nextCK
	defer clear(mk)

	hdr := RatchetHeader{
		V:        RatchetProtoVersion,
		DHSender: base64.RawURLEncoding.EncodeToString(sess.DHs.PublicKey().Bytes()),
		PN:       sess.PN,
		N:        sess.Ns,
	}
	sess.Ns++

	block, err := aes.NewCipher(mk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, CanonicalHeaderBytes(hdr))
	return &RatchetEnvelope{
		Hdr:    hdr,
		Nonce:  base64.RawURLEncoding.EncodeToString(nonce),
		Cipher: base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// DecryptDM decrypts an incoming Double Ratchet envelope and records the DM.
func (s *Service) DecryptDM(peerID string, env *RatchetEnvelope) ([]byte, error) {
	if env == nil || env.Hdr.V != RatchetProtoVersion {
		return nil, errors.New("im: unsupported ratchet envelope")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, errors.New("im: invalid ratchet nonce")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[peerID]
	if !ok {
		return nil, fmt.Errorf("im: no ratchet session for %s", peerID)
	}
	sk := skippedKey{dh: env.Hdr.DHSender, n: env.Hdr.N}
	if mk, found := sess.Skipped[sk]; found {
		delete(sess.Skipped, sk)
		defer clear(mk)
		return openDMWithKey(mk, env)
	}
	if sess.DHr != nil && base64.RawURLEncoding.EncodeToString(sess.DHr.Bytes()) == env.Hdr.DHSender && env.Hdr.N < sess.Nr {
		return nil, errors.New("im: duplicate DM")
	}
	dhBytes, err := base64.RawURLEncoding.DecodeString(env.Hdr.DHSender)
	if err != nil {
		return nil, err
	}
	remotePK, err := ecdh.X25519().NewPublicKey(dhBytes)
	if err != nil {
		return nil, err
	}
	if sess.DHr == nil || base64.RawURLEncoding.EncodeToString(sess.DHr.Bytes()) != env.Hdr.DHSender {
		if err := skipDMKeysLocked(sess, env.Hdr.PN); err != nil {
			return nil, err
		}
		// DH ratchet step for receive chain, then rotate send keypair.
		dhIn, err := sess.DHs.ECDH(remotePK)
		if err != nil {
			return nil, err
		}
		rk1, ckr, err := KdfRoot(sess.RK, dhIn)
		clear(dhIn)
		if err != nil {
			return nil, err
		}
		clear(sess.RK)
		clear(sess.CKr)
		sess.RK = rk1
		sess.CKr = ckr
		sess.DHr = remotePK
		sess.PN = sess.Ns
		sess.Ns = 0
		sess.Nr = 0

		nextDH, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		dhOut, err := nextDH.ECDH(remotePK)
		if err != nil {
			return nil, err
		}
		rk2, cks, err := KdfRoot(sess.RK, dhOut)
		clear(dhOut)
		if err != nil {
			return nil, err
		}
		clear(sess.RK)
		clear(sess.CKs)
		sess.RK = rk2
		sess.CKs = cks
		sess.DHs = nextDH
	}
	if err := skipDMKeysLocked(sess, env.Hdr.N); err != nil {
		return nil, err
	}
	nextCK, mk := KdfChain(sess.CKr)
	clear(sess.CKr)
	sess.CKr = nextCK
	sess.Nr++
	defer clear(mk)
	pt, err := openDMWithKey(mk, env)
	if err != nil {
		return nil, err
	}
	sentAt := time.Now().Unix()
	text := string(pt)
	s.appendDMLocked(DMRecord{PeerID: peerID, From: peerID, Text: text, SentAt: sentAt})
	if s.store != nil {
		sum := sha256.Sum256([]byte(env.Cipher))
		msgID := fmt.Sprintf("dm:%s:%s:%x", peerID, env.Hdr.DHSender, sum[:8])
		seq := uint64(env.Hdr.N) + 1
		_, _ = s.store.RecordIncoming(PersistentMessage{
			MessageID: msgID,
			ConvID:    "dm:" + peerID,
			Sender:    peerID,
			Seq:       seq,
			Text:      text,
			SentAt:    sentAt,
		})
	}
	return pt, nil
}

func skipDMKeysLocked(sess *RatchetSession, until uint32) error {
	if sess.CKr == nil || until <= sess.Nr {
		return nil
	}
	if int(until-sess.Nr)+len(sess.Skipped) > MaxRatchetSkippedKeys {
		return errors.New("im: skipped key limit exceeded")
	}
	dhKey := ""
	if sess.DHr != nil {
		dhKey = base64.RawURLEncoding.EncodeToString(sess.DHr.Bytes())
	}
	for sess.Nr < until {
		nextCK, mk := KdfChain(sess.CKr)
		clear(sess.CKr)
		sess.CKr = nextCK
		sess.Skipped[skippedKey{dh: dhKey, n: sess.Nr}] = mk
		sess.Nr++
	}
	return nil
}

func openDMWithKey(mk []byte, env *RatchetEnvelope) ([]byte, error) {
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Cipher)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(mk)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, CanonicalHeaderBytes(env.Hdr))
}

func (s *Service) appendDMLocked(rec DMRecord) {
	s.dms = append(s.dms, rec)
	s.notifyLocked()
	if len(s.dms) > s.maxMsgs {
		s.dms = s.dms[len(s.dms)-s.maxMsgs:]
	}
}

// CreateGroup creates an official encrypted group with an MLS epoch state.
func (s *Service) CreateGroup(groupID, name string) (*GroupState, error) {
	if strings.TrimSpace(groupID) == "" || strings.TrimSpace(name) == "" {
		return nil, errors.New("im: group_id and name required")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	ownerID := "local"
	var mlsGrp *MLSGroup
	if s.ident != nil {
		ownerID = s.ident.PeerID
		if pub, err := s.ident.PublicKey(); err == nil {
			if ecdhPriv, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
				mlsGrp, _ = NewMLSGroup(groupID, ownerID, ecdhPriv, pub)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.groups[groupID]; exists {
		clear(key)
		return nil, fmt.Errorf("im: group %q already exists", groupID)
	}
	g := &GroupState{
		GroupID:   groupID,
		Name:      name,
		OwnerID:   ownerID,
		Epoch:     1,
		Seq:       0, // Start at 0 so the owner's first invite (Seq=1) does not collide.
		EpochKey:  key,
		Members:   map[string]bool{ownerID: true},
		SeenIDs:   make(map[string]bool),
		MLS:       mlsGrp,
		CreatedAt: time.Now().Unix(),
	}
	s.groups[groupID] = g
	s.persistGroupsLocked()
	s.notifyLocked()
	return g, nil
}

// SealGroupMessageSigned encrypts and Ed25519-signs a GRPMSG4 group chat
// message bound to (groupID, epoch, senderPub, ciphertextHash, sentAt).
// It requires s.ident to be configured and enforces membership on private groups.
func (s *Service) SealGroupMessageSigned(groupID, sender, text string) (SignedGroupPayload, error) {
	return s.sealGroupPayloadInternal(groupID, sender, text, []byte(text), nil, nil, true)
}

// SealGroupMessage encrypts a group chat message.
// When s.ident is configured, the message is signed with GRPMSG4 (Ed25519 +
// sender-bound AAD). Private groups fail closed when s.ident is nil; the
// built-in public group falls back to legacy unsigned GRPMSG3 only when
// s.ident is nil (e.g., unit tests).
func (s *Service) SealGroupMessage(groupID, sender, text string) (uint64, string, error) {
	msg, err := s.sealGroupPayloadInternal(groupID, sender, text, []byte(text), nil, nil, false)
	if err != nil {
		return 0, "", err
	}
	return msg.Epoch, msg.Cipher, nil
}

// SealGroupImageSigned validates raw image bytes, persists them locally,
// encrypts and signs a GRPMSG4 rich payload, records it, and broadcasts it.
func (s *Service) SealGroupImageSigned(groupID, sender, caption, fileName string, raw []byte) (SignedGroupPayload, *ImageAttachment, error) {
	meta, err := ValidateAndNormalizeImage(fileName, raw)
	if err != nil {
		return SignedGroupPayload{}, nil, err
	}
	caption = strings.TrimSpace(caption)
	wire, err := encodeGroupPayload(caption, meta, raw)
	if err != nil {
		return SignedGroupPayload{}, nil, err
	}
	msg, err := s.sealGroupPayloadInternal(groupID, sender, caption, wire, meta, raw, true)
	if err != nil {
		return SignedGroupPayload{}, nil, err
	}
	return msg, meta, nil
}

// SealGroupImage validates raw image bytes, persists them locally, encrypts a
// backward-compatible rich wire payload (GRPMSG4-signed when s.ident is set),
// records the message, and broadcasts it.
func (s *Service) SealGroupImage(groupID, sender, caption, fileName string, raw []byte) (uint64, string, *ImageAttachment, error) {
	meta, err := ValidateAndNormalizeImage(fileName, raw)
	if err != nil {
		return 0, "", nil, err
	}
	caption = strings.TrimSpace(caption)
	wire, err := encodeGroupPayload(caption, meta, raw)
	if err != nil {
		return 0, "", nil, err
	}
	msg, err := s.sealGroupPayloadInternal(groupID, sender, caption, wire, meta, raw, false)
	if err != nil {
		return 0, "", nil, err
	}
	return msg.Epoch, msg.Cipher, meta, nil
}

func (s *Service) sealGroupPayloadInternal(groupID, sender, text string, wire []byte, imgMeta *ImageAttachment, imgRaw []byte, requireSigned bool) (SignedGroupPayload, error) {
	var (
		priv         ed25519.PrivateKey
		senderPubB64 string
		senderPeerID string
		signed       bool
	)
	if s.ident != nil {
		var err error
		priv, err = s.ident.PrivateKey()
		if err != nil {
			return SignedGroupPayload{}, fmt.Errorf("im: load sender private key: %w", err)
		}
		pub := priv.Public().(ed25519.PublicKey)
		senderPubB64 = base64.RawURLEncoding.EncodeToString(pub)
		senderPeerID = identity.PeerIDFromPublic(pub)
		if sender != "" && sender != senderPeerID && sender != senderPubB64 {
			return SignedGroupPayload{}, errors.New("im: sender does not match node identity")
		}
		sender = senderPeerID
		signed = true
	} else if requireSigned || groupID != PublicGroupID {
		return SignedGroupPayload{}, errors.New("im: sender identity required to sign group message")
	}

	sentAt := time.Now().Unix()
	s.mu.Lock()
	g, ok := s.groups[groupID]
	if !ok {
		s.mu.Unlock()
		return SignedGroupPayload{}, fmt.Errorf("im: unknown group %q", groupID)
	}
	if groupID != PublicGroupID {
		pub := priv.Public().(ed25519.PublicKey)
		if _, active := isActiveMemberLocked(g, pub, senderPubB64); !active {
			s.mu.Unlock()
			return SignedGroupPayload{}, fmt.Errorf("im: sender %q is not an active member of %q", sender, groupID)
		}
	}
	var (
		msg SignedGroupPayload
		err error
	)
	if signed {
		msg, err = SealGroupPayloadSigned(g.EpochKey, groupID, g.Epoch, priv, wire, sentAt)
	} else {
		var ct string
		ct, err = SealGroupPayload(g.EpochKey, groupID, g.Epoch, wire)
		msg = SignedGroupPayload{Epoch: g.Epoch, Cipher: ct, SentAt: sentAt}
	}
	if err != nil {
		s.mu.Unlock()
		return SignedGroupPayload{}, err
	}
	epoch := msg.Epoch
	if g.SeenIDs == nil {
		g.SeenIDs = make(map[string]bool)
	}
	g.SeenIDs[groupMsgDedupKey(groupID, epoch, sender, msg.Cipher)] = true
	var imgCopy *ImageAttachment
	if imgMeta != nil && len(imgRaw) > 0 {
		s.cacheMediaLocked(imgMeta.ID, imgRaw)
		c := *imgMeta
		imgCopy = &c
	}
	g.Messages = append(g.Messages, GroupMessage{
		GroupID:        groupID,
		Epoch:          epoch,
		Sender:         sender,
		SenderPub:      msg.SenderPub,
		SenderVerified: signed,
		Text:           text,
		Image:          imgCopy,
		SentAt:         sentAt,
	})
	if len(g.Messages) > s.maxMsgs {
		g.Messages = g.Messages[len(g.Messages)-s.maxMsgs:]
	}
	store := s.store
	hook := s.onGroupSend
	signedHook := s.onSignedGroupSend
	s.notifyLocked()
	s.mu.Unlock()
	if store != nil {
		if imgMeta != nil && len(imgRaw) > 0 {
			_ = store.SaveMedia(imgMeta.ID, imgRaw)
		}
		_, _ = store.RecordOutgoingGroup(groupID, sender, msg.SenderPub, signed, text, imgMeta)
	}
	if signedHook != nil {
		signedHook(groupID, sender, msg.Version, msg.Epoch, msg.Cipher, msg.SenderPub, msg.SentAt, msg.SenderSig)
	} else if hook != nil {
		hook(groupID, epoch, sender, msg.Cipher)
	}
	return msg, nil
}

// OpenSignedGroupMessage verifies and decrypts a group message payload.
// Private groups strictly require GRPMSG4 (Version==4, valid Ed25519 sender
// signature, sender-bound AAD, frame.From cross-check, and active membership).
// The built-in public group also strictly verifies any GRPMSG4-tagged or
// signed message with no downgrade; purely legacy unsigned GRPMSG3 messages
// (Version==0, empty SenderPub/SenderSig) are accepted only on "public" during
// transition and recorded with SenderVerified=false.
func (s *Service) OpenSignedGroupMessage(groupID, claimedFrom string, msg SignedGroupPayload) (string, error) {
	isPublic := groupID == PublicGroupID
	hasSigFields := msg.Version != 0 || msg.SenderPub != "" || msg.SenderSig != ""
	if !isPublic || hasSigFields {
		if msg.Version != GroupCryptoVersion {
			return "", fmt.Errorf("im: group %q requires GRPMSG4 signed message", groupID)
		}
		pub, err := VerifyGroupCipherSig(msg.SenderPub, msg.SenderSig, groupID, msg.Epoch, msg.Cipher, msg.SentAt)
		if err != nil {
			return "", err
		}
		derivedPeerID := identity.PeerIDFromPublic(pub)
		if claimedFrom != "" && claimedFrom != derivedPeerID && claimedFrom != msg.SenderPub {
			return "", errors.New("im: frame sender does not match signing key")
		}
		return s.openVerifiedGroupMessage(groupID, msg, pub, derivedPeerID, true)
	}
	// Legacy unsigned public-group transition path (GRPMSG3).
	return s.openLegacyPublicGroupMessage(msg.Epoch, claimedFrom, msg.Cipher)
}

func (s *Service) openVerifiedGroupMessage(groupID string, msg SignedGroupPayload, pub ed25519.PublicKey, derivedPeerID string, verified bool) (string, error) {
	s.mu.Lock()
	g, ok := s.groups[groupID]
	if !ok {
		s.mu.Unlock()
		return "", fmt.Errorf("im: unknown group %q", groupID)
	}
	sender := derivedPeerID
	if groupID != PublicGroupID {
		var active bool
		sender, active = isActiveMemberLocked(g, pub, msg.SenderPub)
		if !active {
			s.mu.Unlock()
			return "", fmt.Errorf("im: sender %q is not an active member of %q", sender, groupID)
		}
	}
	if msg.Epoch != g.Epoch {
		s.mu.Unlock()
		return "", fmt.Errorf("im: epoch mismatch got %d want %d", msg.Epoch, g.Epoch)
	}
	pt, _, err := OpenGroupPayloadSigned(g.EpochKey, groupID, msg.Epoch, msg)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	return s.recordOpenedGroupMessageLocked(g, groupID, msg.Epoch, sender, msg.SenderPub, verified, msg.Cipher, msg.SentAt, pt), nil
}

func (s *Service) openLegacyPublicGroupMessage(epoch uint64, sender, ctB64 string) (string, error) {
	s.mu.Lock()
	g, ok := s.groups[PublicGroupID]
	if !ok {
		s.mu.Unlock()
		return "", fmt.Errorf("im: unknown group %q", PublicGroupID)
	}
	if epoch != g.Epoch {
		s.mu.Unlock()
		return "", fmt.Errorf("im: epoch mismatch got %d want %d", epoch, g.Epoch)
	}
	pt, err := OpenGroupPayload(g.EpochKey, PublicGroupID, epoch, ctB64)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	return s.recordOpenedGroupMessageLocked(g, PublicGroupID, epoch, sender, "", false, ctB64, 0, pt), nil
}

func (s *Service) recordOpenedGroupMessageLocked(g *GroupState, groupID string, epoch uint64, sender, senderPub string, senderVerified bool, ctB64 string, sentAt int64, pt []byte) string {
	text, imgMeta, imgRaw := decodeGroupPayload(pt)
	if g.SeenIDs == nil {
		g.SeenIDs = make(map[string]bool)
	}
	dedupKey := groupMsgDedupKey(groupID, epoch, sender, ctB64)
	if g.SeenIDs[dedupKey] {
		s.mu.Unlock()
		return text
	}
	g.SeenIDs[dedupKey] = true
	var imgCopy *ImageAttachment
	if imgMeta != nil && len(imgRaw) > 0 {
		s.cacheMediaLocked(imgMeta.ID, imgRaw)
		c := *imgMeta
		imgCopy = &c
	}
	if sentAt == 0 {
		sentAt = time.Now().Unix()
	}
	g.Messages = append(g.Messages, GroupMessage{
		GroupID:        groupID,
		Epoch:          epoch,
		Sender:         sender,
		SenderPub:      senderPub,
		SenderVerified: senderVerified,
		Text:           text,
		Image:          imgCopy,
		SentAt:         sentAt,
	})
	if len(g.Messages) > s.maxMsgs {
		g.Messages = g.Messages[len(g.Messages)-s.maxMsgs:]
	}
	store := s.store
	s.notifyLocked()
	s.mu.Unlock()
	if store != nil {
		if imgMeta != nil && len(imgRaw) > 0 {
			_ = store.SaveMedia(imgMeta.ID, imgRaw)
		}
		ctSum := sha256.Sum256([]byte(ctB64))
		msgID := fmt.Sprintf("%s:%x", makeMessageID(groupID, sender, epoch), ctSum[:8])
		_, _ = store.RecordIncoming(PersistentMessage{
			MessageID:      msgID,
			ConvID:         groupID,
			Sender:         sender,
			SenderPub:      senderPub,
			SenderVerified: senderVerified,
			Seq:            epoch,
			Text:           text,
			Image:          imgMeta,
			SentAt:         sentAt,
		})
	}
	return text
}

// OpenGroupMessage decrypts a legacy unsigned GRPMSG3 group message.
// Private groups reject unsigned payloads (SALP-H3); callers for private groups
// must use OpenSignedGroupMessage with GRPMSG4. The built-in public group keeps
// legacy transition compatibility and records SenderVerified=false.
func (s *Service) OpenGroupMessage(groupID string, epoch uint64, sender, ctB64 string) (string, error) {
	if groupID != PublicGroupID {
		return "", fmt.Errorf("im: group %q requires GRPMSG4 signed message", groupID)
	}
	return s.openLegacyPublicGroupMessage(epoch, sender, ctB64)
}

// RevokeGroupMember removes memberID from a private group, zeroes the old
// epoch key, rotates to a fresh 32-byte epoch key, and advances Epoch/Seq so
// revoked members can no longer decrypt or send messages in subsequent epochs.
func (s *Service) RevokeGroupMember(groupID, memberID string) (uint64, error) {
	groupID = strings.TrimSpace(groupID)
	memberID = strings.TrimSpace(memberID)
	if groupID == "" || groupID == PublicGroupID {
		return 0, errors.New("im: cannot revoke members from public group")
	}
	if memberID == "" {
		return 0, errors.New("im: member_id required")
	}
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[groupID]
	if !ok {
		clear(newKey)
		return 0, fmt.Errorf("im: unknown group %q", groupID)
	}
	if memberIDsEquivalent(memberID, g.OwnerID) {
		clear(newKey)
		return 0, errors.New("im: cannot revoke group owner")
	}
	found := false
	for existing := range g.Members {
		if memberIDsEquivalent(existing, memberID) {
			delete(g.Members, existing)
			found = true
		}
	}
	if !found {
		clear(newKey)
		return 0, fmt.Errorf("im: member %q not in group %q", memberID, groupID)
	}
	clear(g.EpochKey)
	g.EpochKey = newKey
	g.Epoch++
	g.Seq++
	s.persistGroupsLocked()
	s.notifyLocked()
	return g.Epoch, nil
}

// Serve handles one inbound /salp/official/im/1.0 or /salp/official/group/1.0
// stream bridged via BuiltinRuntime.
func (s *Service) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	r := bufio.NewReader(io.LimitReader(conn, 4<<20))
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 || n > 2<<20 {
			return errors.New("im: invalid frame size")
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}
		var frame StreamFrame
		if err := json.Unmarshal(raw, &frame); err != nil {
			return err
		}
		resp := s.handleFrame(frame)
		respRaw, _ := json.Marshal(resp)
		var outLen [4]byte
		binary.BigEndian.PutUint32(outLen[:], uint32(len(respRaw)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return err
		}
		if _, err := conn.Write(respRaw); err != nil {
			return err
		}
	}
}

// WriteStreamFrame sends one length-prefixed StreamFrame over conn and reads the response.
func WriteStreamFrame(conn net.Conn, frame StreamFrame) (map[string]any, error) {
	raw, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > 2<<20 {
		return nil, errors.New("im: oversized response")
	}
	respRaw := make([]byte, n)
	if _, err := io.ReadFull(conn, respRaw); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(respRaw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) handleFrame(frame StreamFrame) map[string]any {
	switch frame.Type {
	case "dm":
		var env RatchetEnvelope
		if err := json.Unmarshal(frame.Payload, &env); err == nil && env.Hdr.V == RatchetProtoVersion {
			if _, derr := s.DecryptDM(frame.From, &env); derr == nil {
				return map[string]any{"ok": true, "decrypted": true}
			}
		}
		return map[string]any{"ok": false, "error": "undecryptable dm"}
	case "group_msg":
		var msg SignedGroupPayload
		if err := json.Unmarshal(frame.Payload, &msg); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		pt, err := s.OpenSignedGroupMessage(frame.GroupID, frame.From, msg)
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return map[string]any{"ok": true, "preview": TruncateMsgPreview(pt)}
	case "group_invite":
		var inv GroupInvite
		if err := json.Unmarshal(frame.Payload, &inv); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		if err := s.acceptGroupInvite(inv); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return map[string]any{"ok": true, "group_id": inv.GroupID}
	default:
		return map[string]any{"ok": false, "error": "unknown frame type"}
	}
}

func (s *Service) acceptGroupInvite(inv GroupInvite) error {
	if inv.GroupID == "" || inv.GroupID == PublicGroupID {
		return errors.New("im: cannot overwrite built-in public group")
	}
	if inv.Epoch == 0 || inv.Seq == 0 || strings.TrimSpace(inv.EventID) == "" {
		return errors.New("im: invalid invite metadata")
	}
	ownerBytes, err := base64.RawURLEncoding.DecodeString(inv.OwnerPub)
	if err != nil || len(ownerBytes) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(ownerBytes) != inv.OwnerPub {
		return errors.New("im: invalid invite owner pubkey")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(inv.Sig)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("im: invalid invite signature encoding")
	}
	digest := GroupInviteDigestV2(inv)
	if !ed25519.Verify(ed25519.PublicKey(ownerBytes), digest[:], sigBytes) {
		return errors.New("im: invalid invite signature")
	}
	key, err := base64.RawURLEncoding.DecodeString(inv.EpochKey)
	if err != nil || len(key) != 32 {
		return errors.New("im: invalid invite epoch key")
	}
	ownerPeerID := identity.PeerIDFromPublic(ed25519.PublicKey(ownerBytes))
	targetID := strings.TrimSpace(inv.TargetPub)
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, exists := s.groups[inv.GroupID]; exists {
		if g.OwnerID != inv.OwnerPub && g.OwnerID != ownerPeerID {
			return errors.New("im: invite signer is not group owner")
		}
		if g.SeenIDs[inv.EventID] || inv.Seq <= g.Seq {
			return errors.New("im: replayed group invite")
		}
		if inv.Epoch < g.Epoch {
			return errors.New("im: invite epoch rollback rejected")
		}
		g.SeenIDs[inv.EventID] = true
		g.Epoch = inv.Epoch
		g.Seq = inv.Seq
		if strings.TrimSpace(inv.Name) != "" {
			g.Name = inv.Name
		}
		g.EpochKey = key
		if g.Members == nil {
			g.Members = make(map[string]bool)
		}
		if targetID != "" {
			g.Members[targetID] = true
		}
		s.persistGroupsLocked()
		s.notifyLocked()
		return nil
	}
	members := map[string]bool{inv.OwnerPub: true}
	if targetID != "" {
		members[targetID] = true
	}
	s.groups[inv.GroupID] = &GroupState{
		GroupID:   inv.GroupID,
		Name:      inv.Name,
		OwnerID:   inv.OwnerPub,
		Epoch:     inv.Epoch,
		Seq:       inv.Seq,
		EpochKey:  key,
		Members:   members,
		SeenIDs:   map[string]bool{inv.EventID: true},
		CreatedAt: time.Now().Unix(),
	}
	s.persistGroupsLocked()
	s.notifyLocked()
	return nil
}

// GroupEpochKey returns a defensive copy of the symmetric 32-byte key for
// groupID when epoch matches the group's current epoch.
func (s *Service) GroupEpochKey(groupID string, epoch uint64) ([]byte, bool) {
	groupID = strings.TrimSpace(groupID)
	if groupID == "" || epoch == 0 {
		return nil, false
	}
	s.mu.RLock()
	g, ok := s.groups[groupID]
	if !ok || g.Epoch != epoch || len(g.EpochKey) != 32 {
		s.mu.RUnlock()
		return nil, false
	}
	out := make([]byte, len(g.EpochKey))
	copy(out, g.EpochKey)
	s.mu.RUnlock()
	return out, true
}

// ConfigureStore attaches a durable on-disk MessageStore to the IM service so
// sequenced messages, private group metadata, DMs, media, ACKs, and retry queues
// survive process restarts.
func (s *Service) ConfigureStore(dir string) error {
	store, err := OpenMessageStore(dir)
	if err != nil {
		return err
	}
	savedGroups, _ := store.LoadGroups()
	s.mu.Lock()
	s.store = store
	for _, pg := range savedGroups {
		if pg.GroupID == "" || pg.GroupID == PublicGroupID {
			continue
		}
		if _, exists := s.groups[pg.GroupID]; exists {
			continue
		}
		key, err := base64.RawURLEncoding.DecodeString(pg.EpochKey)
		if err != nil || len(key) != 32 {
			continue
		}
		members := make(map[string]bool, len(pg.Members))
		for _, id := range pg.Members {
			if id != "" {
				members[id] = true
			}
		}
		s.groups[pg.GroupID] = &GroupState{
			GroupID:   pg.GroupID,
			Name:      pg.Name,
			OwnerID:   pg.OwnerID,
			Epoch:     pg.Epoch,
			Seq:       pg.Seq,
			EpochKey:  key,
			Members:   members,
			SeenIDs:   make(map[string]bool),
			CreatedAt: pg.CreatedAt,
		}
	}
	for _, g := range s.groups {
		if g.SeenIDs == nil {
			g.SeenIDs = make(map[string]bool)
		}
		persisted := store.Messages(g.GroupID)
		if len(persisted) == 0 {
			continue
		}
		type existingKey struct {
			sender string
			text   string
			imgID  string
			sentAt int64
		}
		existing := make(map[existingKey]bool, len(g.Messages))
		for _, m := range g.Messages {
			imgID := ""
			if m.Image != nil {
				imgID = m.Image.ID
			}
			existing[existingKey{sender: m.Sender, text: m.Text, imgID: imgID, sentAt: m.SentAt}] = true
		}
		for _, pm := range persisted {
			imgID := ""
			var imgCopy *ImageAttachment
			if pm.Image != nil {
				c := *pm.Image
				c.DataB64 = ""
				imgID = c.ID
				imgCopy = &c
			}
			k := existingKey{sender: pm.Sender, text: pm.Text, imgID: imgID, sentAt: pm.SentAt}
			if existing[k] {
				continue
			}
			existing[k] = true
			g.Messages = append(g.Messages, GroupMessage{
				GroupID:        g.GroupID,
				Epoch:          g.Epoch,
				Sender:         pm.Sender,
				SenderPub:      pm.SenderPub,
				SenderVerified: pm.SenderVerified,
				Text:           pm.Text,
				Image:          imgCopy,
				SentAt:         pm.SentAt,
			})
		}
		sort.SliceStable(g.Messages, func(i, j int) bool {
			return g.Messages[i].SentAt < g.Messages[j].SentAt
		})
		if len(g.Messages) > s.maxMsgs {
			g.Messages = g.Messages[len(g.Messages)-s.maxMsgs:]
		}
	}
	type dmKey struct {
		peerID string
		from   string
		text   string
		sentAt int64
	}
	existingDMs := make(map[dmKey]bool, len(s.dms))
	for _, d := range s.dms {
		existingDMs[dmKey{peerID: d.PeerID, from: d.From, text: d.Text, sentAt: d.SentAt}] = true
	}
	for _, pm := range store.Messages("") {
		if !strings.HasPrefix(pm.ConvID, "dm:") {
			continue
		}
		peerID := strings.TrimPrefix(pm.ConvID, "dm:")
		if peerID == "" {
			continue
		}
		k := dmKey{peerID: peerID, from: pm.Sender, text: pm.Text, sentAt: pm.SentAt}
		if existingDMs[k] {
			continue
		}
		existingDMs[k] = true
		var imgCopy *ImageAttachment
		if pm.Image != nil {
			c := *pm.Image
			c.DataB64 = ""
			imgCopy = &c
		}
		s.dms = append(s.dms, DMRecord{
			PeerID: peerID,
			From:   pm.Sender,
			Text:   pm.Text,
			Image:  imgCopy,
			SentAt: pm.SentAt,
		})
	}
	sort.SliceStable(s.dms, func(i, j int) bool {
		return s.dms[i].SentAt < s.dms[j].SentAt
	})
	if len(s.dms) > s.maxMsgs {
		s.dms = s.dms[len(s.dms)-s.maxMsgs:]
	}
	s.notifyLocked()
	s.mu.Unlock()
	return nil
}

// Store returns the attached durable MessageStore, or nil if persistence is not enabled.
func (s *Service) Store() *MessageStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.store
}

// ServeHTTP serves the official IM & Group plugin workspace mounted at /p/im/.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/p/im")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/api/state" && r.Method == http.MethodGet:
		s.mu.RLock()
		groups := make([]*GroupState, 0, len(s.groups))
		for _, g := range s.groups {
			groups = append(groups, g)
		}
		sort.Slice(groups, func(i, j int) bool { return groups[i].GroupID < groups[j].GroupID })
		dms := append([]DMRecord(nil), s.dms...)
		writeIMJSON(w, map[string]any{"dms": dms, "groups": groups})
		s.mu.RUnlock()
	case path == "/api/groups/create" && r.Method == http.MethodPost:
		var req struct {
			GroupID string `json:"group_id"`
			Name    string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		g, err := s.CreateGroup(req.GroupID, req.Name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.RLock()
		writeIMJSON(w, map[string]any{"ok": true, "group": g})
		s.mu.RUnlock()
	case path == "/api/groups/send" && r.Method == http.MethodPost:
		var req struct {
			GroupID string `json:"group_id"`
			Text    string `json:"text"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		req.GroupID = strings.TrimSpace(req.GroupID)
		req.Text = strings.TrimSpace(req.Text)
		if req.GroupID == "" || req.Text == "" {
			http.Error(w, "group_id and text required", http.StatusBadRequest)
			return
		}
		sender := "local"
		if s.ident != nil {
			sender = s.ident.PeerID
		}
		ep, ct, err := s.SealGroupMessage(req.GroupID, sender, req.Text)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeIMJSON(w, map[string]any{"ok": true, "epoch": ep, "cipher": ct})
	case path == "/api/groups/send-image" && r.Method == http.MethodPost:
		var req struct {
			GroupID  string `json:"group_id"`
			FileName string `json:"file_name"`
			Caption  string `json:"caption"`
			DataB64  string `json:"data_base64"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		req.GroupID = strings.TrimSpace(req.GroupID)
		if req.GroupID == "" || strings.TrimSpace(req.DataB64) == "" {
			http.Error(w, "group_id and data_base64 required", http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.DataB64)
		if err != nil {
			http.Error(w, "invalid base64 image data", http.StatusBadRequest)
			return
		}
		sender := "local"
		if s.ident != nil {
			sender = s.ident.PeerID
		}
		ep, ct, meta, err := s.SealGroupImage(req.GroupID, sender, req.Caption, req.FileName, raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeIMJSON(w, map[string]any{"ok": true, "epoch": ep, "cipher": ct, "image": meta})
	case strings.HasPrefix(path, "/api/media/") && r.Method == http.MethodGet:
		id := strings.TrimPrefix(path, "/api/media/")
		if !isValidMediaID(id) {
			http.Error(w, "invalid media id", http.StatusBadRequest)
			return
		}
		data, err := s.loadMedia(id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		mime := http.DetectContentType(data)
		if mime == "application/octet-stream" {
			mime = "image/png"
		}
		w.Header().Set("Content-Type", mime)
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(data)
	case path == "/api/store/messages" && r.Method == http.MethodGet:
		store := s.Store()
		if store == nil {
			http.Error(w, "message store not configured", http.StatusServiceUnavailable)
			return
		}
		convID := r.URL.Query().Get("conv_id")
		msgs := store.Messages(convID)
		writeIMJSON(w, map[string]any{
			"ok":              true,
			"messages":        msgs,
			"confirmed_count": store.ConfirmedCount(convID),
		})
	case path == "/api/store/retries" && r.Method == http.MethodGet:
		store := s.Store()
		if store == nil {
			http.Error(w, "message store not configured", http.StatusServiceUnavailable)
			return
		}
		writeIMJSON(w, map[string]any{"ok": true, "pending": store.PendingRetries(3)})
	case path == "/api/store/ack" && r.Method == http.MethodPost:
		store := s.Store()
		if store == nil {
			http.Error(w, "message store not configured", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			MessageID string `json:"message_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || strings.TrimSpace(req.MessageID) == "" {
			http.Error(w, "invalid ack json", http.StatusBadRequest)
			return
		}
		if err := store.Ack(req.MessageID); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeIMJSON(w, map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func writeIMJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

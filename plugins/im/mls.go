package im

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// MLSCipherSuite identifies Salp's RFC 9420 aligned group ciphersuite.
const MLSCipherSuite = "MLS_128_DHKEMX25519_AES256GCM_SHA256_Ed25519"

// MLSLeaf represents a group member in the MLS ratchet tree.
type MLSLeaf struct {
	MemberID   string `json:"member_id"`
	LeafIndex  uint32 `json:"leaf_index"`
	ECDHPub    []byte `json:"ecdh_pub"`
	Ed25519Pub []byte `json:"ed25519_pub"`
}

// MLSCommit records a signed group membership / epoch transition.
type MLSCommit struct {
	GroupID        string    `json:"group_id"`
	Epoch          uint64    `json:"epoch"`
	CommitterID    string    `json:"committer_id"`
	Action         string    `json:"action"` // "add" | "remove" | "update"
	TargetID       string    `json:"target_id"`
	NewTreeHash    string    `json:"new_tree_hash"`
	Confirmation   []byte    `json:"confirmation"`
	CommitterSig   []byte    `json:"committer_sig"`
	EncryptedSeeds [][]byte  `json:"encrypted_seeds,omitempty"`
	Leaves         []MLSLeaf `json:"leaves"`
}

// MLSEpochSecrets holds derived RFC 9420 epoch secrets for one epoch.
type MLSEpochSecrets struct {
	Epoch             uint64
	InitSecret        [32]byte
	EpochSecret       [32]byte
	ApplicationSecret [32]byte
	ConfirmationKey   [32]byte
}

func (s *MLSEpochSecrets) Zero() {
	if s == nil {
		return
	}
	clear(s.InitSecret[:])
	clear(s.EpochSecret[:])
	clear(s.ApplicationSecret[:])
	clear(s.ConfirmationKey[:])
}

// MLSExpandLabel implements RFC 9420 / TLS 1.3 ExpandWithLabel("MLS 1.0 " + label).
func MLSExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "MLS 1.0 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(length))
	info = append(info, l[:]...)
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func deriveMLSEpochSecrets(epoch uint64, prevInitSecret, commitSecret, groupContext []byte) (*MLSEpochSecrets, error) {
	joinerSecret, err := hkdf.Extract(sha256.New, commitSecret, prevInitSecret)
	if err != nil {
		return nil, err
	}
	defer clear(joinerSecret)
	epochSecret, err := hkdf.Extract(sha256.New, groupContext, joinerSecret)
	if err != nil {
		return nil, err
	}
	appSecret, err := MLSExpandLabel(epochSecret, "application", groupContext, 32)
	if err != nil {
		clear(epochSecret)
		return nil, err
	}
	confKey, err := MLSExpandLabel(epochSecret, "confirm", groupContext, 32)
	if err != nil {
		clear(epochSecret)
		clear(appSecret)
		return nil, err
	}
	nextInit, err := MLSExpandLabel(epochSecret, "init", groupContext, 32)
	if err != nil {
		clear(epochSecret)
		clear(appSecret)
		clear(confKey)
		return nil, err
	}
	out := &MLSEpochSecrets{Epoch: epoch}
	copy(out.EpochSecret[:], epochSecret)
	copy(out.ApplicationSecret[:], appSecret)
	copy(out.ConfirmationKey[:], confKey)
	copy(out.InitSecret[:], nextInit)
	clear(epochSecret)
	clear(appSecret)
	clear(confKey)
	clear(nextInit)
	return out, nil
}

// MLSGroup maintains an RFC 9420 aligned group epoch state with strict forward
// secrecy (old epoch secrets zeroed on advance) and rollback rejection.
type MLSGroup struct {
	mu      sync.RWMutex
	GroupID string
	Epoch   uint64
	SelfID  string
	SelfKey *ecdh.PrivateKey
	Leaves  map[string]MLSLeaf
	Secrets *MLSEpochSecrets
}

// NewMLSGroup creates epoch 0 of an MLS group anchored to the creator leaf.
func NewMLSGroup(groupID, selfID string, selfECDH *ecdh.PrivateKey, selfEdPub ed25519.PublicKey) (*MLSGroup, error) {
	if groupID == "" || selfID == "" || selfECDH == nil || len(selfEdPub) != ed25519.PublicKeySize {
		return nil, errors.New("im/mls: invalid group parameters")
	}
	var initSeed [32]byte
	if _, err := rand.Read(initSeed[:]); err != nil {
		return nil, err
	}
	g := &MLSGroup{
		GroupID: groupID,
		Epoch:   0,
		SelfID:  selfID,
		SelfKey: selfECDH,
		Leaves: map[string]MLSLeaf{
			selfID: {
				MemberID:   selfID,
				LeafIndex:  0,
				ECDHPub:    append([]byte(nil), selfECDH.PublicKey().Bytes()...),
				Ed25519Pub: append([]byte(nil), selfEdPub...),
			},
		},
	}
	ctx := g.groupContextLocked(0)
	sec, err := deriveMLSEpochSecrets(0, initSeed[:], initSeed[:], ctx)
	clear(initSeed[:])
	if err != nil {
		return nil, err
	}
	g.Secrets = sec
	return g, nil
}

func (g *MLSGroup) sortedLeavesLocked() []MLSLeaf {
	out := make([]MLSLeaf, 0, len(g.Leaves))
	for _, l := range g.Leaves {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MemberID < out[j].MemberID })
	for i := range out {
		out[i].LeafIndex = uint32(i)
	}
	return out
}

func (g *MLSGroup) treeHashLocked() string {
	h := sha256.New()
	for _, l := range g.sortedLeavesLocked() {
		_, _ = h.Write([]byte(l.MemberID))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(l.ECDHPub)
		_, _ = h.Write(l.Ed25519Pub)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (g *MLSGroup) groupContextLocked(epoch uint64) []byte {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], epoch)
	h := sha256.New()
	_, _ = h.Write([]byte(MLSCipherSuite))
	_, _ = h.Write([]byte(g.GroupID))
	_, _ = h.Write(e[:])
	_, _ = h.Write([]byte(g.treeHashLocked()))
	return h.Sum(nil)
}

func canonicalMLSCommitBytes(c *MLSCommit) []byte {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], c.Epoch)
	h := sha256.New()
	_, _ = h.Write([]byte("MLSCOMMIT1:"))
	_, _ = h.Write([]byte(c.GroupID))
	_, _ = h.Write(e[:])
	_, _ = h.Write([]byte(c.CommitterID))
	_, _ = h.Write([]byte(c.Action))
	_, _ = h.Write([]byte(c.TargetID))
	_, _ = h.Write([]byte(c.NewTreeHash))
	_, _ = h.Write(c.Confirmation)
	return h.Sum(nil)
}

// AddMember commits a new leaf to the MLS group, advancing the epoch and
// returning the signed commit plus a Welcome secret wrapped for the joiner.
func (g *MLSGroup) AddMember(memberID string, ecdhPub []byte, edPub ed25519.PublicKey, signerPriv ed25519.PrivateKey) (*MLSCommit, []byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if memberID == "" || len(ecdhPub) == 0 || len(edPub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("im/mls: invalid member")
	}
	if _, exists := g.Leaves[memberID]; exists {
		return nil, nil, fmt.Errorf("im/mls: member %q already in group", memberID)
	}
	if _, err := ecdh.X25519().NewPublicKey(ecdhPub); err != nil {
		return nil, nil, err
	}
	g.Leaves[memberID] = MLSLeaf{
		MemberID:   memberID,
		ECDHPub:    append([]byte(nil), ecdhPub...),
		Ed25519Pub: append([]byte(nil), edPub...),
	}
	commitSecret := make([]byte, 32)
	if _, err := rand.Read(commitSecret); err != nil {
		return nil, nil, err
	}
	defer clear(commitSecret)
	nextEpoch := g.Epoch + 1
	ctx := g.groupContextLocked(nextEpoch)
	nextSec, err := deriveMLSEpochSecrets(nextEpoch, g.Secrets.InitSecret[:], commitSecret, ctx)
	if err != nil {
		return nil, nil, err
	}
	mac := hmac.New(sha256.New, nextSec.ConfirmationKey[:])
	_, _ = mac.Write(ctx)
	conf := mac.Sum(nil)
	commit := &MLSCommit{
		GroupID:      g.GroupID,
		Epoch:        nextEpoch,
		CommitterID:  g.SelfID,
		Action:       "add",
		TargetID:     memberID,
		NewTreeHash:  g.treeHashLocked(),
		Confirmation: conf,
		Leaves:       g.sortedLeavesLocked(),
	}
	commit.CommitterSig = ed25519.Sign(signerPriv, canonicalMLSCommitBytes(commit))

	// Wrap welcome material with ECDH(self, joiner).
	joinerPK, _ := ecdh.X25519().NewPublicKey(ecdhPub)
	shared, err := g.SelfKey.ECDH(joinerPK)
	if err != nil {
		nextSec.Zero()
		return nil, nil, err
	}
	defer clear(shared)
	wrapKey, err := MLSExpandLabel(shared, "welcome", ctx, 32)
	if err != nil {
		nextSec.Zero()
		return nil, nil, err
	}
	defer clear(wrapKey)
	welcomePayload := append(append([]byte(nil), nextSec.EpochSecret[:]...), nextSec.InitSecret[:]...)
	welcomeBlob, err := sealAESGCMBytes(wrapKey, ctx, welcomePayload)
	clear(welcomePayload)
	if err != nil {
		nextSec.Zero()
		return nil, nil, err
	}
	g.Secrets.Zero()
	g.Secrets = nextSec
	g.Epoch = nextEpoch
	return commit, welcomeBlob, nil
}

// RemoveMember evicts memberID, rotates the committer's leaf keypair, advances
// the epoch with fresh entropy, and zeroes the previous epoch secrets so the
// removed member cannot read any future messages (post-compromise security).
func (g *MLSGroup) RemoveMember(memberID string, signerPriv ed25519.PrivateKey) (*MLSCommit, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if memberID == g.SelfID {
		return nil, errors.New("im/mls: cannot remove self")
	}
	if _, ok := g.Leaves[memberID]; !ok {
		return nil, fmt.Errorf("im/mls: member %q not in group", memberID)
	}
	delete(g.Leaves, memberID)
	newKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	g.SelfKey = newKey
	selfLeaf := g.Leaves[g.SelfID]
	selfLeaf.ECDHPub = append([]byte(nil), newKey.PublicKey().Bytes()...)
	g.Leaves[g.SelfID] = selfLeaf

	commitSecret := make([]byte, 32)
	if _, err := rand.Read(commitSecret); err != nil {
		return nil, err
	}
	defer clear(commitSecret)
	nextEpoch := g.Epoch + 1
	ctx := g.groupContextLocked(nextEpoch)
	nextSec, err := deriveMLSEpochSecrets(nextEpoch, g.Secrets.InitSecret[:], commitSecret, ctx)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, nextSec.ConfirmationKey[:])
	_, _ = mac.Write(ctx)
	commit := &MLSCommit{
		GroupID:      g.GroupID,
		Epoch:        nextEpoch,
		CommitterID:  g.SelfID,
		Action:       "remove",
		TargetID:     memberID,
		NewTreeHash:  g.treeHashLocked(),
		Confirmation: mac.Sum(nil),
		Leaves:       g.sortedLeavesLocked(),
	}
	commit.CommitterSig = ed25519.Sign(signerPriv, canonicalMLSCommitBytes(commit))
	g.Secrets.Zero()
	g.Secrets = nextSec
	g.Epoch = nextEpoch
	return commit, nil
}

// JoinFromWelcome initializes a member's MLSGroup from a commit and encrypted welcome blob.
func JoinFromWelcome(selfID string, selfECDH *ecdh.PrivateKey, selfEdPub ed25519.PublicKey, commit *MLSCommit, welcomeBlob []byte) (*MLSGroup, error) {
	if commit == nil || selfECDH == nil {
		return nil, errors.New("im/mls: nil commit or key")
	}
	var committerLeaf *MLSLeaf
	var selfPresent bool
	leaves := make(map[string]MLSLeaf, len(commit.Leaves))
	for _, l := range commit.Leaves {
		leaves[l.MemberID] = l
		if l.MemberID == commit.CommitterID {
			cp := l
			committerLeaf = &cp
		}
		if l.MemberID == selfID {
			selfPresent = true
		}
	}
	if committerLeaf == nil || !selfPresent {
		return nil, errors.New("im/mls: committer or self leaf missing")
	}
	if !ed25519.Verify(committerLeaf.Ed25519Pub, canonicalMLSCommitBytes(commit), commit.CommitterSig) {
		return nil, errors.New("im/mls: invalid commit signature")
	}
	g := &MLSGroup{
		GroupID: commit.GroupID,
		Epoch:   commit.Epoch,
		SelfID:  selfID,
		SelfKey: selfECDH,
		Leaves:  leaves,
	}
	if g.treeHashLocked() != commit.NewTreeHash {
		return nil, errors.New("im/mls: tree hash mismatch")
	}
	ctx := g.groupContextLocked(commit.Epoch)
	commPK, err := ecdh.X25519().NewPublicKey(committerLeaf.ECDHPub)
	if err != nil {
		return nil, err
	}
	shared, err := selfECDH.ECDH(commPK)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	wrapKey, err := MLSExpandLabel(shared, "welcome", ctx, 32)
	if err != nil {
		return nil, err
	}
	defer clear(wrapKey)
	plain, err := openAESGCMBytes(wrapKey, ctx, welcomeBlob)
	if err != nil || len(plain) != 64 {
		return nil, errors.New("im/mls: invalid welcome decryption")
	}
	defer clear(plain)
	epochSecret := plain[:32]
	initSecret := plain[32:64]
	appSecret, err := MLSExpandLabel(epochSecret, "application", ctx, 32)
	if err != nil {
		return nil, err
	}
	confKey, err := MLSExpandLabel(epochSecret, "confirm", ctx, 32)
	if err != nil {
		clear(appSecret)
		return nil, err
	}
	mac := hmac.New(sha256.New, confKey)
	_, _ = mac.Write(ctx)
	if !hmac.Equal(mac.Sum(nil), commit.Confirmation) {
		clear(appSecret)
		clear(confKey)
		return nil, errors.New("im/mls: confirmation tag mismatch")
	}
	sec := &MLSEpochSecrets{Epoch: commit.Epoch}
	copy(sec.EpochSecret[:], epochSecret)
	copy(sec.InitSecret[:], initSecret)
	copy(sec.ApplicationSecret[:], appSecret)
	copy(sec.ConfirmationKey[:], confKey)
	clear(appSecret)
	clear(confKey)
	g.Secrets = sec
	return g, nil
}

// ValidateCommit verifies a commit signature and rejects epoch rollback or tree tampering.
func (g *MLSGroup) ValidateCommit(commit *MLSCommit) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if commit == nil {
		return errors.New("im/mls: nil commit")
	}
	if commit.GroupID != g.GroupID {
		return errors.New("im/mls: group id mismatch")
	}
	if commit.Epoch <= g.Epoch {
		return fmt.Errorf("im/mls: epoch rollback rejected (got %d <= current %d)", commit.Epoch, g.Epoch)
	}
	committer, ok := g.Leaves[commit.CommitterID]
	if !ok {
		return errors.New("im/mls: unknown committer")
	}
	if !ed25519.Verify(committer.Ed25519Pub, canonicalMLSCommitBytes(commit), commit.CommitterSig) {
		return errors.New("im/mls: invalid commit signature")
	}
	return nil
}

// SealApplication encrypts an application message under the current epoch's
// MLS ApplicationSecret, bound to groupID, epoch, and senderID.
func (g *MLSGroup) SealApplication(senderID string, plaintext []byte) (uint64, []byte, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if _, ok := g.Leaves[senderID]; !ok {
		return 0, nil, fmt.Errorf("im/mls: sender %q is not a group member", senderID)
	}
	aad := []byte(fmt.Sprintf("MLSAPP1:%s:%d:%s", g.GroupID, g.Epoch, senderID))
	ct, err := sealAESGCMBytes(g.Secrets.ApplicationSecret[:], aad, plaintext)
	return g.Epoch, ct, err
}

// OpenApplication decrypts an epoch application message and rejects mismatched epochs or non-members.
func (g *MLSGroup) OpenApplication(epoch uint64, senderID string, ciphertext []byte) ([]byte, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if epoch != g.Epoch {
		return nil, fmt.Errorf("im/mls: epoch mismatch got %d want %d", epoch, g.Epoch)
	}
	if _, ok := g.Leaves[senderID]; !ok {
		return nil, fmt.Errorf("im/mls: sender %q is not a member in epoch %d", senderID, g.Epoch)
	}
	aad := []byte(fmt.Sprintf("MLSAPP1:%s:%d:%s", g.GroupID, epoch, senderID))
	return openAESGCMBytes(g.Secrets.ApplicationSecret[:], aad, ciphertext)
}

func sealAESGCMBytes(key, aad, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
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
	return gcm.Seal(nonce, nonce, plain, aad), nil
}

func openAESGCMBytes(key, aad, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ct) < ns+16 {
		return nil, errors.New("im/mls: short ciphertext")
	}
	return gcm.Open(nil, ct[:ns], ct[ns:], aad)
}

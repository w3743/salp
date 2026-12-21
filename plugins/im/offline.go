package im

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/sealer"
)

type OfflinePeer struct {
	Keys        OfflineContact `json:"keys"`
	MailboxSeed []byte         `json:"mailbox_seed"`
}

type OfflineMailbox interface {
	Put(context.Context, mailbox.SlotEnvelope) error
	Pull(context.Context, string, string, int) ([]mailbox.SlotEnvelope, error)
	Ack(context.Context, string, string, []byte) error
}

type offlineInbox struct {
	mu       sync.Mutex
	peers    map[string]OfflinePeer
	ids      []string
	self     ed25519.PublicKey
	trust    *identity.TrustStore
	replicas func(string) []OfflineMailbox
	dir      string
	seal     sealer.Sealer
	cursors  map[string]string
	next     int
}

type offlineInner struct {
	Ratchet *RatchetEnvelope `json:"ratchet"`
	Seed    []byte           `json:"seed"`
	Ack     []byte           `json:"ack"`
	SentAt  int64            `json:"sent_at"`
}

type offlineReceipt struct {
	Record DMRecord
	Hash   [32]byte
	Token  []byte
}

const offlineDay = int64(86400)
const offlinePage = 16
const offlineLimit = 9000

var errOfflineInvalid = errors.New("im: invalid offline message")

func (s *Service) ConfigureOffline(dir string, seal sealer.Sealer, trust *identity.TrustStore, contacts []OfflinePeer, replicas func(string) []OfflineMailbox) error {
	if s.ident == nil || dir == "" || seal == nil || trust == nil || replicas == nil || len(contacts) > 128 {
		return errors.New("im: invalid offline configuration")
	}
	self, err := s.ident.PublicKey()
	if err != nil {
		return err
	}
	o := &offlineInbox{peers: make(map[string]OfflinePeer), self: self, trust: trust, replicas: replicas, dir: dir, seal: seal, cursors: make(map[string]string)}
	seeds := make(map[[32]byte]bool)
	for _, p := range contacts {
		id := identity.PeerIDFromPublic(p.Keys.SigningPublicKey)
		seed := sha256.Sum256(p.MailboxSeed)
		if len(p.MailboxSeed) != 32 || seeds[seed] || id == s.ident.PeerID || p.Keys.Validate() != nil {
			return errors.New("im: invalid offline contact")
		}
		if _, ok := o.peers[id]; ok {
			return errors.New("im: duplicate offline contact")
		}
		o.peers[id] = p
		seeds[seed] = true
		o.ids = append(o.ids, id)
	}
	sort.Strings(o.ids)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type entry struct {
		id string
		t  time.Time
	}
	var files []entry
	for _, e := range entries {
		if e.IsDir() || !offlineID(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		files = append(files, entry{e.Name(), info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].t.Before(files[j].t) })
	if len(files) > s.maxMsgs {
		files = files[len(files)-s.maxMsgs:]
	}
	for _, f := range files {
		r, err := o.read(context.Background(), f.id)
		if err != nil {
			return err
		}
		s.appendDMLocked(r.Record)
	}
	s.offline = o
	return nil
}

func offlineID(id string) bool {
	if len(id) != 32 {
		return false
	}
	b, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(b) == id
}

func DeriveBlindedMailboxSlot(seed []byte, recipient ed25519.PublicKey, day int64) string {
	mac := hmac.New(sha256.New, seed)
	fmt.Fprintf(mac, "salp-offline-slot-v1:%x:%d", recipient, day)
	return hex.EncodeToString(mac.Sum(nil))
}

func validOfflineText(p []byte) bool { return len(p) > 0 && len(p) <= offlineLimit && utf8.Valid(p) }

// DepositOffline starts an independent ratchet for each sealed message so a reboot
// does not destroy the state required to decrypt pending mailbox records.
func (s *Service) DepositOffline(ctx context.Context, id string, text []byte) error {
	o := s.offline
	if o == nil {
		return errors.New("im: offline inbox unavailable")
	}
	p, ok := o.peers[id]
	if !ok || o.trust.IsRevokedPeer(id, p.Keys.SigningPublicKey) || !validOfflineText(text) {
		return errOfflineInvalid
	}
	var eid [16]byte
	var seed, ack [32]byte
	for _, b := range [][]byte{eid[:], seed[:], ack[:]} {
		if _, err := rand.Read(b); err != nil {
			return err
		}
	}
	defer clear(seed[:])
	defer clear(ack[:])
	pub, err := ecdh.X25519().NewPublicKey(p.Keys.X25519PublicKey)
	if err != nil {
		return err
	}
	tmp := NewService(nil)
	if _, err = tmp.InitRatchetInitiator(id, seed[:], pub); err != nil {
		return err
	}
	defer func() { tmp.sessions[id].Zero() }()
	ratchet, err := tmp.EncryptDM(id, text)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	day := now / offlineDay
	body, err := json.Marshal(offlineInner{ratchet, seed[:], ack[:], now})
	if err != nil {
		return err
	}
	defer clear(body)
	meta := OfflineContext{EnvelopeID: hex.EncodeToString(eid[:]), SlotID: DeriveBlindedMailboxSlot(p.MailboxSeed, p.Keys.SigningPublicKey, day), CoarseExpireAt: (day + 2) * offlineDay}
	box, err := SealOffline(s.ident, p.Keys, meta, body)
	if err != nil {
		return err
	}
	ackHash := sha256.Sum256(ack[:])
	env := mailbox.SlotEnvelope{EnvelopeID: meta.EnvelopeID, SlotID: meta.SlotID, Ciphertext: box, AckTokenHash: hex.EncodeToString(ackHash[:]), CoarseExpireAt: meta.CoarseExpireAt}
	replicas := o.replicas(meta.SlotID)
	if len(replicas) == 0 {
		return errors.New("im: no mailbox replicas configured")
	}
	results := make(chan error, len(replicas))
	for _, r := range replicas {
		go func(r OfflineMailbox) { results <- r.Put(ctx, env) }(r)
	}
	var failures []error
	for range replicas {
		if err = <-results; err != nil {
			failures = append(failures, err)
		}
	}
	if len(failures) == len(replicas) {
		return errors.Join(failures...)
	}
	selfID := ""
	if s.ident != nil {
		selfID = s.ident.PeerID
	}
	s.mu.Lock()
	s.appendDMLocked(DMRecord{PeerID: id, From: selfID, Text: string(text), SentAt: now})
	store := s.store
	s.mu.Unlock()
	if store != nil {
		_, _ = store.RecordOutgoing("dm:"+id, selfID, string(text))
	}
	return nil
}

func (o *offlineInbox) read(ctx context.Context, id string) (offlineReceipt, error) {
	var r offlineReceipt
	b, err := os.ReadFile(filepath.Join(o.dir, id))
	if err != nil {
		return r, err
	}
	p, err := o.seal.Unseal(ctx, "im-offline/v1/"+id, b)
	if err != nil {
		return r, err
	}
	defer clear(p)
	err = json.Unmarshal(p, &r)
	return r, err
}

func (s *Service) openAndRecord(ctx context.Context, id, slot string, env mailbox.SlotEnvelope) (token []byte, fresh bool, err error) {
	o := s.offline
	if env.SlotID != slot || !offlineID(env.EnvelopeID) || env.CoarseExpireAt <= time.Now().Unix() || env.CoarseExpireAt%offlineDay != 0 {
		return nil, false, errOfflineInvalid
	}
	sender, raw, err := OpenOffline(s.ident, OfflineContext{EnvelopeID: env.EnvelopeID, SlotID: slot, CoarseExpireAt: env.CoarseExpireAt}, env.Ciphertext)
	if err != nil {
		return nil, false, errOfflineInvalid
	}
	defer clear(raw)
	p, ok := o.peers[id]
	if !ok || !sender.Equal(p.Keys.SigningPublicKey) || o.trust.IsRevokedPeer(id, sender) {
		return nil, false, errOfflineInvalid
	}
	var in offlineInner
	if json.Unmarshal(raw, &in) != nil || len(in.Ack) != 32 || len(in.Seed) != 32 || in.Ratchet == nil || in.Ratchet.Hdr.N != 0 || in.Ratchet.Hdr.PN != 0 || in.SentAt <= 0 || in.SentAt/offlineDay != env.CoarseExpireAt/offlineDay-2 || in.SentAt > time.Now().Add(5*time.Minute).Unix() {
		return nil, false, errOfflineInvalid
	}
	defer clear(in.Seed)
	h := sha256.Sum256(in.Ack)
	if !hmac.Equal([]byte(env.AckTokenHash), []byte(hex.EncodeToString(h[:]))) {
		return nil, false, errOfflineInvalid
	}
	digest := sha256.Sum256(env.Ciphertext)
	if old, err := o.read(ctx, env.EnvelopeID); err == nil {
		if old.Hash != digest || old.Record.PeerID != id || !hmac.Equal(old.Token, in.Ack) {
			return nil, false, errOfflineInvalid
		}
		return old.Token, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	privBytes, err := base64.RawURLEncoding.DecodeString(s.ident.X25519Private)
	if err != nil {
		return nil, false, err
	}
	defer clear(privBytes)
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, false, err
	}
	tmp := NewService(nil)
	if err = tmp.InitRatchetResponder(id, in.Seed, priv); err != nil {
		return nil, false, err
	}
	defer func() { tmp.sessions[id].Zero() }()
	pt, err := tmp.DecryptDM(id, in.Ratchet)
	if err != nil || !validOfflineText(pt) {
		clear(pt)
		return nil, false, errOfflineInvalid
	}
	defer clear(pt)
	r := offlineReceipt{DMRecord{PeerID: id, From: id, Text: string(pt), SentAt: in.SentAt}, digest, in.Ack}
	payload, err := json.Marshal(r)
	if err != nil {
		return nil, false, err
	}
	defer clear(payload)
	if err = sealer.AtomicWriteSealedFile(ctx, o.seal, filepath.Join(o.dir, env.EnvelopeID), "im-offline/v1/"+env.EnvelopeID, payload, 0600); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	s.appendDMLocked(r.Record)
	s.mu.Unlock()
	return in.Ack, true, nil
}

func (s *Service) SyncOfflineInbox(ctx context.Context) (int, error) {
	o := s.offline
	if o == nil {
		return 0, errors.New("im: offline inbox unavailable")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	type job struct {
		id, slot, key string
		store         OfflineMailbox
	}
	var jobs []job
	today := time.Now().Unix() / offlineDay
	live := make(map[string]bool)
	for _, id := range o.ids {
		p := o.peers[id]
		if o.trust.IsRevokedPeer(id, p.Keys.SigningPublicKey) {
			continue
		}
		for day := today - 1; day <= today; day++ {
			slot := DeriveBlindedMailboxSlot(p.MailboxSeed, o.self, day)
			for i, store := range o.replicas(slot) {
				key := fmt.Sprintf("%s/%d", slot, i)
				jobs = append(jobs, job{id, slot, key, store})
				live[key] = true
			}
		}
	}
	for k := range o.cursors {
		if !live[k] {
			delete(o.cursors, k)
		}
	}
	count := 0
	var failures []error
	for range jobs {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(append(failures, err)...)
		}
		i := o.next % len(jobs)
		o.next = (i + 1) % len(jobs)
		j := jobs[i]
		rows, err := j.store.Pull(ctx, j.slot, o.cursors[j.key], offlinePage)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, env := range rows {
			token, fresh, err := s.openAndRecord(ctx, j.id, j.slot, env)
			if err != nil {
				if !errors.Is(err, errOfflineInvalid) {
					failures = append(failures, err)
				}
				continue
			}
			if fresh {
				count++
			}
			if err = j.store.Ack(ctx, j.slot, env.EnvelopeID, token); err != nil && !errors.Is(err, mailbox.ErrNotFound) {
				failures = append(failures, err)
			}
			clear(token)
		}
		if len(rows) >= offlinePage {
			o.cursors[j.key] = rows[len(rows)-1].EnvelopeID
		} else {
			delete(o.cursors, j.key)
		}
	}
	return count, errors.Join(failures...)
}

func (s *Service) ServeOfflineAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/im/offline/contact":
		pub, err := OfflineContactFromIdentity(s.ident)
		if err != nil {
			http.Error(w, "contact unavailable", 503)
			return
		}
		writeIMJSON(w, pub)
	case r.Method == http.MethodGet && r.URL.Path == "/api/im/offline/inbox":
		s.mu.RLock()
		dms := append([]DMRecord{}, s.dms...)
		s.mu.RUnlock()
		writeIMJSON(w, dms)
	case r.Method == http.MethodPost && r.URL.Path == "/api/im/offline/send":
		var req struct {
			PeerID string `json:"peer_id"`
			Text   string `json:"text"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid message", 400)
			return
		}
		if err := s.DepositOffline(r.Context(), req.PeerID, []byte(req.Text)); err != nil {
			http.Error(w, "offline delivery failed", 400)
			return
		}
		writeIMJSON(w, map[string]bool{"ok": true})
	case r.Method == http.MethodPost && r.URL.Path == "/api/im/offline/sync":
		n, err := s.SyncOfflineInbox(r.Context())
		if err != nil {
			http.Error(w, "replica sync incomplete", 502)
			return
		}
		writeIMJSON(w, map[string]int{"received": n})
	default:
		http.NotFound(w, r)
	}
}

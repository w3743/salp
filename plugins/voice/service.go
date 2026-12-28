package voice

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/routing"
)

// RoomKeyResolver supplies the symmetric AES-256 key for a group voice room.
type RoomKeyResolver func(groupID string, epoch uint64) ([]byte, bool)

// LowLatencyRoutePolicy returns the routing policy requested for voice streams.
func LowLatencyRoutePolicy() routing.RoutePolicy {
	return routing.RoutePolicy{
		MaxLatencyMs:     120,
		MinBandwidthKbps: 64,
	}
}

type voiceRoom struct {
	groupID      string
	participants map[string]VoiceParticipant
	frames       []VoiceDecodedFrame
	latestSeq    uint64
	remoteView   *VoiceRoomView
	// senderSeq tracks per-sender sequence high-water marks for the strict
	// replay defense; sequence numbering is per sender, not per room, and a
	// KeyEpoch change marks a restarted sender whose counter begins again.
	senderSeq map[string]senderSeqState
	// seenNonces FIFO-caps replay-nonce memory under strict replay mode.
	seenNonces map[string]struct{}
	nonceOrder []string
}

type senderSeqState struct {
	epoch uint64
	seq   uint64
}

// ApplyRemoteRoomState applies a peer's room-state broadcast to the local room
// table (observation side of the room-state gossip sync). Last view wins for
// membership: the roster is replaced so departures converge (an additive
// merge would never remove a left participant). Locally-authoritative fields
// (JoinedAt) survive for pubs still present in the remote roster.
func (s *Service) ApplyRemoteRoomState(groupID string, view VoiceRoomView) {
	if groupID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rm := s.getOrCreateRoomLocked(groupID)
	cp := view
	rm.remoteView = &cp
	prev := rm.participants
	next := make(map[string]VoiceParticipant, len(view.Participants))
	for _, vp := range view.Participants {
		if vp.SignPub == "" {
			continue
		}
		p := vp
		if old, ok := prev[vp.SignPub]; ok && old.JoinedAt != 0 {
			p.JoinedAt = old.JoinedAt
		}
		next[vp.SignPub] = p
	}
	rm.participants = next
	// Leave parity: an empty roster deletes the room, mirroring Leave's
	// empty-room deletion so gossip-propagated leaves clean up too.
	if len(next) == 0 {
		delete(s.rooms, groupID)
	}
}

// Service implements the official Salp Voice plugin runtime (BuiltinPlugin +
// HTTP UI/API + CBR/AES-GCM voice room frame handling).
type Service struct {
	mu          sync.RWMutex
	rooms       map[string]*voiceRoom
	keyResolver RoomKeyResolver
	selfPub     string
	selfAlias   string
	// roomStateSink, when set, receives the local room view after every
	// local Join/Leave/SetMute so the node can gossip room state over the
	// group channel (item 1 of the #39 scope).
	roomStateSink func(groupID string, view VoiceRoomView)
}

// SetRoomStateSink registers the outbound room-state gossip hook.
func (s *Service) SetRoomStateSink(fn func(groupID string, view VoiceRoomView)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roomStateSink = fn
}

// NewService creates a voice plugin service.
func NewService(selfPub, selfAlias string, resolver RoomKeyResolver) *Service {
	s := &Service{
		rooms:       make(map[string]*voiceRoom),
		keyResolver: resolver,
		selfPub:     selfPub,
		selfAlias:   selfAlias,
	}
	s.loadRooms()
	return s
}

// persistedSenderSeq is the JSON shape of the per-sender replay state.
type persistedSenderSeq struct {
	Epoch uint64 `json:"epoch"`
	Seq   uint64 `json:"seq"`
}

type persistedRoom struct {
	Participants map[string]VoiceParticipant   `json:"participants"`
	LatestSeq    uint64                        `json:"latest_seq"`
	SenderSeq    map[string]persistedSenderSeq `json:"sender_seq"`
}

// saveRooms persists membership state to SALP_VOICE_ROOMS_FILE so rooms survive
// restarts (they were memory-only; the 6:52 fleet restart lost them).
func (s *Service) saveRooms() {
	path := os.Getenv("SALP_VOICE_ROOMS_FILE")
	if path == "" {
		return
	}
	s.mu.Lock()
	out := make(map[string]persistedRoom, len(s.rooms))
	for id, rm := range s.rooms {
		pr := persistedRoom{
			Participants: rm.participants,
			LatestSeq:    rm.latestSeq,
			SenderSeq:    make(map[string]persistedSenderSeq, len(rm.senderSeq)),
		}
		for k, v := range rm.senderSeq {
			pr.SenderSeq[k] = persistedSenderSeq{Epoch: v.epoch, Seq: v.seq}
		}
		out[id] = pr
	}
	s.mu.Unlock()
	data, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o600)
}

func (s *Service) loadRooms() {
	path := os.Getenv("SALP_VOICE_ROOMS_FILE")
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var out map[string]persistedRoom
	if err := json.Unmarshal(data, &out); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, pr := range out {
		rm := &voiceRoom{
			groupID:      id,
			participants: pr.Participants,
			latestSeq:    pr.LatestSeq,
			senderSeq:    make(map[string]senderSeqState, len(pr.SenderSeq)),
			seenNonces:   make(map[string]struct{}),
		}
		if rm.participants == nil {
			rm.participants = make(map[string]VoiceParticipant)
		}
		for k, v := range pr.SenderSeq {
			rm.senderSeq[k] = senderSeqState{epoch: v.Epoch, seq: v.Seq}
		}
		s.rooms[id] = rm
	}
}

func (s *Service) Manifest() *pb.PluginManifest { return Manifest() }

// Join adds or updates a participant in a group voice room.
func (s *Service) Join(groupID, signPub, alias, role string) VoiceRoomView {
	s.mu.Lock()
	rm := s.getOrCreateRoomLocked(groupID)
	now := time.Now().Unix()
	p := rm.participants[signPub]
	p.SignPub = signPub
	if alias != "" {
		p.Alias = alias
	}
	if role != "" {
		p.Role = role
	} else if p.Role == "" {
		p.Role = "member"
	}
	if p.JoinedAt == 0 {
		p.JoinedAt = now
	}
	p.LastActive = now
	rm.participants[signPub] = p
	view := s.roomViewLocked(rm)
	sink := s.roomStateSink
	s.mu.Unlock()
	if sink != nil {
		sink(groupID, view)
	}
	s.saveRooms()
	return view
}

// Leave removes a participant from a group voice room and deletes empty rooms.
func (s *Service) Leave(groupID, signPub string) VoiceRoomView {
	s.mu.Lock()
	rm, ok := s.rooms[groupID]
	if !ok {
		s.mu.Unlock()
		return VoiceRoomView{GroupID: groupID}
	}
	delete(rm.participants, signPub)
	if len(rm.participants) == 0 {
		delete(s.rooms, groupID)
		empty := VoiceRoomView{GroupID: groupID}
		sink := s.roomStateSink
		s.mu.Unlock()
		// Broadcast the empty view so peers delete the room too (leave
		// parity, round 68: without this peers keep the stale room).
		if sink != nil {
			sink(groupID, empty)
		}
		s.saveRooms()
		return empty
	}
	view := s.roomViewLocked(rm)
	sink := s.roomStateSink
	s.mu.Unlock()
	if sink != nil {
		sink(groupID, view)
	}
	s.saveRooms()
	return view
}

// SetMute updates mute state; moderatorRank must outrank target if server-muting.
func (s *Service) SetMute(groupID, actorRole, targetPub string, muted, serverMute bool) error {
	s.mu.Lock()
	rm, ok := s.rooms[groupID]
	if !ok {
		s.mu.Unlock()
		return errors.New("voice: unknown room")
	}
	p, ok := rm.participants[targetPub]
	if !ok {
		s.mu.Unlock()
		return errors.New("voice: participant not in room")
	}
	if serverMute && RoleRank(actorRole) <= RoleRank(p.Role) && actorRole != "root" {
		s.mu.Unlock()
		return errors.New("voice: insufficient role rank to server-mute")
	}
	if serverMute {
		p.ServerMuted = muted
	} else {
		p.Muted = muted
	}
	rm.participants[targetPub] = p
	view := s.roomViewLocked(rm)
	sink := s.roomStateSink
	s.mu.Unlock()
	if sink != nil {
		sink(groupID, view)
	}
	s.saveRooms()
	return nil
}

// IngestFrame decrypts and stores an encrypted VoiceFrame into the ring buffer.
func (s *Service) IngestFrame(frame VoiceFrame) (*VoiceDecodedFrame, error) {
	if frame.GroupID == "" || frame.SenderPub == "" || frame.CipherB64 == "" {
		return nil, errors.New("voice: incomplete frame")
	}
	if err := verifyFrameSig(frame); err != nil {
		return nil, err
	}
	// Anti-replay: a frame timestamp far outside the window marks a stale
	// capture (replay of old traffic). Generous window tolerates clock skew.
	// The nonce-based strict replay defense (SALP_VOICE_STRICT_REPLAY=1,
	// applied below) covers same-window duplicates the timestamp window
	// cannot catch. A Timestamp of 0 skips this window by design: it marks
	// an unset sender timestamp (REPORT-4 F8 — frames arrive over the wire
	// from arbitrary senders, so zero is tolerated leniently; the strict
	// nonce/seq gates still apply to such frames).
	if frame.Timestamp != 0 {
		skew := time.Now().Unix() - frame.Timestamp
		if skew < 0 {
			skew = -skew
		}
		if skew > voiceFrameMaxSkewSeconds {
			return nil, errors.New("voice: frame timestamp outside replay window")
		}
	}
	s.mu.RLock()
	if rm, ok := s.rooms[frame.GroupID]; ok {
		if p, exists := rm.participants[frame.SenderPub]; exists && p.ServerMuted {
			s.mu.RUnlock()
			return nil, errors.New("voice: sender is server-muted")
		}
	}
	s.mu.RUnlock()
	if s.keyResolver == nil {
		return nil, errors.New("voice: no key resolver configured")
	}
	key, ok := s.keyResolver(frame.GroupID, frame.KeyEpoch)
	if !ok || len(key) == 0 {
		return nil, errors.New("voice: room key unavailable")
	}
	padded, err := OpenPayload(key, frame.GroupID, frame.KeyEpoch, frame.Seq, frame.SenderPub, frame.Timestamp, frame.CipherB64)
	if err != nil {
		return nil, err
	}
	mimeType, audio, err := UnpadCBR(padded)
	if err != nil {
		return nil, err
	}
	dec := VoiceDecodedFrame{
		Seq:        frame.Seq,
		GroupID:    frame.GroupID,
		SenderPub:  frame.SenderPub,
		SenderName: frame.SenderName,
		AudioB64:   base64.RawURLEncoding.EncodeToString(audio),
		MimeType:   mimeType,
		BucketSize: frame.BucketSize,
		Timestamp:  frame.Timestamp,
	}
	s.mu.Lock()
	rm := s.getOrCreateRoomLocked(frame.GroupID)
	// Strict replay defense: monotonic sequence PER SENDER (sequence
	// numbering is per sender; a KeyEpoch change marks a restarted sender).
	// Off by default (live peers may resend); SALP_VOICE_STRICT_REPLAY=1
	// rejects same-window duplicates the timestamp window cannot catch.
	if os.Getenv("SALP_VOICE_STRICT_REPLAY") == "1" {
		// Nonce duplication is checked BEFORE the seq high-water advances: a
		// duplicate-nonce frame carrying a larger seq must not consume the
		// high-water, or the next legitimate frame at that seq would be
		// wrongly rejected as a replayed sequence number.
		if frame.Nonce != "" {
			if _, dup := rm.seenNonces[frame.Nonce]; dup {
				s.mu.Unlock()
				return nil, errors.New("voice: replayed nonce")
			}
		}
		st := rm.senderSeq[frame.SenderPub]
		switch {
		case st.epoch != frame.KeyEpoch:
			// REPORT-4 F6: epoch transitions are legitimate only forward.
			// The group epoch is monotonic on every assignment path (MLS
			// commit/rotation increments it; group invites reject rollback;
			// the production resolver serves only the current epoch), so a
			// frame carrying an older epoch after a newer one is a replay by
			// a holder of the stale key — refuse it instead of resetting the
			// per-sender high-water. The zero state (st.epoch == 0) is a
			// first frame and is always accepted.
			if st.epoch != 0 && frame.KeyEpoch < st.epoch {
				s.mu.Unlock()
				return nil, errors.New("voice: replayed epoch (older key epoch)")
			}
			rm.senderSeq[frame.SenderPub] = senderSeqState{epoch: frame.KeyEpoch, seq: frame.Seq}
		case frame.Seq <= st.seq:
			s.mu.Unlock()
			return nil, errors.New("voice: replayed sequence number")
		default:
			st.seq = frame.Seq
			rm.senderSeq[frame.SenderPub] = st
		}
		if frame.Nonce != "" {
			rm.seenNonces[frame.Nonce] = struct{}{}
			rm.nonceOrder = append(rm.nonceOrder, frame.Nonce)
			if len(rm.nonceOrder) > 4096 {
				delete(rm.seenNonces, rm.nonceOrder[0])
				rm.nonceOrder = rm.nonceOrder[1:]
			}
		}
	}
	if frame.Seq > rm.latestSeq {
		rm.latestSeq = frame.Seq
	}
	rm.frames = append(rm.frames, dec)
	if len(rm.frames) > MaxVoiceRingFrames {
		rm.frames = rm.frames[len(rm.frames)-MaxVoiceRingFrames:]
	}
	s.mu.Unlock()
	return &dec, nil
}

// SignFrame attaches an Ed25519 signature over the canonical frame bytes so
// receivers can verify authorship. Producers sign before SendStreamFrame.
func SignFrame(f VoiceFrame, priv ed25519.PrivateKey) VoiceFrame {
	f.SenderPubKey = base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	f.SigB64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, CanonicalFrameBytes(f)))
	return f
}

// verifyFrameSig checks SigB64 over the canonical bytes against the signer's
// Ed25519 public key. The key source is SenderPubKey (base64 RawURL) when
// present, falling back to SenderPub when it embeds the key directly; the
// production peerID form is a hash of the key and carries no recoverable
// pubkey, so a signed frame without a parseable key source is rejected.
// Unsigned frames are tolerated by default; SALP_VOICE_STRICT_SIG=1 makes
// them a hard rejection (the strict flip deferred by the #68/#69 work).
func verifyFrameSig(f VoiceFrame) error {
	if f.SigB64 == "" {
		if os.Getenv("SALP_VOICE_STRICT_SIG") == "1" {
			return errors.New("voice: unsigned frame rejected in strict mode")
		}
		return nil
	}
	pubRaw, err := base64.RawURLEncoding.DecodeString(f.SenderPubKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		pubRaw, err = base64.RawURLEncoding.DecodeString(f.SenderPub)
	}
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return errors.New("voice: no sender public key available")
	}
	sig, err := base64.RawURLEncoding.DecodeString(f.SigB64)
	if err != nil {
		return errors.New("voice: bad frame signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), CanonicalFrameBytes(f), sig) {
		return errors.New("voice: frame signature mismatch")
	}
	return nil
}

// RoomView returns a snapshot of a voice room.
func (s *Service) RoomView(groupID string) VoiceRoomView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rm, ok := s.rooms[groupID]
	if !ok {
		return VoiceRoomView{GroupID: groupID}
	}
	return s.roomViewLocked(rm)
}

func (s *Service) getOrCreateRoomLocked(groupID string) *voiceRoom {
	rm, ok := s.rooms[groupID]
	if !ok {
		rm = &voiceRoom{
			groupID:      groupID,
			participants: make(map[string]VoiceParticipant),
			senderSeq:    make(map[string]senderSeqState),
			seenNonces:   make(map[string]struct{}),
		}
		s.rooms[groupID] = rm
	}
	return rm
}

func (s *Service) roomViewLocked(rm *voiceRoom) VoiceRoomView {
	parts := make([]VoiceParticipant, 0, len(rm.participants))
	var joined, myMuted, srvMuted bool
	for _, p := range rm.participants {
		parts = append(parts, p)
		if p.SignPub == s.selfPub && s.selfPub != "" {
			joined = true
			myMuted = p.Muted
			srvMuted = p.ServerMuted
		}
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].SignPub < parts[j].SignPub })
	return VoiceRoomView{
		GroupID:      rm.groupID,
		Joined:       joined,
		MyMuted:      myMuted,
		ServerMuted:  srvMuted,
		Participants: parts,
		LatestSeq:    rm.latestSeq,
	}
}

// Serve handles framed VoiceFrame messages on /salp/official/voice/1.0 streams.
func (s *Service) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	r := bufio.NewReader(io.LimitReader(conn, 2<<20))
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
		if n == 0 || n > MaxVoiceFrameBytes+4096 {
			return errors.New("voice: invalid stream frame size")
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}
		var frame VoiceFrame
		var resp map[string]any
		if err := json.Unmarshal(raw, &frame); err != nil {
			resp = map[string]any{"ok": false, "error": err.Error()}
		} else if dec, err := s.IngestFrame(frame); err != nil {
			resp = map[string]any{"ok": false, "error": err.Error()}
		} else {
			resp = map[string]any{"ok": true, "seq": dec.Seq, "bucket_size": dec.BucketSize}
		}
		out, _ := json.Marshal(resp)
		var outLen [4]byte
		binary.BigEndian.PutUint32(outLen[:], uint32(len(out)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return err
		}
		if _, err := conn.Write(out); err != nil {
			return err
		}
	}
}

// SendStreamFrame sends a VoiceFrame over conn and reads the JSON ack.
func SendStreamFrame(conn net.Conn, frame VoiceFrame) (map[string]any, error) {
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
	if n > 1<<20 {
		return nil, errors.New("voice: oversized ack")
	}
	ackRaw := make([]byte, n)
	if _, err := io.ReadFull(conn, ackRaw); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(ackRaw, &out)
}

// ServeHTTP serves the official Voice plugin workspace mounted at /p/voice/.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/p/voice")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/api/rooms" && r.Method == http.MethodGet:
		s.mu.RLock()
		views := make([]VoiceRoomView, 0, len(s.rooms))
		for _, rm := range s.rooms {
			views = append(views, s.roomViewLocked(rm))
		}
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"rooms": views, "route_policy": LowLatencyRoutePolicy()})
	case path == "/api/join" && r.Method == http.MethodPost:
		var req struct {
			GroupID string `json:"group_id"`
			SignPub string `json:"sign_pub"`
			Alias   string `json:"alias"`
			Role    string `json:"role"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil || req.GroupID == "" {
			http.Error(w, "invalid join request", http.StatusBadRequest)
			return
		}
		if req.SignPub == "" {
			req.SignPub = s.selfPub
		}
		view := s.Join(req.GroupID, req.SignPub, req.Alias, req.Role)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
	case path == "/api/leave" && r.Method == http.MethodPost:
		var req struct {
			GroupID string `json:"group_id"`
			SignPub string `json:"sign_pub"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil || req.GroupID == "" {
			http.Error(w, "invalid leave request", http.StatusBadRequest)
			return
		}
		if req.SignPub == "" {
			req.SignPub = s.selfPub
		}
		view := s.Leave(req.GroupID, req.SignPub)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
	case path == "/api/mute" && r.Method == http.MethodPost:
		var req struct {
			GroupID string `json:"group_id"`
			SignPub string `json:"sign_pub"`
			Muted   bool   `json:"muted"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil || req.GroupID == "" {
			http.Error(w, "invalid mute request", http.StatusBadRequest)
			return
		}
		if req.SignPub == "" {
			req.SignPub = s.selfPub
		}
		if err := s.SetMute(req.GroupID, "member", req.SignPub, req.Muted, false); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.RoomView(req.GroupID))
	default:
		http.NotFound(w, r)
	}
}

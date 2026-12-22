package ledger

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

const (
	// DefaultMaxSeenTransfers caps the per-node transfer_id dedup store.
	DefaultMaxSeenTransfers = 4096
	// DefaultSeenTransferTTL retains transfer_id entries beyond the ±600s skew window.
	DefaultSeenTransferTTL = time.Hour
	// DefaultMaxTransfersPerPair caps accepted transfers per (from, to) pair per window.
	DefaultMaxTransfersPerPair = 10
	// DefaultMaxTransfersPerSender caps accepted transfers per sender per window.
	DefaultMaxTransfersPerSender = 30
	// DefaultRateLimitWindow is the sliding window for per-pair/per-sender rate limits.
	DefaultRateLimitWindow = 60 * time.Second
	// DefaultMaxRateBuckets caps tracked rate-limit keys in memory.
	DefaultMaxRateBuckets = 4096

	ledgerStateFile = "transfers.json"
	ledgerStateVer  = 1
)

var (
	// ErrTransferReplayed indicates a transfer_id was already accepted on this ledger.
	ErrTransferReplayed = errors.New("ledger: transfer replayed")
	// ErrDedupStoreFull indicates the bounded dedup cache is full of unexpired IDs.
	ErrDedupStoreFull = errors.New("ledger: transfer dedup store full")
	// ErrRateLimited indicates the sender or (from, to) pair exceeded the rate cap.
	ErrRateLimited = errors.New("ledger: transfer rate limit exceeded")
)

type transferPair struct {
	from string
	to   string
}

type seenTransferRecord struct {
	TransferID string `json:"transfer_id"`
	TransferTS int64  `json:"transfer_ts"`
	SeenAt     int64  `json:"seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

type ledgerStateDisk struct {
	Version int                  `json:"version"`
	Seen    []seenTransferRecord `json:"seen"`
}

// Service wraps Ledger to provide BuiltinPlugin stream transfer handling and
// HTTP workspace endpoints under /p/ledger/.
type Service struct {
	Ledger *Ledger

	mu           sync.Mutex
	storeDir     string
	seen         map[string]seenTransferRecord
	order        []string
	maxSeen      int
	seenTTL      time.Duration
	maxPerPair   int
	maxPerSender int
	rateWindow   time.Duration
	maxBuckets   int
	pairHits     map[transferPair][]int64
	senderHits   map[string][]int64
	ackPub       string
	ackSigner    func(msg []byte) (string, error)
	nowFn        func() time.Time
}

// NewService creates a ledger plugin service backed by l (or a new Ledger with DefaultInitialBalance).
func NewService(l *Ledger) *Service {
	if l == nil {
		l = NewLedgerWithInitial(DefaultInitialBalance)
	}
	return &Service{
		Ledger:       l,
		seen:         make(map[string]seenTransferRecord),
		maxSeen:      DefaultMaxSeenTransfers,
		seenTTL:      DefaultSeenTransferTTL,
		maxPerPair:   DefaultMaxTransfersPerPair,
		maxPerSender: DefaultMaxTransfersPerSender,
		rateWindow:   DefaultRateLimitWindow,
		maxBuckets:   DefaultMaxRateBuckets,
		pairHits:     make(map[transferPair][]int64),
		senderHits:   make(map[string][]int64),
		nowFn:        time.Now,
	}
}

func (s *Service) initLocked() {
	if s.seen == nil {
		s.seen = make(map[string]seenTransferRecord)
	}
	if s.maxSeen <= 0 {
		s.maxSeen = DefaultMaxSeenTransfers
	}
	if s.seenTTL <= 0 {
		s.seenTTL = DefaultSeenTransferTTL
	}
	if s.maxPerPair <= 0 {
		s.maxPerPair = DefaultMaxTransfersPerPair
	}
	if s.maxPerSender <= 0 {
		s.maxPerSender = DefaultMaxTransfersPerSender
	}
	if s.rateWindow <= 0 {
		s.rateWindow = DefaultRateLimitWindow
	}
	if s.maxBuckets <= 0 {
		s.maxBuckets = DefaultMaxRateBuckets
	}
	if s.pairHits == nil {
		s.pairHits = make(map[transferPair][]int64)
	}
	if s.senderHits == nil {
		s.senderHits = make(map[string][]int64)
	}
}

func (s *Service) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// SetRateLimit configures the sliding-window rate caps for signed transfers.
func (s *Service) SetRateLimit(maxPerPair, maxPerSender int, window time.Duration) error {
	if maxPerPair <= 0 || maxPerSender <= 0 || window <= 0 {
		return errors.New("ledger: rate limit parameters must be positive")
	}
	s.mu.Lock()
	s.initLocked()
	s.maxPerPair = maxPerPair
	s.maxPerSender = maxPerSender
	s.rateWindow = window
	s.mu.Unlock()
	return nil
}

// ConfigureAckSigner sets the local recipient signing key callback used to
// emit XAK2 acknowledgements when req.ToPub matches pubB64.
func (s *Service) ConfigureAckSigner(pubB64 string, sign func(msg []byte) (string, error)) {
	s.mu.Lock()
	s.ackPub = pubB64
	s.ackSigner = sign
	s.mu.Unlock()
}

// ConfigureStore enables durable on-disk persistence of the transfer_id dedup
// store under dir so restarts cannot reopen the replay window.
func (s *Service) ConfigureStore(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New("ledger: store directory required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, ledgerStateFile)
	now := s.now().Unix()
	loadedSeen := make(map[string]seenTransferRecord)
	var loadedOrder []string

	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var disk ledgerStateDisk
		if err := json.Unmarshal(raw, &disk); err != nil {
			return fmt.Errorf("ledger: corrupt transfer dedup store: %w", err)
		}
		if disk.Version != ledgerStateVer {
			return fmt.Errorf("ledger: unsupported transfer dedup store version %d", disk.Version)
		}
		for _, rec := range disk.Seen {
			if !validTransferID(rec.TransferID) || now > rec.ExpiresAt {
				continue
			}
			if _, exists := loadedSeen[rec.TransferID]; exists {
				continue
			}
			loadedSeen[rec.TransferID] = rec
			loadedOrder = append(loadedOrder, rec.TransferID)
		}
	}

	s.mu.Lock()
	s.initLocked()
	s.storeDir = dir
	s.seen = loadedSeen
	s.order = loadedOrder
	s.mu.Unlock()
	return nil
}

func (s *Service) persistLocked() error {
	if s.storeDir == "" {
		return nil
	}
	records := make([]seenTransferRecord, 0, len(s.order))
	for _, id := range s.order {
		if rec, ok := s.seen[id]; ok {
			records = append(records, rec)
		}
	}
	data, err := json.Marshal(ledgerStateDisk{
		Version: ledgerStateVer,
		Seen:    records,
	})
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.storeDir, ledgerStateFile), data, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ledger-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Service) pruneExpiredLocked(now int64) {
	if len(s.order) == 0 {
		return
	}
	kept := s.order[:0]
	for _, id := range s.order {
		rec, ok := s.seen[id]
		if !ok {
			continue
		}
		if now > rec.ExpiresAt {
			delete(s.seen, id)
			continue
		}
		kept = append(kept, id)
	}
	// Clear trailing references so evicted strings can be GC'd.
	for i := len(kept); i < len(s.order); i++ {
		s.order[i] = ""
	}
	s.order = kept
}

func pruneHits(hits []int64, cutoff int64) []int64 {
	n := 0
	for _, ts := range hits {
		if ts >= cutoff {
			hits[n] = ts
			n++
		}
	}
	return hits[:n]
}

func (s *Service) checkRateLimitLocked(from, to string, now int64) error {
	cutoff := now - int64(s.rateWindow.Seconds())
	pair := transferPair{from: from, to: to}

	ph := pruneHits(s.pairHits[pair], cutoff)
	if len(ph) == 0 {
		delete(s.pairHits, pair)
	} else {
		s.pairHits[pair] = ph
		if len(ph) >= s.maxPerPair {
			return ErrRateLimited
		}
	}

	sh := pruneHits(s.senderHits[from], cutoff)
	if len(sh) == 0 {
		delete(s.senderHits, from)
	} else {
		s.senderHits[from] = sh
		if len(sh) >= s.maxPerSender {
			return ErrRateLimited
		}
	}

	if _, exists := s.pairHits[pair]; !exists && len(s.pairHits) >= s.maxBuckets {
		for k, v := range s.pairHits {
			pv := pruneHits(v, cutoff)
			if len(pv) == 0 {
				delete(s.pairHits, k)
			} else {
				s.pairHits[k] = pv
			}
		}
		if len(s.pairHits) >= s.maxBuckets {
			return ErrRateLimited
		}
	}
	if _, exists := s.senderHits[from]; !exists && len(s.senderHits) >= s.maxBuckets {
		for k, v := range s.senderHits {
			sv := pruneHits(v, cutoff)
			if len(sv) == 0 {
				delete(s.senderHits, k)
			} else {
				s.senderHits[k] = sv
			}
		}
		if len(s.senderHits) >= s.maxBuckets {
			return ErrRateLimited
		}
	}
	return nil
}

func (s *Service) recordRateHitLocked(from, to string, now int64) {
	pair := transferPair{from: from, to: to}
	s.pairHits[pair] = append(s.pairHits[pair], now)
	s.senderHits[from] = append(s.senderHits[from], now)
}

func (s *Service) signAckIfRecipient(req ContributionTransfer) (*ContributionTransferAck, error) {
	s.mu.Lock()
	pub := s.ackPub
	signer := s.ackSigner
	s.mu.Unlock()
	if signer == nil || pub == "" || req.ToPub != pub {
		return nil, nil
	}
	ack := ContributionTransferAck{
		TransferID:        req.TransferID,
		FromPub:           req.FromPub,
		ToPub:             req.ToPub,
		AmountCents:       req.AmountCents,
		TransferTimestamp: req.Timestamp,
		Timestamp:         s.now().Unix(),
	}
	sig, err := signer(CanonicalAckBytes(ack))
	if err != nil {
		return nil, err
	}
	ack.SigB64 = sig
	return &ack, nil
}

func (s *Service) Manifest() *pb.PluginManifest { return Manifest() }

// Serve handles signed ContributionTransfer requests on /salp/official/ledger/1.0.
func (s *Service) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	r := bufio.NewReader(io.LimitReader(conn, 1<<20))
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
		if n == 0 || n > 512*1024 {
			return errors.New("ledger: invalid frame size")
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}
		var req ContributionTransfer
		var resp map[string]any
		if err := json.Unmarshal(raw, &req); err != nil {
			resp = map[string]any{"ok": false, "error": err.Error()}
		} else if err := s.applySignedTransfer(req); err != nil {
			resp = map[string]any{"ok": false, "error": err.Error()}
		} else {
			resp = map[string]any{
				"ok":          true,
				"transfer_id": req.TransferID,
				"balance":     s.Ledger.Balance(req.ToPub),
			}
			if ack, err := s.signAckIfRecipient(req); err == nil && ack != nil {
				resp["ack"] = ack
			}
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

func (s *Service) applySignedTransfer(req ContributionTransfer) error {
	if err := req.Verify(); err != nil {
		return err
	}
	now := s.now().Unix()
	skew := now - req.Timestamp
	if skew < -ContributionTransferSkew || skew > ContributionTransferSkew {
		return errors.New("ledger: transfer timestamp outside skew window")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	s.pruneExpiredLocked(now)

	if _, exists := s.seen[req.TransferID]; exists {
		return ErrTransferReplayed
	}
	if len(s.seen) >= s.maxSeen {
		return ErrDedupStoreFull
	}
	if err := s.checkRateLimitLocked(req.FromPub, req.ToPub, now); err != nil {
		return err
	}
	if err := s.Ledger.Transfer(req.FromPub, req.ToPub, req.AmountCents); err != nil {
		return err
	}
	expiresAt := now + int64(s.seenTTL.Seconds())
	if end := req.Timestamp + ContributionTransferSkew; end > expiresAt {
		expiresAt = end
	}
	s.seen[req.TransferID] = seenTransferRecord{
		TransferID: req.TransferID,
		TransferTS: req.Timestamp,
		SeenAt:     now,
		ExpiresAt:  expiresAt,
	}
	s.order = append(s.order, req.TransferID)
	if err := s.persistLocked(); err != nil {
		delete(s.seen, req.TransferID)
		s.order = s.order[:len(s.order)-1]
		_ = s.Ledger.Transfer(req.ToPub, req.FromPub, req.AmountCents)
		return err
	}
	s.recordRateHitLocked(req.FromPub, req.ToPub, now)
	return nil
}

// SendTransfer submits one signed ContributionTransfer over conn.
func SendTransfer(conn net.Conn, req ContributionTransfer) (map[string]any, error) {
	raw, err := json.Marshal(req)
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
	if n > 512*1024 {
		return nil, errors.New("ledger: oversized response")
	}
	respRaw := make([]byte, n)
	if _, err := io.ReadFull(conn, respRaw); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(respRaw, &out)
}

// ServeHTTP serves the official Ledger plugin workspace mounted at /p/ledger/.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/p/ledger")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/api/balance" && r.Method == http.MethodGet:
		peer := r.URL.Query().Get("peer")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"peer": peer, "balance": s.Ledger.Balance(peer)})
	case path == "/api/credit" && r.Method == http.MethodPost:
		http.Error(w, "direct credit disabled; contribution units start at 100 and move only via transfer", http.StatusForbidden)
	case path == "/api/transfer" && r.Method == http.MethodPost:
		var req struct {
			From   string `json:"from"`
			To     string `json:"to"`
			Amount int64  `json:"amount"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil || req.From == "" || req.To == "" || req.Amount <= 0 {
			http.Error(w, "invalid transfer request", http.StatusBadRequest)
			return
		}
		if err := s.Ledger.Transfer(req.From, req.To, req.Amount); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"from_balance": s.Ledger.Balance(req.From),
			"to_balance":   s.Ledger.Balance(req.To),
		})
	default:
		http.NotFound(w, r)
	}
}

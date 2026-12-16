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
	"strings"
	"time"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// Service wraps Ledger to provide BuiltinPlugin stream transfer handling and
// HTTP workspace endpoints under /p/ledger/.
type Service struct {
	Ledger *Ledger
}

// NewService creates a ledger plugin service backed by l (or a new Ledger).
func NewService(l *Ledger) *Service {
	if l == nil {
		l = NewLedger()
	}
	return &Service{Ledger: l}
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
	if req.AmountCents <= 0 || req.AmountCents > MaxContributionTransferCents {
		return errors.New("ledger: invalid transfer amount")
	}
	skew := time.Now().Unix() - req.Timestamp
	if skew < -ContributionTransferSkew || skew > ContributionTransferSkew {
		return errors.New("ledger: transfer timestamp outside skew window")
	}
	if !VerifyBytesB64(req.FromPub, CanonicalTransferBytes(req), req.SigB64) {
		return errors.New("ledger: invalid transfer signature")
	}
	return s.Ledger.Transfer(req.FromPub, req.ToPub, req.AmountCents)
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
	case path == "/" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><title>Salp Ledger</title></head><body><h1>Salp 推荐 · 贡献值账本与配额策略</h1><p>协议: %s · QuotaHook 已就绪</p></body></html>", ProtocolLedger)
	case path == "/api/balance" && r.Method == http.MethodGet:
		peer := r.URL.Query().Get("peer")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"peer": peer, "balance": s.Ledger.Balance(peer)})
	case path == "/api/credit" && r.Method == http.MethodPost:
		var req struct {
			Peer   string `json:"peer"`
			Amount int64  `json:"amount"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil || req.Peer == "" {
			http.Error(w, "invalid credit request", http.StatusBadRequest)
			return
		}
		if err := s.Ledger.Credit(req.Peer, req.Amount); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "balance": s.Ledger.Balance(req.Peer)})
	default:
		http.NotFound(w, r)
	}
}

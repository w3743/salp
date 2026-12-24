package mailbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

const SlotRPCProtocol = "/salp/core/mailbox/1.0"
const rpcRequestMax = 24 << 10
const rpcResponseMax = 768 << 10
const rpcTimeout = 8 * time.Second

type slotRequest struct {
	Op               string
	Envelope         *SlotEnvelope `json:",omitempty"`
	Slot, Cursor, ID string
	Limit            int
	Token            []byte `json:",omitempty"`
}
type slotResponse struct {
	Error   string
	Records []SlotEnvelope
}

func readSlotFrame(r io.Reader, max uint32, out any) error {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(b[:])
	if n == 0 || n > max {
		return ErrInvalid
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return ErrInvalid
	}
	if dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func writeSlotFrame(w io.Writer, max int, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > max {
		return ErrInvalid
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	frame = append(frame, raw...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	return err
}

func slotRPCCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrAckDenied):
		return "denied"
	case errors.Is(err, ErrNotFound):
		return "not-found"
	case errors.Is(err, ErrSlotCapacity):
		return "capacity"
	case errors.Is(err, ErrSlotRateLimited):
		return "rate-limited"
	default:
		return "internal"
	}
}

// slotPeerBudget is a fixed-window per-peer put budget (SALP-M12 item 1).
type slotPeerBudget struct {
	count int
	reset time.Time
}

type slotPeerLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxPer  int
	now     func() time.Time
	budgets map[string]*slotPeerBudget
}

func newSlotPeerLimiter(window time.Duration, maxPer int) *slotPeerLimiter {
	return &slotPeerLimiter{window: window, maxPer: maxPer, now: time.Now, budgets: make(map[string]*slotPeerBudget)}
}

func (l *slotPeerLimiter) allow(peer string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.budgets[peer]
	if b == nil || !now.Before(b.reset) {
		l.budgets[peer] = &slotPeerBudget{count: 1, reset: now.Add(l.window)}
		return true
	}
	if b.count >= l.maxPer {
		return false
	}
	b.count++
	return true
}

// defaultSlotPeerLimiter bounds stranger puts on the slot RPC (10/min/peer).
var defaultSlotPeerLimiter = newSlotPeerLimiter(time.Minute, 10)

func slotRPCError(code string) error {
	switch code {
	case "":
		return nil
	case "invalid":
		return ErrInvalid
	case "denied":
		return ErrAckDenied
	case "not-found":
		return ErrNotFound
	case "capacity":
		return ErrSlotCapacity
	default:
		return errors.New("mailbox RPC failed")
	}
}

func RegisterSlotRPC(mux *transport.Mux, s *SlotStore) error {
	if mux == nil || s == nil {
		return ErrInvalid
	}
	queue := make(chan struct{}, 32)
	return mux.RegisterProtocol(SlotRPCProtocol, func(ctx context.Context, stream transport.Stream) error {
		if stream.PeerID() == "" || stream.ProtocolID() != SlotRPCProtocol {
			return ErrAckDenied
		}
		select {
		case queue <- struct{}{}:
			defer func() { <-queue }()
		default:
			return ErrSlotCapacity
		}
		ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		if err := stream.SetDeadline(deadline); err != nil {
			return err
		}
		var req slotRequest
		if err := readSlotFrame(stream, rpcRequestMax, &req); err != nil {
			return err
		}
		var resp slotResponse
		err := ErrInvalid
		switch req.Op {
		case "put":
			if req.Envelope != nil && req.Slot == "" && req.Cursor == "" && req.ID == "" && req.Limit == 0 && len(req.Token) == 0 {
				if !defaultSlotPeerLimiter.allow(stream.PeerID()) {
					err = ErrSlotRateLimited
				} else {
					err = s.Put(ctx, *req.Envelope)
				}
			}
		case "pull":
			if req.Envelope == nil && req.ID == "" && len(req.Token) == 0 {
				resp.Records, err = s.Pull(ctx, req.Slot, req.Cursor, req.Limit)
			}
		case "ack":
			if req.Envelope == nil && req.Cursor == "" && req.Limit == 0 {
				err = s.Ack(ctx, req.Slot, req.ID, req.Token)
			}
		}
		resp.Error = slotRPCCode(err)
		return writeSlotFrame(stream, rpcResponseMax, resp)
	})
}

type SlotClient struct {
	mux  *transport.Mux
	peer string
}

func NewSlotClient(mux *transport.Mux, peer string) *SlotClient {
	return &SlotClient{mux: mux, peer: peer}
}
func (c *SlotClient) call(ctx context.Context, req slotRequest) (resp slotResponse, err error) {
	id, addr, ok := strings.Cut(c.peer, "@")
	if c.mux == nil || !ok || !validSlotHex(id, 16) || addr == "" {
		return resp, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	conn, err := c.mux.OpenStream(ctx, c.peer, SlotRPCProtocol)
	if err != nil {
		return resp, err
	}
	defer conn.Close()
	if conn.PeerID() != id {
		return resp, ErrAckDenied
	}
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return resp, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if err = writeSlotFrame(conn, rpcRequestMax, req); err != nil {
		return resp, err
	}
	if err = readSlotFrame(conn, rpcResponseMax, &resp); err != nil {
		return resp, err
	}
	return resp, slotRPCError(resp.Error)
}
func (c *SlotClient) Put(ctx context.Context, e SlotEnvelope) error {
	_, err := c.call(ctx, slotRequest{Op: "put", Envelope: &e})
	return err
}
func (c *SlotClient) Pull(ctx context.Context, slot, cursor string, limit int) ([]SlotEnvelope, error) {
	r, err := c.call(ctx, slotRequest{Op: "pull", Slot: slot, Cursor: cursor, Limit: limit})
	if err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = SlotMaxPage
	}
	if limit < 0 || limit > SlotMaxPage || len(r.Records) > limit {
		return nil, ErrInvalid
	}
	now := time.Now().Unix()
	for _, v := range r.Records {
		if !validSlotRecord(v, now) || v.SlotID != slot || v.EnvelopeID <= cursor {
			return nil, ErrInvalid
		}
		cursor = v.EnvelopeID
	}
	return r.Records, nil
}
func (c *SlotClient) Ack(ctx context.Context, slot, id string, token []byte) error {
	_, err := c.call(ctx, slotRequest{Op: "ack", Slot: slot, ID: id, Token: token})
	return err
}

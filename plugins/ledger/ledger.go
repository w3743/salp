package ledger

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/w3743/salp/pkg/routing"
)

// ErrInsufficientBalance indicates a peer cannot pay for a flow.
var ErrInsufficientBalance = errors.New("ledger: insufficient contribution balance")

const bytesPerMiB = 1 << 20

// Ledger is the official experimental contribution ledger and quota policy
// plugin. It implements routing.QuotaHook so it can be registered on the
// router for pre-flight byte charging.
type Ledger struct {
	mu       sync.RWMutex
	balances map[string]int64
	costs    map[routing.FlowType]int64 // price per MiB in ledger units
}

var _ routing.QuotaHook = (*Ledger)(nil)

// NewLedger creates an empty ledger.
func NewLedger() *Ledger {
	return &Ledger{
		balances: make(map[string]int64),
		costs:    make(map[routing.FlowType]int64),
	}
}

// SetCost sets the per-MiB price for a flow. Zero makes the flow free.
func (l *Ledger) SetCost(flow routing.FlowType, pricePerMiB int64) error {
	if pricePerMiB < 0 {
		return errors.New("ledger: negative price")
	}
	l.mu.Lock()
	l.costs[flow] = pricePerMiB
	l.mu.Unlock()
	return nil
}

// Credit adds contribution units to peerID.
func (l *Ledger) Credit(peerID string, amount int64) error {
	if peerID == "" || amount <= 0 {
		return errors.New("ledger: credit requires peer and positive amount")
	}
	l.mu.Lock()
	l.balances[peerID] += amount
	l.mu.Unlock()
	return nil
}

// Balance returns the current contribution balance for peerID.
func (l *Ledger) Balance(peerID string) int64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.balances[peerID]
}

// Transfer moves units between two peers atomically.
func (l *Ledger) Transfer(from, to string, amount int64) error {
	if from == "" || to == "" || amount <= 0 {
		return errors.New("ledger: transfer requires peers and positive amount")
	}
	if from == to {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.balances[from] < amount {
		return fmt.Errorf("%w: have %d need %d", ErrInsufficientBalance, l.balances[from], amount)
	}
	l.balances[from] -= amount
	l.balances[to] += amount
	return nil
}

// Quote computes the cost for bytes on flowType. Partial MiB are rounded up.
func (l *Ledger) Quote(flowType routing.FlowType, bytes int64) int64 {
	if bytes <= 0 {
		return 0
	}
	l.mu.RLock()
	price := l.costs[flowType]
	l.mu.RUnlock()
	if price <= 0 {
		return 0
	}
	mib := bytes / bytesPerMiB
	if bytes%bytesPerMiB != 0 {
		mib++
	}
	if mib > math.MaxInt64/price {
		return math.MaxInt64
	}
	return price * mib
}

// Refund returns previously charged units (for failed transfers).
func (l *Ledger) Refund(peerID string, flowType routing.FlowType, bytes int64) {
	cost := l.Quote(flowType, bytes)
	if cost <= 0 {
		return
	}
	l.mu.Lock()
	l.balances[peerID] += cost
	l.mu.Unlock()
}

// Allow implements routing.QuotaHook by charging the peer's balance.
func (l *Ledger) Allow(ctx context.Context, flowType routing.FlowType, peerID string, bytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bytes < 0 {
		return fmt.Errorf("ledger: negative quota request %d", bytes)
	}
	cost := l.Quote(flowType, bytes)
	if cost == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.balances[peerID] < cost {
		return fmt.Errorf("%w: have %d need %d", ErrInsufficientBalance, l.balances[peerID], cost)
	}
	l.balances[peerID] -= cost
	return nil
}

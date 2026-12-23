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

// ErrBalanceOverflow indicates a credit or transfer would overflow int64.
var ErrBalanceOverflow = errors.New("ledger: balance overflow")

const bytesPerMiB = 1 << 20

type chargeKey struct {
	peerID   string
	flowType routing.FlowType
}

// Ledger is the official experimental contribution ledger and quota policy
// plugin. It implements routing.QuotaHook so it can be registered on the
// router for pre-flight byte charging.
// DefaultInitialBalance is the starting contribution balance assigned to every
// device. Units move only via Transfer (no arbitrary minting via Credit).
const DefaultInitialBalance int64 = 100

type Ledger struct {
	mu       sync.RWMutex
	initial  int64
	balances map[string]int64
	costs    map[routing.FlowType]int64 // price per MiB in ledger units
	charged  map[chargeKey]int64        // outstanding charged units eligible for Refund
}

var _ routing.QuotaHook = (*Ledger)(nil)

// NewLedger creates an empty ledger (zero initial balance, used by unit tests).
func NewLedger() *Ledger {
	return &Ledger{
		balances: make(map[string]int64),
		costs:    make(map[routing.FlowType]int64),
		charged:  make(map[chargeKey]int64),
	}
}

// NewLedgerWithInitial creates a ledger where every peer starts with initial units.
func NewLedgerWithInitial(initial int64) *Ledger {
	if initial < 0 {
		initial = 0
	}
	return &Ledger{
		initial:  initial,
		balances: make(map[string]int64),
		costs:    make(map[routing.FlowType]int64),
		charged:  make(map[chargeKey]int64),
	}
}

func (l *Ledger) balanceLocked(peerID string) int64 {
	if bal, ok := l.balances[peerID]; ok {
		return bal
	}
	if peerID == "" {
		return 0
	}
	return l.initial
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
	defer l.mu.Unlock()
	if l.balanceLocked(peerID) > math.MaxInt64-amount {
		return ErrBalanceOverflow
	}
	l.balances[peerID] = l.balanceLocked(peerID) + amount
	return nil
}

// Balance returns the current contribution balance for peerID.
func (l *Ledger) Balance(peerID string) int64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.balanceLocked(peerID)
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
	fromBal := l.balanceLocked(from)
	if fromBal < amount {
		return fmt.Errorf("%w: have %d need %d", ErrInsufficientBalance, fromBal, amount)
	}
	toBal := l.balanceLocked(to)
	if toBal > math.MaxInt64-amount {
		return ErrBalanceOverflow
	}
	l.balances[from] = fromBal - amount
	l.balances[to] = toBal + amount
	return nil
}

// Quote computes the cost for bytes on flowType. Partial MiB are rounded up.
// Multiplication saturates at math.MaxInt64 instead of overflowing.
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

// Refund returns previously charged units (for failed transfers), capped at the
// outstanding charged balance recorded by Allow for (peerID, flowType).
func (l *Ledger) Refund(peerID string, flowType routing.FlowType, bytes int64) {
	cost := l.Quote(flowType, bytes)
	if cost <= 0 {
		return
	}
	key := chargeKey{peerID: peerID, flowType: flowType}
	l.mu.Lock()
	defer l.mu.Unlock()
	avail := l.charged[key]
	if avail <= 0 {
		return
	}
	if cost > avail {
		cost = avail
	}
	if avail == cost {
		delete(l.charged, key)
	} else {
		l.charged[key] = avail - cost
	}
	if l.balances[peerID] > math.MaxInt64-cost {
		l.balances[peerID] = math.MaxInt64
	} else {
		l.balances[peerID] += cost
	}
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
	if cost < 0 {
		return fmt.Errorf("ledger: invalid negative quota cost %d", cost)
	}
	if cost == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.balances[peerID] < cost {
		return fmt.Errorf("%w: have %d need %d", ErrInsufficientBalance, l.balances[peerID], cost)
	}
	l.balances[peerID] -= cost
	key := chargeKey{peerID: peerID, flowType: flowType}
	if l.charged[key] > math.MaxInt64-cost {
		l.charged[key] = math.MaxInt64
	} else {
		l.charged[key] += cost
	}
	return nil
}

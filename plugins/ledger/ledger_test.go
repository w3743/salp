package ledger

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/w3743/salp/pkg/routing"
)

func TestLedgerTransferAndQuotaHook(t *testing.T) {
	l := NewLedger()
	if err := l.Credit("alice", 10); err != nil {
		t.Fatal(err)
	}
	if err := l.Transfer("alice", "bob", 3); err != nil {
		t.Fatal(err)
	}
	if l.Balance("alice") != 7 || l.Balance("bob") != 3 {
		t.Fatalf("balances alice=%d bob=%d", l.Balance("alice"), l.Balance("bob"))
	}
	if err := l.Transfer("bob", "alice", 4); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected insufficient balance, got %v", err)
	}
	if err := l.SetCost(routing.FlowChat, 2); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := l.Allow(ctx, routing.FlowChat, "alice", 2*bytesPerMiB); err != nil {
		t.Fatalf("allow: %v", err)
	}
	if l.Balance("alice") != 3 {
		t.Fatalf("alice balance after charge = %d", l.Balance("alice"))
	}
	if err := l.Allow(ctx, routing.FlowChat, "alice", 2*bytesPerMiB); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected charge rejection, got %v", err)
	}
	// Free flow never charges.
	if err := l.Allow(ctx, routing.FlowExit, "alice", 100*bytesPerMiB); err != nil {
		t.Fatalf("free flow denied: %v", err)
	}
	// Refund restores the charge and rounding is per started MiB.
	l.Refund("alice", routing.FlowChat, 2*bytesPerMiB)
	if l.Balance("alice") != 7 {
		t.Fatalf("alice balance after refund = %d", l.Balance("alice"))
	}
	if got := l.Quote(routing.FlowChat, 1); got != 2 {
		t.Fatalf("quote 1 byte = %d", got)
	}
}

func TestLedgerRegisteredWithRouter(t *testing.T) {
	r := routing.NewRouter(routing.RoleLeaf)
	l := NewLedger()
	if err := l.Credit("peer", 1); err != nil {
		t.Fatal(err)
	}
	if err := l.SetCost(routing.FlowMailbox, 1); err != nil {
		t.Fatal(err)
	}
	r.RegisterQuotaHook(l)
	if err := r.CheckQuotas(context.Background(), routing.FlowMailbox, "peer", bytesPerMiB); err != nil {
		t.Fatalf("router quota check: %v", err)
	}
	if err := r.CheckQuotas(context.Background(), routing.FlowMailbox, "peer", bytesPerMiB); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected second check to fail, got %v", err)
	}
}

func TestLedgerRejectsNegativeBytesAndSaturatesQuoteOverflow(t *testing.T) {
	l := NewLedger()
	if err := l.SetCost(routing.FlowChat, math.MaxInt64/2); err != nil {
		t.Fatal(err)
	}
	if got := l.Quote(routing.FlowChat, math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("expected saturated MaxInt64 quote, got %d", got)
	}
	if err := l.Allow(context.Background(), routing.FlowChat, "peer", -1); err == nil {
		t.Fatal("expected negative byte quota request to fail")
	}
}

// Ported from audit PoC TestQuoteOverflowInvertsCharge (inverted assertions).
func TestQuoteOverflowAndUnpairedRefund(t *testing.T) {
	ctx := context.Background()

	// Case 1: price 2^62 x 4MiB must saturate (not wrap to 0 / free).
	l1 := NewLedger()
	_ = l1.SetCost(routing.FlowChat, 1<<62)
	_ = l1.Credit("alice", 100)
	if got := l1.Quote(routing.FlowChat, 4<<20); got != math.MaxInt64 {
		t.Fatalf("4MiB at price 2^62: got %d, want MaxInt64", got)
	}
	if err := l1.Allow(ctx, routing.FlowChat, "alice", 4<<20); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance on saturated charge, got %v", err)
	}
	if l1.Balance("alice") != 100 {
		t.Fatalf("alice balance mutated: %d", l1.Balance("alice"))
	}

	// Case 2: huge bytes just under 2^63 must not wrap negative or credit balance.
	l2 := NewLedger()
	_ = l2.SetCost(routing.FlowChat, (1<<21)+1)
	_ = l2.Credit("alice", 100)
	hugeBytes := int64(math.MaxInt64) - (1 << 20) + 2
	if got := l2.Quote(routing.FlowChat, hugeBytes); got != math.MaxInt64 {
		t.Fatalf("huge bytes quote: got %d, want MaxInt64", got)
	}
	if err := l2.Allow(ctx, routing.FlowChat, "alice", hugeBytes); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance on huge-bytes allow, got %v", err)
	}
	if l2.Balance("alice") != 100 {
		t.Fatalf("alice balance changed on rejected huge flow: %d", l2.Balance("alice"))
	}

	// Case 3: MaxInt64 bytes at price 2^62 rejected on small balance.
	l2b := NewLedger()
	_ = l2b.SetCost(routing.FlowChat, 1<<62)
	_ = l2b.Credit("alice", 100)
	if err := l2b.Allow(ctx, routing.FlowChat, "alice", 1<<63-1); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance, got %v", err)
	}

	// Case 4: unpaired Refund must not mint credits without a prior charge.
	l3 := NewLedger()
	_ = l3.SetCost(routing.FlowChat, 1)
	l3.Refund("alice", routing.FlowChat, 2<<20)
	if l3.Balance("alice") != 0 {
		t.Fatalf("unpaired refund minted %d units", l3.Balance("alice"))
	}

	// Case 5: double Refund cannot exceed the original charged amount.
	_ = l3.Credit("alice", 5)
	if err := l3.Allow(ctx, routing.FlowChat, "alice", 2<<20); err != nil {
		t.Fatalf("allow: %v", err)
	}
	l3.Refund("alice", routing.FlowChat, 2<<20)
	l3.Refund("alice", routing.FlowChat, 2<<20)
	if l3.Balance("alice") != 5 {
		t.Fatalf("double refund exceeded original charge: got %d, want 5", l3.Balance("alice"))
	}

	// Case 6: Credit and Transfer must reject balance overflow instead of wrapping negative.
	l4 := NewLedger()
	if err := l4.Credit("alice", math.MaxInt64); err != nil {
		t.Fatalf("initial max credit: %v", err)
	}
	if err := l4.Credit("alice", 1); !errors.Is(err, ErrBalanceOverflow) {
		t.Fatalf("expected ErrBalanceOverflow on credit, got %v", err)
	}
	if err := l4.Credit("bob", 10); err != nil {
		t.Fatal(err)
	}
	if err := l4.Transfer("bob", "alice", 1); !errors.Is(err, ErrBalanceOverflow) {
		t.Fatalf("expected ErrBalanceOverflow on transfer, got %v", err)
	}
	if l4.Balance("bob") != 10 {
		t.Fatalf("sender debited on overflow transfer: %d", l4.Balance("bob"))
	}
}

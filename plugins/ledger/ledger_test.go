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

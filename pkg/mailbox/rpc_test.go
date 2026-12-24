package mailbox

import (
	"testing"
	"time"
)

func TestSlotPeerLimiterFixedWindow(t *testing.T) {
	base := time.Now()
	l := newSlotPeerLimiter(time.Minute, 3)
	l.now = func() time.Time { return base }
	for i := 0; i < 3; i++ {
		if !l.allow("p1") {
			t.Fatalf("allow rejected within window at %d", i)
		}
	}
	if l.allow("p1") {
		t.Fatal("window exceeded but allowed")
	}
	if !l.allow("p2") {
		t.Fatal("second peer shares budget")
	}
	l.now = func() time.Time { return base.Add(2 * time.Minute) }
	if !l.allow("p1") {
		t.Fatal("new window did not reset budget")
	}
	if slotRPCCode(ErrSlotRateLimited) != "rate-limited" {
		t.Fatalf("code mapping wrong: %s", slotRPCCode(ErrSlotRateLimited))
	}
}

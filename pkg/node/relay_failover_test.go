package node

import (
	"errors"
	"testing"
	"time"
)

func TestRelayFailoverSelectorLifecycle(t *testing.T) {
	now := time.Unix(1_766_000_000, 0)
	sel := NewRelayFailoverSelector([]string{"relay-primary:11010", "relay-backup:11010"}, 30*time.Second)

	// 1. Direct path is preferred when reachable.
	st, err := sel.Select(now, "192.168.1.5:11010", true, func(string) bool { return true })
	if err != nil || st.Mode != PathDirect || st.ActiveAddr != "192.168.1.5:11010" || !st.IsPrimary {
		t.Fatalf("expected direct path, got %+v err=%v", st, err)
	}

	// 2. Direct lost, primary healthy -> uses primary relay.
	st, err = sel.Select(now, "", false, func(addr string) bool { return addr == "relay-primary:11010" })
	if err != nil || st.Mode != PathRelay || st.ActiveAddr != "relay-primary:11010" || !st.IsPrimary {
		t.Fatalf("expected primary relay, got %+v err=%v", st, err)
	}

	// 3. Primary fails -> switches to backup relay and puts primary in cooldown.
	st, err = sel.Select(now.Add(time.Second), "", false, func(addr string) bool {
		return addr == "relay-backup:11010"
	})
	if err != nil || st.Mode != PathRelay || st.ActiveAddr != "relay-backup:11010" || st.IsPrimary {
		t.Fatalf("expected failover to backup, got %+v err=%v", st, err)
	}

	// 4. During cooldown, primary is NOT probed even if healthy again.
	probedPrimary := false
	st, err = sel.Select(now.Add(10*time.Second), "", false, func(addr string) bool {
		if addr == "relay-primary:11010" {
			probedPrimary = true
		}
		return true
	})
	if err != nil || probedPrimary || st.ActiveAddr != "relay-backup:11010" {
		t.Fatalf("expected backup during cooldown without probing primary: probed=%v st=%+v err=%v", probedPrimary, st, err)
	}

	// 5. After cooldown expires and primary recovers -> returns to primary.
	st, err = sel.Select(now.Add(35*time.Second), "", false, func(string) bool { return true })
	if err != nil || st.Mode != PathRelay || st.ActiveAddr != "relay-primary:11010" || !st.IsPrimary {
		t.Fatalf("expected recovery to primary after cooldown, got %+v err=%v", st, err)
	}

	// 6. All relays fail -> PathOffline + ErrNoHealthyPath.
	st, err = sel.Select(now.Add(40*time.Second), "", false, func(string) bool { return false })
	if !errors.Is(err, ErrNoHealthyPath) || st.Mode != PathOffline {
		t.Fatalf("expected offline error, got %+v err=%v", st, err)
	}
}

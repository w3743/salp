package relayledger

import (
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func pair(t *testing.T) (Key, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Key(public), private
}

func TestSettlementAndRestart(t *testing.T) {
	authority, _ := pair(t)
	payer, payerPriv := pair(t)
	relay1, relay1Priv := pair(t)
	relay2, relay2Priv := pair(t)
	destination, destPriv := pair(t)
	dir := t.TempDir()
	now := time.Unix(2000, 0)
	l, err := Open(dir, authority)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Credit(payer, 100); err != nil {
		t.Fatal(err)
	}
	a := Authorization{Authority: authority, Nonce: [32]byte{1}, Payer: payer, Destination: destination, ExpiresUnix: now.Add(time.Minute).Unix(), Hops: []Hop{{relay1, 1, 20 * MiB}, {relay2, 2, 20 * MiB}}}
	a.Sign(payerPriv)
	tampered := a
	tampered.ExpiresUnix++
	if _, err = l.Reserve(tampered, now); err == nil {
		t.Fatal("tampered authorization accepted")
	}
	id, err := l.Reserve(a, now)
	if err != nil || l.Balance(payer) != 40 {
		t.Fatalf("reservation: %v, %d", err, l.Balance(payer))
	}
	if _, err = l.Reserve(a, now); err == nil {
		t.Fatal("replayed reservation")
	}
	if err = l.Finish(id, now); err == nil {
		t.Fatal("early release")
	}
	r := Receipt{RouteID: id, Hop: 0, Bytes: 10 * MiB}
	r.SignRelay(relay1Priv)
	r.SignNext(destPriv)
	if _, err = l.Settle(r, now); err == nil {
		t.Fatal("wrong next hop accepted")
	}
	r.SignNext(relay2Priv)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Settle(r, now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if l.Balance(relay1) != 10 {
		t.Fatalf("duplicate payment: %d", l.Balance(relay1))
	}
	l, err = Open(dir, authority)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := l.Settle(r, now); n != 0 || err != nil {
		t.Fatalf("restart replay: %d, %v", n, err)
	}
	r = Receipt{RouteID: id, Hop: 1, Bytes: 10 * MiB}
	r.SignRelay(relay2Priv)
	r.SignNext(destPriv)
	if n, err := l.Settle(r, now); n != 20 || err != nil {
		t.Fatalf("second hop: %d, %v", n, err)
	}
	bad := Receipt{RouteID: id, Hop: 1, Bytes: 20*MiB + 1}
	bad.SignRelay(relay2Priv)
	bad.SignNext(destPriv)
	if _, err := l.Settle(bad, now); err == nil {
		t.Fatal("cap exceeded")
	}
	expires := time.Unix(a.ExpiresUnix, 0)
	if err = l.Finish(id, expires); err != nil {
		t.Fatal(err)
	}
	if err = l.Finish(id, expires); err != nil {
		t.Fatal(err)
	}
	if l.Balance(payer) != 70 || l.Balance(relay1) != 10 || l.Balance(relay2) != 20 || l.Balance(destination) != 0 {
		t.Fatal("supply changed")
	}
}

func TestRejectedOverflowAndFailedWrite(t *testing.T) {
	authority, _ := pair(t)
	payer, _ := pair(t)
	l, err := Open(t.TempDir(), authority)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Credit(payer, math.MaxInt64); err != nil {
		t.Fatal(err)
	}
	if err = l.Credit(payer, 1); err == nil {
		t.Fatal("supply overflow")
	}
	if _, err = price(math.MaxInt64, math.MaxInt64); err == nil {
		t.Fatal("price overflow")
	}
	l, err = Open(t.TempDir(), authority)
	if err != nil {
		t.Fatal(err)
	}
	l.path = filepath.Join(l.path, "nonexistent", "ledger")
	if err = l.Credit(payer, 5); err == nil || l.Balance(payer) != 0 {
		t.Fatal("failed write changed balance")
	}
}

// Package relayledger implements single-authority relay settlement. It does not
// prove physical traffic: a relay and its next hop can agree on a count, but
// cannot spend more than the payer authorized. A trusted operator provisions
// credits and runs exactly one Ledger instance per persistent file.
package relayledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const MiB = 1 << 20
const MaxHops = 16
const MaxLifetime = 24 * time.Hour

type Key [ed25519.PublicKeySize]byte

type Hop struct {
	Relay        Key
	PointsPerMiB int64
	MaxBytes     int64
}

type Authorization struct {
	Authority   Key
	Nonce       [32]byte
	Payer       Key
	Destination Key
	ExpiresUnix int64
	Hops        []Hop
	Signature   []byte
}

func (a Authorization) signingBytes() []byte {
	a.Signature = nil
	b, _ := json.Marshal(a)
	return append([]byte("salp/relay-authorize/v1\x00"), b...)
}

func (a Authorization) ID() string {
	h := sha256.Sum256(a.signingBytes())
	return hex.EncodeToString(h[:])
}

func (a *Authorization) Sign(key ed25519.PrivateKey) {
	a.Signature = ed25519.Sign(key, a.signingBytes())
}

type Receipt struct {
	RouteID        string
	Hop            int
	Bytes          int64
	RelaySignature []byte
	NextSignature  []byte
}

func (r Receipt) signingBytes(role string) []byte {
	b, _ := json.Marshal(struct {
		RouteID string
		Hop     int
		Bytes   int64
	}{r.RouteID, r.Hop, r.Bytes})
	return append([]byte("salp/relay-receipt/v1/"+role+"\x00"), b...)
}
func (r *Receipt) SignRelay(key ed25519.PrivateKey) {
	r.RelaySignature = ed25519.Sign(key, r.signingBytes("relay"))
}
func (r *Receipt) SignNext(key ed25519.PrivateKey) {
	r.NextSignature = ed25519.Sign(key, r.signingBytes("next"))
}

func keyID(k Key) string { return hex.EncodeToString(k[:]) }

type route struct {
	Auth       Authorization
	Watermarks []int64
	Remaining  int64
	Closed     bool
}

type state struct {
	Version   int
	Authority Key
	Supply    int64
	Balances  map[string]int64
	Routes    map[string]route
}

type Ledger struct {
	mu   sync.Mutex
	path string
	s    state
}

// Open opens a ledger in dir. The embedding process must exclusively own dir
// and must not edit, replace, or restore an older snapshot behind this ledger.
func Open(dir string, authority Key) (*Ledger, error) {
	if authority == (Key{}) {
		return nil, errors.New("relayledger: missing authority")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	l := &Ledger{path: filepath.Join(dir, "relay-ledger-v1.json"), s: state{1, authority, 0, map[string]int64{}, map[string]route{}}}
	b, err := os.ReadFile(l.path)
	if os.IsNotExist(err) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	l.s = state{}
	if err = json.Unmarshal(b, &l.s); err != nil {
		return nil, err
	}
	if l.s.Version != 1 || l.s.Authority != authority || l.s.Balances == nil || l.s.Routes == nil || l.s.Supply < 0 {
		return nil, errors.New("relayledger: invalid snapshot or wrong authority")
	}
	return l, nil
}

func (l *Ledger) Balance(k Key) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Balances[keyID(k)]
}

// Credit provisions points through the embedding operator, never through a receipt.
func (l *Ledger) Credit(k Key, amount int64) error {
	if k == (Key{}) || amount <= 0 {
		return errors.New("relayledger: invalid credit")
	}
	return l.change(func(s *state) error {
		if s.Supply > math.MaxInt64-amount {
			return errors.New("relayledger: supply limit")
		}
		s.Supply += amount
		s.Balances[keyID(k)] += amount
		return nil
	})
}

// price rounds up once per cumulative whole-or-partial MiB for this hop.
func price(bytes, tariff int64) (int64, error) {
	if bytes < 0 || tariff < 0 {
		return 0, errors.New("relayledger: negative metering value")
	}
	units := bytes / MiB
	if bytes%MiB != 0 {
		units++
	}
	if tariff > 0 && units > math.MaxInt64/tariff {
		return 0, errors.New("relayledger: price overflow")
	}
	return units * tariff, nil
}

func (l *Ledger) Reserve(a Authorization, now time.Time) (string, error) {
	if a.Nonce == ([32]byte{}) || a.Payer == (Key{}) || a.Destination == (Key{}) || a.Destination == a.Payer ||
		len(a.Hops) == 0 || len(a.Hops) > MaxHops || a.ExpiresUnix <= now.Unix() || a.ExpiresUnix > now.Add(MaxLifetime).Unix() ||
		!ed25519.Verify(a.Payer[:], a.signingBytes(), a.Signature) {
		return "", errors.New("relayledger: invalid authorization")
	}
	seen := map[Key]bool{a.Payer: true, a.Destination: true}
	var max int64
	for _, h := range a.Hops {
		n, err := price(h.MaxBytes, h.PointsPerMiB)
		if h.MaxBytes <= 0 || h.Relay == (Key{}) || seen[h.Relay] || err != nil || n > math.MaxInt64-max {
			return "", errors.New("relayledger: invalid route or cost cap")
		}
		max += n
		seen[h.Relay] = true
	}
	id := a.ID()
	err := l.change(func(s *state) error {
		if a.Authority != s.Authority {
			return errors.New("relayledger: wrong authority")
		}
		for _, existing := range s.Routes {
			if existing.Auth.Payer == a.Payer && existing.Auth.Nonce == a.Nonce {
				return errors.New("relayledger: payer nonce already used")
			}
		}
		if _, ok := s.Routes[id]; ok {
			return errors.New("relayledger: authorization already reserved")
		}
		k := keyID(a.Payer)
		if s.Balances[k] < max {
			return errors.New("relayledger: insufficient balance")
		}
		s.Balances[k] -= max
		a.Hops = append([]Hop(nil), a.Hops...)
		a.Signature = nil
		s.Routes[id] = route{a, make([]int64, len(a.Hops)), max, false}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// Settle pays the delta from the previous cumulative watermark. Repeated or
// out-of-order valid receipts do not charge the payer again.
func (l *Ledger) Settle(r Receipt, now time.Time) (int64, error) {
	var paid int64
	err := l.change(func(s *state) error {
		q, ok := s.Routes[r.RouteID]
		if !ok || r.Hop < 0 || r.Hop >= len(q.Auth.Hops) {
			return errors.New("relayledger: unknown route or hop")
		}
		h := q.Auth.Hops[r.Hop]
		next := q.Auth.Destination
		if r.Hop+1 < len(q.Auth.Hops) {
			next = q.Auth.Hops[r.Hop+1].Relay
		}
		if r.Bytes < 0 || r.Bytes > h.MaxBytes ||
			!ed25519.Verify(h.Relay[:], r.signingBytes("relay"), r.RelaySignature) ||
			!ed25519.Verify(next[:], r.signingBytes("next"), r.NextSignature) {
			return errors.New("relayledger: invalid receipt")
		}
		if r.Bytes <= q.Watermarks[r.Hop] {
			return errUnchanged
		}
		if q.Closed || now.Unix() >= q.Auth.ExpiresUnix {
			return errors.New("relayledger: settlement expired")
		}
		previous, _ := price(q.Watermarks[r.Hop], h.PointsPerMiB)
		current, _ := price(r.Bytes, h.PointsPerMiB)
		paid = current - previous
		if paid < 0 || paid > q.Remaining {
			return errors.New("relayledger: invalid reserve")
		}
		q.Remaining -= paid
		q.Watermarks[r.Hop] = r.Bytes
		s.Routes[r.RouteID] = q
		s.Balances[keyID(h.Relay)] += paid
		return nil
	})
	if err != nil {
		return 0, err
	}
	return paid, nil
}

// Finish returns unused funds after the settlement window. It retains the
// route watermark/tombstone so stale receipts cannot reactivate the reserve.
func (l *Ledger) Finish(id string, now time.Time) error {
	return l.change(func(s *state) error {
		q, ok := s.Routes[id]
		if !ok {
			return errors.New("relayledger: unknown route")
		}
		if q.Closed {
			return errUnchanged
		}
		if now.Unix() < q.Auth.ExpiresUnix {
			return errors.New("relayledger: settlement window still open")
		}
		s.Balances[keyID(q.Auth.Payer)] += q.Remaining
		q.Remaining = 0
		q.Closed = true
		s.Routes[id] = q
		return nil
	})
}

var errUnchanged = errors.New("relayledger: unchanged")

func (l *Ledger) change(f func(*state) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Clone before mutation so rejected updates or failed writes cannot change
	// live balances or watermarks.
	raw, err := json.Marshal(l.s)
	if err != nil {
		return err
	}
	var s state
	if err = json.Unmarshal(raw, &s); err != nil {
		return err
	}
	if err = f(&s); err == errUnchanged {
		return nil
	} else if err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := filepath.Dir(l.path)
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	tmp, err := os.CreateTemp(dir, ".relay-ledger-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), l.path); err != nil {
		return err
	}
	// After rename the write may already be visible. Keep memory consistent
	// even if the directory barrier fails; callers may retry receipts safely.
	l.s = s
	if err = syncDirectory(directory); err != nil {
		return fmt.Errorf("relayledger: snapshot installed, durability unconfirmed: %w", err)
	}
	return nil
}

package desktop

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/w3743/salp/pkg/sealer"
)

const proofRoute = "/__salp_desktop_instance"

type Instance struct {
	Addr string
	Key  string
}

func address(a string) bool {
	h, p, e := net.SplitHostPort(a)
	port, e2 := strconv.Atoi(p)
	return e == nil && e2 == nil && net.ParseIP(h).IsLoopback() && port > 0 && port <= 65535
}

func proof(k, nonce string) string {
	m := hmac.New(sha256.New, []byte(k))
	m.Write([]byte("salp-desktop-instance/v1\x00" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

func token() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (i Instance) verified() bool {
	if !address(i.Addr) || len(i.Key) != 64 {
		return false
	}
	n := token()
	h := &http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := h.Get("http://" + i.Addr + proofRoute + "?nonce=" + n)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 65))
	return e == nil && resp.StatusCode == 200 && hmac.Equal(b, []byte(proof(i.Key, n)))
}

// Prepare returns an owned listener, or a proven existing same-profile
// instance. It never sends the secret to the service at the contested port.
func Prepare(dir, addr string, fallback bool) (net.Listener, Instance, error) {
	path := filepath.Join(dir, "desktop-instance.json")
	if addr == "" {
		addr = "127.0.0.1:8848"
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || !net.ParseIP(host).IsLoopback() {
		return nil, Instance{}, errors.New("desktop requires numeric loopback listen address")
	}
	if f, e := os.Open(path); e == nil {
		b, err := io.ReadAll(io.LimitReader(f, 4096))
		_ = f.Close()
		var old Instance
		if err == nil && json.Unmarshal(b, &old) == nil && old.verified() {
			return nil, old, nil
		}
	}
	addresses := []string{addr}
	if fallback {
		for p := 8849; p <= 8860; p++ {
			addresses = append(addresses, fmt.Sprintf("127.0.0.1:%d", p))
		}
		addresses = append(addresses, "127.0.0.1:0")
	}
	var err error
	for _, a := range addresses {
		var ln net.Listener
		ln, err = net.Listen("tcp", a)
		if err == nil {
			return ln, Instance{ln.Addr().String(), token()}, nil
		}
	}
	return nil, Instance{}, err
}

func (i Instance) Save(dir string) error {
	b, e := json.Marshal(i)
	if e != nil {
		return e
	}
	return sealer.AtomicWriteFile(filepath.Join(dir, "desktop-instance.json"), b, 0600)
}

func (i Instance) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != proofRoute {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" || r.Host != i.Addr || r.Header.Get("Origin") != "" {
			http.NotFound(w, r)
			return
		}
		n := r.URL.Query().Get("nonce")
		b, e := hex.DecodeString(n)
		if e != nil || len(b) != 32 || !bytes.Equal([]byte(hex.EncodeToString(b)), []byte(n)) {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, proof(i.Key, n))
	})
}

func (i Instance) URL() string { return "http://" + i.Addr + "/" }

package desktop

import (
	"net"
	"net/http"
	"testing"
)

func TestPrepareFallbackAndVerifiedReuse(t *testing.T) {
	dir := t.TempDir()
	foreign, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer foreign.Close()
	fake := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("fake instance")) })}
	defer fake.Close()
	go fake.Serve(foreign)
	address := foreign.Addr().String()
	if e = (Instance{Addr: address, Key: token()}).Save(dir); e != nil {
		t.Fatal(e)
	}
	ln, i, e := Prepare(dir, address, true)
	if e != nil || ln == nil || i.Addr == address {
		t.Fatalf("foreign listener was not avoided: %+v %v", i, e)
	}
	srv := &http.Server{Handler: i.Wrap(http.NotFoundHandler())}
	defer srv.Close()
	go srv.Serve(ln)
	if e = i.Save(dir); e != nil {
		t.Fatal(e)
	}
	got, reuse, e := Prepare(dir, address, true)
	if e != nil || got != nil || reuse != i {
		if got != nil {
			got.Close()
		}
		t.Fatalf("verified instance not reused: %+v %v", reuse, e)
	}
}

func TestProfileLock(t *testing.T) {
	d := t.TempDir()
	f, e := LockProfile(d)
	if e != nil {
		t.Fatal(e)
	}
	if g, e := LockProfile(d); e == nil {
		g.Close()
		t.Fatal("duplicate profile lock")
	}
	f.Close()
	g, e := LockProfile(d)
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
}

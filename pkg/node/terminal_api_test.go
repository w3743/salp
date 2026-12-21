//go:build builtin_official_plugins

package node_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/w3743/salp/internal/tui"
	"github.com/w3743/salp/pkg/node"
)

func TestTerminalOnlyDesktop(t *testing.T) {
	ctx := context.Background()
	d, err := node.New(node.Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(ctx)
	srv := httptest.NewServer(d.Handler())
	defer srv.Close()
	t.Setenv("SALP_TOKEN", "")
	c, err := tui.NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/network/setup", "/p/im/", "/apps/"} {
		r, err := srv.Client().Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s returned %d", p, r.StatusCode)
		}
	}
	if _, err := c.IMBootstrap(ctx); err == nil {
		t.Fatal("unauthenticated terminal API succeeded")
	}
	if err := c.FetchCSRF(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := c.CreateGroup(ctx, "terminal-test")
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.IMBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, group := range st.Groups {
		if group.GroupID == id && group.Name == "terminal-test" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("new group %s missing from terminal chat: %+v", id, st.Groups)
	}
	if err := c.SendGroupMessage(ctx, id, "hello group"); err != nil {
		t.Fatalf("SendGroupMessage failed: %v", err)
	}
	st, err = c.IMBootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundMsg := false
	for _, group := range st.Groups {
		if group.GroupID == id {
			for _, msg := range group.Messages {
				if msg.Text == "hello group" {
					foundMsg = true
					break
				}
			}
		}
	}
	if !foundMsg {
		t.Fatalf("sent group message missing from IMBootstrap: %+v", st.Groups)
	}
	if _, err := c.DriveFiles(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.VoiceJoin(ctx, id, "term-test", "local"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LedgerBalance(ctx, st.Self); err != nil {
		t.Fatal(err)
	}
}

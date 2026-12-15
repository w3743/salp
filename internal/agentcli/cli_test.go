package agentcli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func runTest(t *testing.T, want int, args ...string) envelope {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if n := Run(args, &stdout, &stderr); n != want {
		t.Fatalf("exit=%d want=%d stdout=%s stderr=%s", n, want, stdout.String(), stderr.String())
	}
	d := json.NewDecoder(&stdout)
	var e envelope
	if err := d.Decode(&e); err != nil {
		t.Fatal(err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		t.Fatalf("expected exactly one document, got %v", err)
	}
	if stderr.Len() != 0 || e.OK != (want == 0) {
		t.Fatalf("envelope=%+v stderr=%s", e, stderr.String())
	}
	return e
}

func TestAgentDiscoveryAndDryRun(t *testing.T) {
	t.Setenv("SALP_TOKEN", "")
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer test-agent" || r.Method != "POST" || r.URL.Path != "/api/traffic" || r.URL.Query().Get("dry_run") != "true" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		var input map[string]float64
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input["max_relay_ratio"] != .35 {
			t.Errorf("body=%v err=%v", input, err)
		}
		io.WriteString(w, `{"dry_run":true}`)
	}))
	defer ts.Close()
	e := runTest(t, 0, "schema", "--json")
	raw, _ := json.Marshal(e.Data)
	if !strings.Contains(string(raw), `"traffic.set-ratio"`) || !strings.Contains(string(raw), `"supports_dry_run":true`) {
		t.Fatal(string(raw))
	}
	runTest(t, 4, "status", "--api", ts.URL)
	runTest(t, 2, "traffic", "set-ratio", "NaN", "--api", ts.URL, "--token", "test-agent")
	runTest(t, 2, "status", "--dry-run", "--api", ts.URL, "--token", "test-agent")
	if calls.Load() != 0 {
		t.Fatal("validation sent a network request")
	}
	e = runTest(t, 0, "--api", ts.URL, "traffic", "set-ratio", "0.35", "--dry-run", "--token", "test-agent")
	if !e.Meta.DryRun || calls.Load() != 1 {
		t.Fatalf("response=%+v calls=%d", e, calls.Load())
	}
}

func TestExitCodesAndNoRedirect(t *testing.T) {
	for _, tt := range []struct{ status, exit int }{{403, 4}, {404, 5}, {428, 6}, {504, 7}, {500, 1}, {307, 1}} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/status" {
				t.Errorf("redirect followed to %s", r.URL.Path)
			}
			w.Header().Set("Location", "/again")
			w.WriteHeader(tt.status)
			io.WriteString(w, "secret-token-not-echoed")
		}))
		e := runTest(t, tt.exit, "status", "--token=secret-token-not-echoed", "--api", ts.URL)
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "secret-token-not-echoed") {
			t.Fatal("leaked sensitive server message")
		}
		ts.Close()
	}
	e := runTest(t, 2, "status", "--api", "http://example.com", "--token", "test-agent")
	if e.Error.Code != "INVALID_ARGUMENT" {
		t.Fatalf("%+v", e)
	}
}

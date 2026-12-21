package agentcli

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestVersionDefaultsToDevJSON(t *testing.T) {
	if Version != "dev" {
		t.Fatalf("expected humble default Version %q, got %q", "dev", Version)
	}
	var out, errBuf bytes.Buffer
	code := Run([]string{"version", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, errBuf.String())
	}
	var env struct {
		OK   bool              `json:"ok"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || !env.OK || env.Data["version"] != "dev" {
		t.Fatalf("unexpected version JSON: err=%v body=%s", err, out.String())
	}
}

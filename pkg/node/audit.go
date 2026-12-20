package node

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type auditRecord struct {
	Time      time.Time `json:"timestamp"`
	Actor     string    `json:"token_name"`
	Scope     string    `json:"scope"`
	Operation string    `json:"operation"`
	Status    int       `json:"status"`
	Duration  int64     `json:"duration_ms"`
}

func (d *Node) auditEvent(g grant, scope, method, p string, status int, t time.Duration) {
	if d.auth == nil {
		return
	}
	a := d.auth
	a.mu.Lock()
	defer a.mu.Unlock()
	f := filepath.Join(a.dir, "audit.jsonl")
	if st, err := os.Stat(f); err == nil && st.Size() >= 2<<20 {
		_ = os.Rename(f, f+".1")
	}
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	if strings.HasPrefix(p, "/api/cas/") {
		p = "/api/cas/{sha256}"
	}
	if strings.HasPrefix(p, "/api/chunks/") {
		p = "/api/chunks/{sha256}"
	}
	if g.Name == "" {
		g.Name = "unknown"
	}
	out, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer out.Close()
	_ = json.NewEncoder(out).Encode(auditRecord{time.Now().UTC(), g.Name, scope, method + " " + p, status, t.Milliseconds()})
}
func (d *Node) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if d.auth == nil {
		writeJSON(w, []auditRecord{})
		return
	}
	a := d.auth
	a.mu.Lock()
	defer a.mu.Unlock()
	records := make([]auditRecord, 0, 50)
	for _, n := range []string{"audit.jsonl.1", "audit.jsonl"} {
		f, err := os.Open(filepath.Join(a.dir, n))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			http.Error(w, "audit unavailable", 500)
			return
		}
		s := bufio.NewScanner(f)
		for s.Scan() {
			var rec auditRecord
			if json.Unmarshal(s.Bytes(), &rec) == nil {
				if len(records) == 50 {
					copy(records, records[1:])
					records = records[:49]
				}
				records = append(records, rec)
			}
		}
		err = s.Err()
		_ = f.Close()
		if err != nil {
			http.Error(w, "audit unavailable", 500)
			return
		}
	}
	writeJSON(w, records)
}

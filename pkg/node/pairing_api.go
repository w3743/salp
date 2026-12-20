package node

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

func (d *Node) ensurePairingManager() *PairingSessionManager {
	if d.pairingMgr == nil {
		d.pairingMgr = NewPairingSessionManager()
	}
	return d.pairingMgr
}

func (d *Node) handlePairingSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.privateMu.Lock()
	mgr := d.ensurePairingManager()
	d.privateMu.Unlock()
	writeJSON(w, map[string]any{
		"sessions": mgr.List(time.Now()),
	})
}

func (d *Node) handlePairingDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
		SAS       string `json:"sas"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid pairing request", http.StatusBadRequest)
		return
	}
	req.SessionID = strings.TrimSpace(req.SessionID)
	if req.SessionID == "" {
		http.Error(w, "missing session_id", http.StatusBadRequest)
		return
	}
	d.privateMu.Lock()
	mgr := d.ensurePairingManager()
	d.privateMu.Unlock()

	now := time.Now()
	var (
		sess PairingSession
		err  error
	)
	switch r.URL.Path {
	case "/api/pairing/approve":
		sess, err = mgr.Approve(req.SessionID, req.SAS, now)
	case "/api/pairing/reject":
		sess, err = mgr.Reject(req.SessionID, now)
	case "/api/pairing/cancel":
		sess, err = mgr.Cancel(req.SessionID, now)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		status := http.StatusConflict
		switch {
		case errors.Is(err, errPairingNotFound):
			status = http.StatusNotFound
		case errors.Is(err, errPairingSASMismatch):
			status = http.StatusForbidden
		case errors.Is(err, errPairingExpired):
			status = http.StatusGone
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, map[string]any{
		"ok":      true,
		"session": sess,
	})
}

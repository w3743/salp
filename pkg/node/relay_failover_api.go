package node

import "net/http"

func (d *Node) ensureRelaySelector() *RelayFailoverSelector {
	if d.relaySelector == nil {
		d.relaySelector = NewRelayFailoverSelector(d.cfg.Peers, defaultRelayCooldown)
	}
	return d.relaySelector
}

// handleNetworkPath reports the current connectivity path (direct, relay, or
// offline), active endpoint, primary/backup state, and bound listen port.
func (d *Node) handleNetworkPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.privateMu.Lock()
	sel := d.ensureRelaySelector()
	port := d.fabricListenPort
	d.privateMu.Unlock()
	st := sel.Status()
	writeJSON(w, map[string]any{
		"mode":           st.Mode,
		"active_addr":    st.ActiveAddr,
		"is_primary":     st.IsPrimary,
		"last_switch_at": st.LastSwitchAt,
		"listen_port":    port,
	})
}

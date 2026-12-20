package tui

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func actionIDs(acts []Action) []string {
	ids := make([]string, 0, len(acts))
	for _, a := range acts {
		ids = append(ids, a.ID)
	}
	return ids
}

func containsID(acts []Action, id string) bool {
	for _, a := range acts {
		if a.ID == id {
			return true
		}
	}
	return false
}

func TestNoDuplicateKeyHintsAndCompactActionBars(t *testing.T) {
	for _, lang := range []Lang{LangZH, LangEN} {
		m := lang.Catalog()
		for _, dup := range []string{"Ctrl+K", "F2", "F3"} {
			if strings.Contains(m.FooterDefault, dup) {
				t.Fatalf("lang %s FooterDefault duplicates %q: %q", lang, dup, m.FooterDefault)
			}
			if strings.Contains(m.FooterChat, dup) {
				t.Fatalf("lang %s FooterChat duplicates %q: %q", lang, dup, m.FooterChat)
			}
		}
		for _, dup := range []string{"Enter", "Esc"} {
			if strings.Contains(m.FormHint, dup) {
				t.Fatalf("lang %s FormHint duplicates %q: %q", lang, dup, m.FormHint)
			}
		}
	}

	app := NewApp(nil, &bytes.Buffer{}, LangZH)
	app.status.PeerID = "self-peer"

	// Network action bar must not duplicate its in-body onboarding actions.
	netMod := app.Registry().At(app.Registry().IndexByID("network"))
	netBar := app.visibleBarActions(netMod)
	if len(netBar) != 1 || netBar[0].ID != "net.copy" {
		t.Fatalf("expected network action bar to only show net.copy, got %v", actionIDs(netBar))
	}

	// Account action bar must not duplicate in-body buttons.
	accMod := app.Registry().At(app.Registry().IndexByID("account"))
	if bar := app.visibleBarActions(accMod); len(bar) != 0 {
		t.Fatalf("expected empty account bar without recovery code or pubkey, got %v", actionIDs(bar))
	}
	app.account.DevicePubKey = "pub-key-123"
	bar := app.visibleBarActions(accMod)
	if len(bar) != 1 || bar[0].ID != "account.copy" {
		t.Fatalf("expected account action bar to only show account.copy, got %v", actionIDs(bar))
	}

	// Footer hints on every module must not repeat top-bar/action-bar keys.
	for i := 0; i < app.Registry().Count(); i++ {
		app.active = i
		mod := app.activeModule()
		if p, ok := mod.(footerHintProvider); ok {
			hint := p.FooterHint(app, app.lang.Catalog())
			for _, dup := range []string{"Ctrl+K", "F2", "F3"} {
				if strings.Contains(hint, dup) {
					t.Fatalf("module %s FooterHint duplicates %q: %q", mod.ID(), dup, hint)
				}
			}
		}
	}
}

func TestLedgerAutoRefreshPinAndSmartFormFocus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/settings":
			_, _ = w.Write([]byte(`{"csrf":"tok"}`))
		case "/api/status":
			_, _ = w.Write([]byte(`{"peer_id":"zzz-self","joined":true}`))
		case "/api/desktop/ledger/api/balance":
			peer := r.URL.Query().Get("peer")
			if peer == "zzz-self" {
				_, _ = w.Write([]byte(`{"balance":420}`))
				return
			}
			_, _ = w.Write([]byte(`{"balance":99}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(client, &bytes.Buffer{}, LangZH)
	app.balances["aaa-other"] = 10
	app.Refresh(context.Background())

	if app.balances["zzz-self"] != 420 {
		t.Fatalf("expected self balance auto-refreshed to 420, got %d", app.balances["zzz-self"])
	}
	if app.balances["aaa-other"] != 99 {
		t.Fatalf("expected tracked peer balance refreshed to 99, got %d", app.balances["aaa-other"])
	}
	keys := ledgerKeys(app)
	if len(keys) != 2 || keys[0] != "zzz-self" {
		t.Fatalf("expected self pinned at index 0, got %v", keys)
	}

	// Opening Credit form pre-fills peer and focuses the empty required amount field.
	ledgerMod := app.Registry().At(app.Registry().IndexByID("ledger"))
	var creditAct Action
	for _, a := range ledgerMod.Actions(app) {
		if a.ID == "ledger.credit" {
			creditAct = a
			break
		}
	}
	app.triggerAction(context.Background(), creditAct)
	if app.form == nil {
		t.Fatal("expected credit form to open")
	}
	if app.form.valueMap()["peer"] != "zzz-self" {
		t.Fatalf("expected pre-filled peer zzz-self, got %q", app.form.valueMap()["peer"])
	}
	if app.form.focused != 1 {
		t.Fatalf("expected auto-focus on amount field (index 1), got %d", app.form.focused)
	}
}

func TestAccountStateAdaptiveActions(t *testing.T) {
	app := NewApp(nil, &bytes.Buffer{}, LangZH)
	mod := app.Registry().At(app.Registry().IndexByID("account"))

	// Uninitialized state
	acts := mod.Actions(app)
	if !containsID(acts, "account.create") || !containsID(acts, "account.recover") || !containsID(acts, "account.bind") {
		t.Fatalf("missing uninitialized actions: %v", actionIDs(acts))
	}
	if containsID(acts, "account.issue") || containsID(acts, "account.revoke") || containsID(acts, "account.clearcode") {
		t.Fatalf("unexpected primary/recovery actions when uninitialized: %v", actionIDs(acts))
	}

	// Root account with recovery code shown
	app.account = AccountStatus{HasAccount: true, Bound: true, DevicePubKey: "pub"}
	app.lastRecoveryCode = "SALP-ACC1-TEST"
	app.lastAccountOut = `{"v":1}`
	acts = mod.Actions(app)
	if len(acts) < 2 || acts[0].ID != "account.copy" || acts[1].ID != "account.clearcode" {
		t.Fatalf("expected copy and clearcode first when recovery code is shown, got %v", actionIDs(acts))
	}
	if !containsID(acts, "account.issue") || !containsID(acts, "account.revoke") || !containsID(acts, "account.copyout") {
		t.Fatalf("missing root account actions: %v", actionIDs(acts))
	}

	// Bound sub-device without root key
	app.account = AccountStatus{HasAccount: false, Bound: true, DevicePubKey: "pub"}
	app.lastRecoveryCode = ""
	acts = mod.Actions(app)
	if containsID(acts, "account.create") || containsID(acts, "account.issue") || containsID(acts, "account.revoke") {
		t.Fatalf("unexpected root actions on sub-device: %v", actionIDs(acts))
	}
	if !containsID(acts, "account.copy") || !containsID(acts, "account.bind") || !containsID(acts, "account.recover") {
		t.Fatalf("missing sub-device actions: %v", actionIDs(acts))
	}
}

func TestPluginsSmartTogglesAndOpsBarFiltering(t *testing.T) {
	app := NewApp(nil, &bytes.Buffer{}, LangZH)
	plugMod := app.Registry().At(app.Registry().IndexByID("plugins"))

	// Empty plugins: only install in bar actions.
	if bar := app.visibleBarActions(plugMod); len(bar) != 1 || bar[0].ID != "plugin.install" {
		t.Fatalf("expected only install in empty plugins bar, got %v", actionIDs(bar))
	}

	// Running plugin -> Stop & Disable labels.
	app.plugins = []PluginInfo{{ID: "im", Name: "Salp IM", State: "running", TrustTier: "official"}}
	acts := plugMod.Actions(app)
	if acts[0].Label(app.lang.Catalog()) != "停止插件" || acts[1].Label(app.lang.Catalog()) != "禁用插件" {
		t.Fatalf("expected Stop/Disable for running plugin, got %q / %q", acts[0].Label(app.lang.Catalog()), acts[1].Label(app.lang.Catalog()))
	}

	// Disabled plugin -> Start & Enable labels.
	app.plugins[0].State = "disabled"
	acts = plugMod.Actions(app)
	if acts[0].Label(app.lang.Catalog()) != "启动插件" || acts[1].Label(app.lang.Catalog()) != "启用插件" {
		t.Fatalf("expected Start/Enable for disabled plugin, got %q / %q", acts[0].Label(app.lang.Catalog()), acts[1].Label(app.lang.Catalog()))
	}

	// Ops: hide revoke and copy when empty; pre-fill current relay ratio.
	opsMod := app.Registry().At(app.Registry().IndexByID("ops"))
	app.traffic = map[string]any{"shaper": map[string]any{"max_relay_ratio": 0.35}}
	bar := app.visibleBarActions(opsMod)
	if containsID(bar, "ops.token.revoke") || containsID(bar, "ops.copy") {
		t.Fatalf("expected revoke and copy hidden when empty, got %v", actionIDs(bar))
	}
	for _, a := range opsMod.Actions(app) {
		if a.ID == "ops.ratio" {
			app.triggerAction(context.Background(), a)
			if app.form == nil || app.form.valueMap()["ratio"] != "0.35" {
				t.Fatalf("expected ratio pre-filled to 0.35, got %v", app.form)
			}
			app.form = nil
		}
	}
	app.tokens = []TokenInfo{{ID: "t1", Name: "cli", Scopes: []string{"readonly"}, ExpiresAt: "2027-01-01"}}
	bar = app.visibleBarActions(opsMod)
	if !containsID(bar, "ops.token.revoke") || !containsID(bar, "ops.copy") {
		t.Fatalf("expected revoke and copy visible with tokens, got %v", actionIDs(bar))
	}
}

func TestNetworkJoinedDevicesAndMergedGroupStats(t *testing.T) {
	client, err := NewClient("http://127.0.0.1:8848", "")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(client, &bytes.Buffer{}, LangZH)
	app.connected = true
	app.status = NodeStatus{
		PeerID:             "peer-self",
		FabricReady:        true,
		FabricIPv4:         "100.64.1.1",
		PublicGroupMembers: []string{"peer-self", "peer-b", "peer-c"},
		PublicPeers: []PublicPeer{
			{PeerID: "peer-b", FabricIPv4: "100.64.1.2", LANAddr: "192.168.1.12", Online: true},
		},
	}
	app.convs = []Conversation{{Key: "group:public", ID: "public", Kind: "group", Name: "Public", Online: true}}
	app.driveFiles = []DriveFile{{FileID: "f1", Name: "a.txt"}}
	app.voiceRooms = []VoiceRoom{{GroupID: "public"}}
	app.plugins = []PluginInfo{{ID: "im"}}
	app.tokens = []TokenInfo{{ID: "t1"}}

	netMod := app.Registry().At(app.Registry().IndexByID("network"))

	zh := strings.Join(netMod.Render(app, 100, 30), "\n")
	if !strings.Contains(zh, "入网设备 (3)") {
		t.Fatalf("expected 入网设备 (3) in ZH render, got:\n%s", zh)
	}
	if !strings.Contains(zh, "peer-b") || !strings.Contains(zh, "peer-c") || !strings.Contains(zh, "●") {
		t.Fatalf("expected discovered peers peer-b and peer-c with online dot in ZH render, got:\n%s", zh)
	}
	if !strings.Contains(zh, "群 1 (网盘 1 · 语音 1)  ·  插件 1  ·  API 令牌 1") {
		t.Fatalf("expected merged ZH group stats, got:\n%s", zh)
	}
	if strings.Contains(zh, "·  网盘") || strings.Contains(zh, "·  语音") {
		t.Fatalf("expected standalone Drive/Voice stats removed in ZH render, got:\n%s", zh)
	}

	app.lang = LangEN
	en := strings.Join(netMod.Render(app, 100, 30), "\n")
	if !strings.Contains(en, "Joined Devices (3)") {
		t.Fatalf("expected Joined Devices (3) in EN render, got:\n%s", en)
	}
	if !strings.Contains(en, "Groups 1 (Drive 1 · Voice 1)  ·  Plugins 1  ·  API Tokens 1") {
		t.Fatalf("expected merged EN group stats, got:\n%s", en)
	}
}

func TestTUIUpdateBannerAndOpsActions(t *testing.T) {
	client, err := NewClient("http://127.0.0.1:8848", "")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(client, &bytes.Buffer{}, LangZH)
	app.connected = true
	app.status = NodeStatus{
		PeerID:  "peer-self",
		Version: "v0.0.2-alpha.1",
		Update: &UpdateStatus{
			Enabled:        true,
			CurrentVersion: "v0.0.2-alpha.1",
		},
	}

	netMod := app.Registry().At(app.Registry().IndexByID("network"))
	opsMod := app.Registry().At(app.Registry().IndexByID("ops"))

	// Default state: ops offers check update, hides rollback from bar.
	bar := app.visibleBarActions(opsMod)
	if !containsID(bar, "ops.update.check") {
		t.Fatalf("expected ops.update.check in bar, got %v", actionIDs(bar))
	}
	if containsID(bar, "ops.update.rollback") {
		t.Fatalf("expected ops.update.rollback hidden without backup, got %v", actionIDs(bar))
	}

	// Staged update: banner shown on Network home, ops switches [u] to apply.
	app.status.Update.StagedVersion = "v0.0.3"
	zhNet := strings.Join(netMod.Render(app, 100, 30), "\n")
	if !strings.Contains(zhNet, "发现已校验更新 v0.0.3") {
		t.Fatalf("expected staged update banner in ZH network view, got:\n%s", zhNet)
	}
	zhOps := strings.Join(opsMod.Render(app, 100, 30), "\n")
	if !strings.Contains(zhOps, "更新") || !strings.Contains(zhOps, "v0.0.3") {
		t.Fatalf("expected staged update row in ZH ops view, got:\n%s", zhOps)
	}
	bar = app.visibleBarActions(opsMod)
	if !containsID(bar, "ops.update.apply") || containsID(bar, "ops.update.check") {
		t.Fatalf("expected ops.update.apply when staged, got %v", actionIDs(bar))
	}

	// Applied update with backup: restart banner shown & rollback visible in bar.
	app.status.Update.StagedVersion = ""
	app.status.Update.AppliedVersion = "v0.0.3"
	app.status.Update.BackupPath = "C:\\salp.exe.old"
	app.status.Update.NeedsRestart = true
	bar = app.visibleBarActions(opsMod)
	if !containsID(bar, "ops.update.rollback") {
		t.Fatalf("expected ops.update.rollback visible with backup, got %v", actionIDs(bar))
	}
	app.lang = LangEN
	enNet := strings.Join(netMod.Render(app, 100, 30), "\n")
	if !strings.Contains(enNet, "Update v0.0.3 applied — restart Salp to activate") {
		t.Fatalf("expected restart banner in EN network view, got:\n%s", enNet)
	}
	enOps := strings.Join(opsMod.Render(app, 100, 30), "\n")
	if !strings.Contains(enOps, "Update") || !strings.Contains(enOps, "restart required") {
		t.Fatalf("expected restart status in EN ops view, got:\n%s", enOps)
	}
}

package tui

import (
	"bytes"
	"context"
	"encoding/json"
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

	// Network action bar exposes relay/ratio config (moved from Ops) plus refresh & copy — no onboarding duplicates.
	netMod := app.Registry().At(app.Registry().IndexByID("network"))
	netBar := app.visibleBarActions(netMod)
	if !containsID(netBar, "net.public_net") || !containsID(netBar, "net.ratio") || !containsID(netBar, "net.refresh") || !containsID(netBar, "net.copy") {
		t.Fatalf("expected network action bar to show relay/ratio/refresh/copy, got %v", actionIDs(netBar))
	}
	if containsID(netBar, "net.join") || containsID(netBar, "net.create") {
		t.Fatalf("expected network action bar not to duplicate in-body onboarding actions, got %v", actionIDs(netBar))
	}

	// Account action bar must not duplicate in-body buttons.
	sm := app.Registry().At(app.Registry().IndexByID("settings")).(*settingsModule)
	accMod := sm.pages[settingsSubAccount].mod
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

	// Opening Transfer form pre-fills peer and focuses the empty required amount field.
	ledgerMod := app.Registry().At(app.Registry().IndexByID("ledger"))
	var transferAct Action
	for _, a := range ledgerMod.Actions(app) {
		if a.ID == "ledger.transfer" {
			transferAct = a
			break
		}
	}
	app.triggerAction(context.Background(), transferAct)
	if app.form == nil {
		t.Fatal("expected transfer form to open")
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
	sm := app.Registry().At(app.Registry().IndexByID("settings")).(*settingsModule)
	mod := sm.pages[settingsSubAccount].mod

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
	plugMod := &pluginsModule{}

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

	// Ops: only updates & tokens (no network overlap); hide revoke and copy when empty.
	sm := app.Registry().At(app.Registry().IndexByID("settings")).(*settingsModule)
	opsMod := sm.pages[settingsSubOps].mod
	app.traffic = map[string]any{"shaper": map[string]any{"max_relay_ratio": 0.35}}
	bar := app.visibleBarActions(opsMod)
	if containsID(bar, "ops.token.revoke") || containsID(bar, "ops.copy") || containsID(bar, "ops.public_net") || containsID(bar, "ops.ratio") {
		t.Fatalf("expected revoke/copy hidden and no network overlap in ops bar, got %v", actionIDs(bar))
	}
	netMod := app.Registry().At(app.Registry().IndexByID("network"))
	for _, a := range netMod.Actions(app) {
		if a.ID == "net.ratio" {
			app.triggerAction(context.Background(), a)
			if app.form == nil || app.form.valueMap()["ratio"] != "0.35" {
				t.Fatalf("expected net.ratio pre-filled to 0.35, got %v", app.form)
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
	sm := app.Registry().At(app.Registry().IndexByID("settings")).(*settingsModule)
	devMod := sm.pages[settingsSubDevices].mod

	zh := strings.Join(netMod.Render(app, 100, 30), "\n")
	if !strings.Contains(zh, "入网设备 (2)") {
		t.Fatalf("expected online-only 入网设备 (2) in ZH render, got:\n%s", zh)
	}
	if strings.Contains(zh, "peer-b") || strings.Contains(zh, "peer-c") {
		t.Fatalf("expected Network home page to NOT list all devices inline, got:\n%s", zh)
	}
	if !strings.Contains(zh, "在线 2") {
		t.Fatalf("expected online count 2 in ZH render, got:\n%s", zh)
	}
	if !strings.Contains(zh, "群 1 (网盘 1 · 语音 1)  ·  API 令牌 1") {
		t.Fatalf("expected merged ZH group stats without Plugins tab, got:\n%s", zh)
	}
	if strings.Contains(zh, "·  网盘") || strings.Contains(zh, "·  语音") {
		t.Fatalf("expected standalone Drive/Voice stats removed in ZH render, got:\n%s", zh)
	}

	devZH := strings.Join(devMod.Render(app, 100, 30), "\n")
	if !strings.Contains(devZH, "peer-b") || !strings.Contains(devZH, "●") {
		t.Fatalf("expected Devices tab to list online peer-b (●), got:\n%s", devZH)
	}
	if strings.Contains(devZH, "peer-c") {
		t.Fatalf("expected offline/historical peer-c to NOT be shown in Devices tab, got:\n%s", devZH)
	}

	app.lang = LangEN
	en := strings.Join(netMod.Render(app, 100, 30), "\n")
	if !strings.Contains(en, "Joined Devices (2)") {
		t.Fatalf("expected online-only Joined Devices (2) in EN render, got:\n%s", en)
	}
	if !strings.Contains(en, "Groups 1 (Drive 1 · Voice 1)  ·  API Tokens 1") {
		t.Fatalf("expected merged EN group stats without Plugins tab, got:\n%s", en)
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
	sm := app.Registry().At(app.Registry().IndexByID("settings")).(*settingsModule)
	opsMod := sm.pages[settingsSubOps].mod

	// 3. Verify ops.update.check shows "checking" instead of "up to date" when Checking=true.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/update/check":
			_ = json.NewEncoder(w).Encode(UpdateStatus{Enabled: true, CurrentVersion: "v0.0.9", Checking: true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer srv.Close()
	cCheck, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	appCheck := NewApp(cCheck, &bytes.Buffer{}, LangZH)
	appCheck.status.Update = &UpdateStatus{Enabled: true, CurrentVersion: "v0.0.9"}
	for _, act := range opsMod.Actions(appCheck) {
		if act.ID == "ops.update.check" {
			if err := act.Run(context.Background(), appCheck, nil); err != nil {
				t.Fatalf("ops.update.check returned error: %v", err)
			}
		}
	}
	if !strings.Contains(appCheck.toast, "正在检查") {
		t.Fatalf("expected checking toast instead of up-to-date, got %q", appCheck.toast)
	}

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

	// Applied update with backup: restart banner shown, restart action & rollback visible in bar.
	app.status.Update.StagedVersion = ""
	app.status.Update.AppliedVersion = "v0.0.3"
	app.status.Update.BackupPath = "C:\\salp.exe.old"
	app.status.Update.NeedsRestart = true
	bar = app.visibleBarActions(opsMod)
	if !containsID(bar, "ops.update.restart") || !containsID(bar, "ops.update.rollback") {
		t.Fatalf("expected ops.update.restart and rollback when NeedsRestart=true, got %v", actionIDs(bar))
	}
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

func TestModernChatDriveVoiceViews(t *testing.T) {
	app := NewApp(nil, &bytes.Buffer{}, LangZH)
	app.width, app.height = 100, 28
	app.active = app.Registry().IndexByID("chat")
	app.status.PeerID = "self-id"
	app.imState.Self = "self-id"
	app.convs = []Conversation{
		{
			Key: "group:public", ID: "public", Kind: "group", Name: "公共群", Epoch: 1, Online: true,
			Members: []string{"self-id", "alice-id"},
			Messages: []IMMessage{
				{From: "alice-id", Text: "大家好，欢迎体验新版界面", SentAt: 1700000000},
				{From: "self-id", Text: "收到，看起来很现代", SentAt: 1700000060, Deposited: true},
			},
		},
	}
	app.driveFiles = []DriveFile{
		{FileID: "abcdef1234567890", GroupID: "public", Name: "report.pdf", Size: 2048, ChunkHashes: []string{"c1", "c2"}},
	}
	app.voiceRooms = []VoiceRoom{
		{
			GroupID: "public", LatestSeq: 42,
			Participants: []VoiceParticipant{
				{SignPub: "alice-id", Alias: "Alice", Role: "speaker", Muted: false},
				{SignPub: "self-id", Alias: "Me", Role: "speaker", Muted: true},
			},
		},
	}

	chatMod := app.Registry().At(app.Registry().IndexByID("chat"))

	// Tab 0: WeChat-style Messages bubbles & sidebar preview
	app.groupTab = 0
	msgZH := strings.Join(chatMod.Render(app, 100, 22), "\n")
	if !strings.Contains(msgZH, "╭") || !strings.Contains(msgZH, "╯") || !strings.Contains(msgZH, "收到，看起来很现代") {
		t.Fatalf("expected WeChat bubbles in ZH Messages view, got:\n%s", msgZH)
	}
	if !strings.Contains(msgZH, "我: 收到") {
		t.Fatalf("expected last message preview in sidebar, got:\n%s", msgZH)
	}

	// Tab 1: File Explorer-style Drive
	app.groupTab = 1
	driveZH := strings.Join(chatMod.Render(app, 100, 22), "\n")
	if !strings.Contains(driveZH, "此群网盘") || !strings.Contains(driveZH, "report.pdf") || !strings.Contains(driveZH, "共 1 项") {
		t.Fatalf("expected File Explorer breadcrumb/list/status in Drive view, got:\n%s", driveZH)
	}
	driveBar := app.visibleBarActions(chatMod)
	if !containsID(driveBar, "group.upload") || !containsID(driveBar, "group.download") || !containsID(driveBar, "group.delete") {
		t.Fatalf("expected Drive actions in bar, got %v", actionIDs(driveBar))
	}

	// Tab 2: Heybox Voice-style Voice channel
	app.groupTab = 2
	voiceZH := strings.Join(chatMod.Render(app, 100, 22), "\n")
	if !strings.Contains(voiceZH, "语音频道") || !strings.Contains(voiceZH, "🎙") || !strings.Contains(voiceZH, "🔇") || !strings.Contains(voiceZH, "开麦") || !strings.Contains(voiceZH, "离开频道") {
		t.Fatalf("expected Heybox Voice header, mic/mute badges, and dock in Voice view, got:\n%s", voiceZH)
	}
	voiceBar := app.visibleBarActions(chatMod)
	if !containsID(voiceBar, "group.voice.mute") || !containsID(voiceBar, "group.voice.leave") {
		t.Fatalf("expected Voice mute/leave actions in bar when joined, got %v", actionIDs(voiceBar))
	}

	// Not joined: shows join button in dock and bar
	app.voiceRooms[0].Participants = app.voiceRooms[0].Participants[:1]
	voiceIdle := strings.Join(chatMod.Render(app, 100, 22), "\n")
	if !strings.Contains(voiceIdle, "加入语音频道") {
		t.Fatalf("expected join voice button when not joined, got:\n%s", voiceIdle)
	}

	// English render sanity check
	app.lang = LangEN
	app.groupTab = 1
	driveEN := strings.Join(chatMod.Render(app, 100, 22), "\n")
	if !strings.Contains(driveEN, "Group Drive") || !strings.Contains(driveEN, "1 items") {
		t.Fatalf("expected EN File Explorer Drive view, got:\n%s", driveEN)
	}
}

func TestModernChatUXFixes(t *testing.T) {
	var deletedIDs []string
	var joinCalls, muteCalls, leaveCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/settings":
			_, _ = w.Write([]byte(`{"csrf":"tok"}`))
		case "/api/status":
			_, _ = w.Write([]byte(`{"peer_id":"self-id","joined":true}`))
		case "/api/desktop/drive/api/delete":
			deletedIDs = append(deletedIDs, "deleted")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/desktop/drive/api/files":
			_, _ = w.Write([]byte(`[]`))
		case "/api/desktop/voice/api/join":
			joinCalls++
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/desktop/voice/api/mute":
			muteCalls++
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/desktop/voice/api/leave":
			leaveCalls++
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/desktop/voice/api/rooms":
			_, _ = w.Write([]byte(`[]`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := NewApp(client, &out, LangZH)
	app.width, app.height = 100, 28
	app.active = app.Registry().IndexByID("chat")
	app.status.PeerID = "self-id"
	app.imState.Self = "self-id"
	app.convs = []Conversation{
		{Key: "group:public", ID: "public", Kind: "group", Name: "公共群", Online: true},
		{Key: "dm:alice", ID: "alice", Kind: "dm", Name: "Alice", Online: true},
		{Key: "dm:bob", ID: "bob", Kind: "dm", Name: "Bob", Online: false},
	}
	app.driveFiles = []DriveFile{
		{FileID: "file-1", GroupID: "public", Name: "a.txt", Size: 10},
		{FileID: "file-2", GroupID: "public", Name: "b.txt", Size: 20},
	}
	app.voiceRooms = []VoiceRoom{
		{
			GroupID: "public", LatestSeq: 1,
			Participants: []VoiceParticipant{
				{SignPub: "alice", Alias: "Alice", Role: "speaker", Muted: false},
				{SignPub: "bob", Alias: "Bob", Role: "speaker", Muted: false},
			},
		},
	}

	ctx := context.Background()
	chatMod := app.Registry().At(app.Registry().IndexByID("chat"))

	// 1. Voice continuous background highlight on selected row & bottom dock.
	app.groupTab = 2
	app.voiceSel = 0
	voiceLines := chatMod.Render(app, 100, 22)
	foundSel, foundDock := false, false
	for _, line := range voiceLines {
		rightPane := line
		if idx := strings.Index(line, " │ "+ansiReset); idx >= 0 {
			rightPane = line[idx+len(" │ "+ansiReset):]
		}
		if strings.Contains(rightPane, "▸ ") && strings.Contains(rightPane, "Alice") {
			foundSel = true
			trimmed := strings.TrimSuffix(rightPane, ansiReset)
			if strings.Contains(trimmed, ansiReset) && !strings.Contains(trimmed, ansiReset+ansiSelBg) {
				t.Fatalf("selected voice row breaks ansiSelBg highlight: %q", rightPane)
			}
			// Check every internal reset before the end restores ansiSelBg.
			parts := strings.Split(trimmed, ansiReset)
			for i := 1; i < len(parts); i++ {
				if !strings.HasPrefix(parts[i], ansiSelBg) {
					t.Fatalf("selected voice row drops ansiSelBg after internal reset at segment %d: %q", i, rightPane)
				}
			}
		}
		if strings.Contains(rightPane, "加入语音频道") {
			foundDock = true
			// Dock line is wrapped in ansiBarBg ... ansiReset; internal resets must restore ansiBarBg.
			if !strings.HasPrefix(rightPane, ansiBarBg) || !strings.HasSuffix(rightPane, ansiReset) {
				t.Fatalf("voice dock missing outer ansiBarBg/ansiReset: %q", rightPane)
			}
			trimmed := strings.TrimSuffix(rightPane, ansiReset)
			parts := strings.Split(trimmed, ansiReset)
			for i := 1; i < len(parts); i++ {
				if !strings.HasPrefix(parts[i], ansiBarBg) {
					t.Fatalf("voice dock drops ansiBarBg after internal reset at segment %d: %q", i, rightPane)
				}
			}
		}
	}
	if !foundSel || !foundDock {
		t.Fatalf("expected selected voice row (%v) and dock (%v) to render", foundSel, foundDock)
	}

	// 2. Cross-tab hotkey isolation: pressing 'x' in Voice must not delete Drive files.
	app.groupTab = 2
	app.chatFocus = chatContent
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: 'x'})
	if app.deleteConfirmID != "" || len(deletedIDs) != 0 {
		t.Fatalf("expected 'x' in Voice to be ignored, confirm=%q deleted=%v", app.deleteConfirmID, deletedIDs)
	}
	// Pressing 'm' / 'l' in Drive must not trigger Voice mute/leave.
	app.groupTab = 1
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: 'm'})
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: 'l'})
	if muteCalls != 0 || leaveCalls != 0 {
		t.Fatalf("expected 'm'/'l' in Drive to be ignored, mute=%d leave=%d", muteCalls, leaveCalls)
	}

	// 3. Mouse wheel updates driveSel in Drive and voiceSel in Voice.
	app.groupTab = 1
	app.driveSel = 0
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseWheelDown, X: 60, Y: 10})
	if app.driveSel != 1 {
		t.Fatalf("expected mouse wheel down in Drive to move driveSel to 1, got %d", app.driveSel)
	}
	app.groupTab = 2
	app.voiceSel = 0
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseWheelDown, X: 60, Y: 10})
	if app.voiceSel != 1 {
		t.Fatalf("expected mouse wheel down in Voice to move voiceSel to 1, got %d", app.voiceSel)
	}

	// 4. Two-step Drive delete confirmation via action bar / triggerAction (hotkey 'x' is ignored).
	app.groupTab = 1
	app.driveSel = 0
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: 'x'})
	if app.deleteConfirmID != "" || len(deletedIDs) != 0 {
		t.Fatalf("expected hotkey 'x' to be ignored in Drive, confirm=%q deleted=%v", app.deleteConfirmID, deletedIDs)
	}
	delAct, ok := findChatAction(app, "group.delete")
	if !ok {
		t.Fatal("missing group.delete action")
	}
	app.triggerAction(ctx, delAct)
	if app.deleteConfirmID != "file-1" || len(deletedIDs) != 0 {
		t.Fatalf("expected first delete trigger to arm confirm for file-1, confirm=%q deleted=%v", app.deleteConfirmID, deletedIDs)
	}
	// Changing selection cancels pending delete confirm.
	app.HandleKey(ctx, KeyEvent{Kind: KeyDown})
	if app.driveSel != 1 || app.deleteConfirmID != "" {
		t.Fatalf("expected moving driveSel to cancel confirm, sel=%d confirm=%q", app.driveSel, app.deleteConfirmID)
	}
	app.triggerAction(ctx, delAct)
	if app.deleteConfirmID != "file-2" || len(deletedIDs) != 0 {
		t.Fatalf("expected first delete trigger on file-2 to arm confirm, confirm=%q deleted=%v", app.deleteConfirmID, deletedIDs)
	}
	app.triggerAction(ctx, delAct)
	if len(deletedIDs) != 1 || app.deleteConfirmID != "" {
		t.Fatalf("expected second delete trigger to execute delete once, deleted=%d confirm=%q", len(deletedIDs), app.deleteConfirmID)
	}

	// 5. Enter in Drive opens Download form when files exist; empty Drive dims Download/Delete.
	app.driveFiles = []DriveFile{{FileID: "file-1", GroupID: "public", Name: "a.txt", Size: 10}}
	app.driveSel = 0
	app.chatFocus = chatContent
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if app.form == nil || app.form.action.ID != "group.download" {
		t.Fatalf("expected Enter in non-empty Drive to open download form, got %v", app.form)
	}
	app.form = nil
	app.driveFiles = nil
	app.hits = nil
	emptyDrive := strings.Join(chatMod.Render(app, 100, 22), "\n")
	if !strings.Contains(emptyDrive, ansiMuted+" ⬇ 下载 "+ansiReset) || !strings.Contains(emptyDrive, ansiMuted+" ✕ 删除 "+ansiReset) {
		t.Fatalf("expected dimmed download/delete buttons on empty drive, got:\n%s", emptyDrive)
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if app.form == nil || app.form.action.ID != "group.upload" {
		t.Fatalf("expected Enter in empty Drive to open upload form, got %v", app.form)
	}
	app.form = nil

	// 6. 1-click Voice join (no modal form) & Enter toggles mute once joined.
	app.groupTab = 2
	app.chatFocus = chatContent
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if app.form != nil || joinCalls != 1 {
		t.Fatalf("expected Enter in idle Voice to instant-join without modal, form=%v joinCalls=%d", app.form, joinCalls)
	}
	app.voiceRooms = []VoiceRoom{
		{GroupID: "public", Participants: []VoiceParticipant{{SignPub: "self-id", Alias: "Me", Muted: false}}},
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if app.form != nil || muteCalls != 1 {
		t.Fatalf("expected Enter when joined in Voice to toggle mute, form=%v muteCalls=%d", app.form, muteCalls)
	}

	// 7. Context-aware Messages compose placeholder (Group vs online DM vs offline DM).
	app.convs = []Conversation{
		{Key: "group:public", ID: "public", Kind: "group", Name: "公共群", Online: true},
		{Key: "dm:alice", ID: "alice", Kind: "dm", Name: "Alice", Online: true},
		{Key: "dm:bob", ID: "bob", Kind: "dm", Name: "Bob", Online: false},
	}
	app.groupTab = 0
	app.selIdx["chat"] = 0
	out.Reset()
	app.Render()
	if !strings.Contains(out.String(), "给 公共群 发消息") {
		t.Fatalf("expected single group compose placeholder, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "❯ ") {
		t.Fatalf("expected redundant bottom ❯ input prompt to be removed in group chat, got:\n%s", out.String())
	}
	app.selIdx["chat"] = 1
	out.Reset()
	app.Render()
	if !strings.Contains(out.String(), "发送给 Alice") {
		t.Fatalf("expected online DM placeholder for Alice, got:\n%s", out.String())
	}
	app.selIdx["chat"] = 2
	out.Reset()
	app.Render()
	if !strings.Contains(out.String(), "对方离线") {
		t.Fatalf("expected offline DM placeholder for Bob, got:\n%s", out.String())
	}
}

func TestWholeInterfacePolish(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/settings":
			_, _ = w.Write([]byte(`{"csrf":"tok"}`))
		case "/api/status":
			_, _ = w.Write([]byte(`{"peer_id":"self-id","joined":false}`))
		case "/api/join":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/network/probe":
			_, _ = w.Write([]byte(`{"connected":true,"latency_ms":12}`))
		case "/api/network/nearby":
			_, _ = w.Write([]byte(`{"listen_port":11011,"candidates":[{"iface":"eth0","candidate_id":"cid1","addr":"192.168.1.42:11011","port":11011,"last_seen":1}]}`))
		case "/api/tokens/create":
			_, _ = w.Write([]byte(`{"token":"tok-123"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(client, &bytes.Buffer{}, LangZH)
	app.width, app.height = 80, 24
	app.connected = true
	app.status.PeerID = "self-id"

	// 1. Focused empty modal form field displays its placeholder text.
	app.form = newModalForm("Test Form", Action{
		ID: "test.form",
		Fields: []FormField{
			{Key: "invite", Label: func(Messages) string { return "Invite" }, Placeholder: func(Messages) string { return "SALP-PRIVATE1:..." }, Required: true},
		},
	})
	formOut := strings.Join(app.buildFormLines(80, 18, app.lang.Catalog()), "\n")
	if !strings.Contains(formOut, "SALP-PRIVATE1:...") || !strings.Contains(formOut, ansiSelBg+ansiMuted) {
		t.Fatalf("expected focused empty form field to show muted placeholder on highlight bg, got:\n%s", formOut)
	}
	app.form = nil

	// 2. Network Home at 80x18 body height with 8 devices + lastOutput fits within 18 lines and shows lastOutput + all actions.
	for i := 0; i < 8; i++ {
		app.status.PublicPeers = append(app.status.PublicPeers, PublicPeer{
			PeerID: "peer-" + strings.Repeat(string(rune('a'+i)), 8),
			Online: true,
		})
	}
	app.lastOutput = "SALP-DEVICE-CODE-XYZ-123456"
	netMod := app.Registry().At(app.Registry().IndexByID("network"))
	netLines := netMod.Render(app, 80, 18)
	netJoined := strings.Join(netLines, "\n")
	if !strings.Contains(netJoined, "SALP-DEVICE-CODE-XYZ-123456") {
		t.Fatalf("expected lastOutput visible in 80x18 Network Home, got:\n%s", netJoined)
	}
	if !strings.Contains(netJoined, "入网设备 (9)") || !strings.Contains(netJoined, "查看全部") {
		t.Fatalf("expected compact device count summary in 80x18 Network Home, got:\n%s", netJoined)
	}
	for _, act := range netMod.(*networkModule).menuActions(app) {
		if !strings.Contains(netJoined, act.Label(app.lang.Catalog())) {
			t.Fatalf("expected action %q visible in 80x18 Network Home, got:\n%s", act.ID, netJoined)
		}
	}

	// 3. Help overlay at w=100 renders slash commands in 2 columns and stays compact (<= 24 lines).
	helpLines := app.buildHelpLines(100, 24, app.lang.Catalog())
	if len(helpLines) > 24 {
		t.Fatalf("expected compact 2-column help overlay <= 24 lines at w=100, got %d:\n%s", len(helpLines), strings.Join(helpLines, "\n"))
	}
	twoColFound := false
	for _, ln := range helpLines {
		if strings.Count(ln, "/") >= 2 && strings.Contains(ln, "  ") {
			twoColFound = true
			break
		}
	}
	if !twoColFound {
		t.Fatalf("expected 2-column slash commands at w=100, got:\n%s", strings.Join(helpLines, "\n"))
	}

	// 4. Chinese toasts in Network / Ops are localized (no hardcoded English).
	ctx := context.Background()
	var joinAct Action
	for _, act := range netMod.(*networkModule).menuActions(app) {
		if act.ID == "net.join" {
			joinAct = act
			if err := act.Run(ctx, app, map[string]string{"invite": "SALP-PRIVATE1:test"}); err != nil {
				t.Fatalf("net.join failed: %v", err)
			}
			break
		}
	}
	if !strings.HasPrefix(app.toast, "已加入私有网络") || !strings.Contains(app.toast, "probe: connected") {
		t.Fatalf("expected localized ZH join toast with probe suffix, got %q", app.toast)
	}
	if strings.Count(app.toast, "（probe:") != 1 {
		t.Fatalf("probe suffix accumulated across runs, got %q", app.toast)
	}
	// Second run on the SAME action object must not accumulate: the netRun
	// closure captures okZH/okEN by reference, so toasts must be local copies.
	if err := joinAct.Run(ctx, app, map[string]string{"invite": "SALP-PRIVATE1:test2"}); err != nil {
		t.Fatalf("net.join second run failed: %v", err)
	}
	if strings.Count(app.toast, "（probe:") != 1 {
		t.Fatalf("probe suffix accumulated on second run, got %q", app.toast)
	}
	for _, act := range netMod.(*networkModule).menuActions(app) {
		if act.ID == "net.nearby" {
			if err := act.Run(ctx, app, map[string]string{}); err != nil {
				t.Fatalf("net.nearby failed: %v", err)
			}
			break
		}
	}
	if !strings.Contains(app.lastOutput, "192.168.1.42:11011") || !strings.HasPrefix(app.lastOutput, "附近设备：1 台") {
		t.Fatalf("unexpected nearby output: %q", app.lastOutput)
	}
	sm := app.Registry().At(app.Registry().IndexByID("settings")).(*settingsModule)
	opsMod := sm.pages[settingsSubOps].mod
	for _, act := range opsMod.Actions(app) {
		if act.ID == "ops.token.create" {
			if err := act.Run(ctx, app, map[string]string{"name": "cli", "scopes": "readonly", "ttl": "24h"}); err != nil {
				t.Fatalf("ops.token.create failed: %v", err)
			}
			break
		}
	}
	if app.toast != "令牌已创建" {
		t.Fatalf("expected localized ZH toast for ops.token.create, got %q", app.toast)
	}

	// 5. Selected rows in Ledger, Plugins, and Ops are padded to full width (w=80).
	app.balances = map[string]int64{"self-id": 100}
	app.selIdx["ledger"] = 0
	ledgerMod := app.Registry().At(app.Registry().IndexByID("ledger"))
	for _, ln := range ledgerMod.Render(app, 80, 20) {
		if strings.HasPrefix(ln, ansiSelBg+"▸ ") && displayWidth(ln) < 80 {
			t.Fatalf("expected full-width selected ledger row (80 cols), got %d: %q", displayWidth(ln), ln)
		}
	}
	app.plugins = []PluginInfo{{ID: "im", Name: "Salp IM", State: "running", TrustTier: "official"}}
	app.selIdx["plugins"] = 0
	plugMod := &pluginsModule{}
	for _, ln := range plugMod.Render(app, 80, 20) {
		if strings.HasPrefix(ln, ansiSelBg+"▸ ") && displayWidth(ln) < 80 {
			t.Fatalf("expected full-width selected plugin row (80 cols), got %d: %q", displayWidth(ln), ln)
		}
	}
	app.tokens = []TokenInfo{{ID: "t1", Name: "cli", Scopes: []string{"readonly"}, ExpiresAt: "2026-12-31"}}
	app.selIdx["ops"] = 0
	for _, ln := range opsMod.Render(app, 80, 20) {
		if strings.HasPrefix(ln, ansiSelBg+"▸ ") && displayWidth(ln) < 80 {
			t.Fatalf("expected full-width selected ops row (80 cols), got %d: %q", displayWidth(ln), ln)
		}
	}
}

func TestInlineGroupChatComposeBox(t *testing.T) {
	var sentGroupID, sentText string
	var groupMsgs []IMMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/settings":
			_, _ = w.Write([]byte(`{"csrf":"tok"}`))
		case "/api/desktop/im/groups/send":
			var req struct {
				GroupID string `json:"group_id"`
				Text    string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentGroupID = req.GroupID
			sentText = req.Text
			groupMsgs = append(groupMsgs, IMMessage{Sender: "self-id", Text: req.Text, SentAt: 1700000100})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/desktop/im/bootstrap":
			_ = json.NewEncoder(w).Encode(IMBootstrap{
				Self: "self-id",
				Groups: []IMGroup{
					{GroupID: "public", Name: "公共群", Epoch: 1, Members: []string{"self-id"}, Messages: groupMsgs},
				},
			})
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := NewApp(client, &out, LangZH)
	app.width, app.height = 100, 28
	app.connected = true
	app.active = app.Registry().IndexByID("chat")
	app.chatFocus = chatConversations
	app.imState.Self = "self-id"
	app.convs = []Conversation{
		{Key: "group:public", ID: "public", Kind: "group", Name: "公共群", Epoch: 1, Online: true},
	}

	// Render shows inline compose box and send button.
	app.Render()
	rendered := out.String()
	if !strings.Contains(rendered, "聊天输入") || !strings.Contains(rendered, "[发送]") {
		t.Fatalf("expected inline compose box and [发送] button, got:\n%s", rendered)
	}

	ctx := context.Background()
	// Click inside the compose box input area to focus chatCompose.
	// With single compose box & empty action bar removed: chromeH = 3 (topBar + divider + footer)
	// bodyH = 28 - 3 = 25, avail = 22, composeH = 3, msgAvail = 19
	// composeRow = 3 + 19 = 22 (body line index), terminal row = 3 + 22 + 1 = 26 (middle line).
	sideW := app.chatSidebarWidth()
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseLeft, X: sideW + 8, Y: 26})
	if app.chatFocus != chatCompose {
		t.Fatalf("expected clicking compose box to focus chatCompose, got %v", app.chatFocus)
	}

	// Type message and send via Enter.
	for _, r := range "你好群聊" {
		app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if sentGroupID != "public" || sentText != "你好群聊" {
		t.Fatalf("expected Enter to send group message to public, got group=%q text=%q", sentGroupID, sentText)
	}
	out.Reset()
	app.Render()
	if !strings.Contains(out.String(), "你好群聊") {
		t.Fatalf("expected sent message bubble in rendered chat view, got:\n%s", out.String())
	}

	// Type another message and send by clicking [发送] button.
	sentText = ""
	for _, r := range "点击发送" {
		app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.Render()
	mainW := app.width - sideW - 3
	sendW := displayWidth("[发送]")
	sendX := sideW + 4 + mainW - 2 - sendW
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseLeft, X: sendX, Y: 26})
	if sentGroupID != "public" || sentText != "点击发送" {
		t.Fatalf("expected clicking [发送] to send group message, got group=%q text=%q", sentGroupID, sentText)
	}
}

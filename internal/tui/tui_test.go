package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestI18nCompletenessAndToggle(t *testing.T) {
	for _, lang := range []Lang{LangZH, LangEN} {
		cat := lang.Catalog()
		v := reflect.ValueOf(cat)
		typ := v.Type()
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).String() == "" {
				t.Fatalf("lang %s missing translation for field %s", lang, typ.Field(i).Name)
			}
		}
	}
	if LangZH.Toggle() != LangEN || LangEN.Toggle() != LangZH {
		t.Fatal("language toggle failed")
	}
	if l, ok := ParseLang("zh_CN.UTF-8"); !ok || l != LangZH {
		t.Fatalf("unexpected ParseLang(zh_CN.UTF-8): %q %v", l, ok)
	}
	if l, ok := ParseLang("en-US"); !ok || l != LangEN {
		t.Fatalf("unexpected ParseLang(en-US): %q %v", l, ok)
	}
}

func TestDisplayWidthAndWrap(t *testing.T) {
	if got := displayWidth("Salp 聊天"); got != 9 {
		t.Fatalf("expected width 9, got %d", got)
	}
	if got := displayWidth(ansiAccent + "中文" + ansiReset); got != 4 {
		t.Fatalf("ANSI codes should not count toward width, got %d", got)
	}
	if got := padRight("中文", 6); displayWidth(got) != 6 {
		t.Fatalf("padRight width mismatch: %q (%d)", got, displayWidth(got))
	}
	if got := truncate("这是一个很长的中文标题", 7); displayWidth(got) > 7 {
		t.Fatalf("truncate exceeded max width: %q (%d)", got, displayWidth(got))
	}
	if lines := wrapText("你好世界abc", 6); len(lines) < 2 {
		t.Fatalf("expected wrapped lines, got %v", lines)
	}
}

func TestDecodeKeys(t *testing.T) {
	evs := decodeKeys([]byte("a你\x1b[A\x1bOQ\x1bOR\x1b2\x0b\x1b[<0;15;4M\x1b[<64;20;5M\x03"))
	if len(evs) != 10 {
		t.Fatalf("expected 10 events, got %d: %+v", len(evs), evs)
	}
	if evs[0].Kind != KeyRune || evs[0].Rune != 'a' || evs[1].Rune != '你' {
		t.Fatalf("unexpected rune events: %+v", evs[:2])
	}
	if evs[2].Kind != KeyUp || evs[3].Kind != KeyF2 || evs[4].Kind != KeyF3 || evs[5].Kind != KeyAltDigit || evs[6].Kind != KeyCtrlK {
		t.Fatalf("unexpected special keys: %+v", evs[2:7])
	}
	if evs[7].Kind != KeyMouseLeft || evs[7].X != 15 || evs[7].Y != 4 {
		t.Fatalf("unexpected mouse left event: %+v", evs[7])
	}
	if evs[8].Kind != KeyMouseWheelUp || evs[9].Kind != KeyCtrlC {
		t.Fatalf("unexpected wheel/ctrl-c events: %+v", evs[8:])
	}
}

type mockExtModule struct {
	ran bool
}

func (*mockExtModule) ID() string                     { return "custom" }
func (*mockExtModule) Title(Messages) string          { return "Custom" }
func (*mockExtModule) SlashName() string              { return "/custom" }
func (*mockExtModule) Refresh(context.Context, *App)  {}
func (*mockExtModule) ItemCount(*App) int             { return 0 }
func (*mockExtModule) Render(*App, int, int) []string { return []string{"custom module"} }
func (m *mockExtModule) Actions(*App) []Action {
	return []Action{{
		ID: "custom.run", Key: 'x',
		Label: func(Messages) string { return "Run Custom" },
		Desc:  func(Messages) string { return "Run Custom" },
		Run:   func(context.Context, *App, map[string]string) error { m.ran = true; return nil },
	}}
}

func TestVisualPaletteModalFormAndExtensibility(t *testing.T) {
	var createdGroup string
	var sentText string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/settings":
			_, _ = w.Write([]byte(`{"csrf":"tok"}`))
		case "/api/status":
			_, _ = w.Write([]byte(`{"peer_id":"peer-self-123456","joined":true,"network":"lab","network_owner":true,"fabric_ready":true}`))
		case "/api/desktop/im/bootstrap":
			_, _ = w.Write([]byte(`{"self":"peer-self-123456","offline_ready":true,"peers":["peer-alice-999"],"groups":[],"dms":[{"peer_id":"peer-alice-999","from":"peer-alice-999","text":"hello","sent_at":1700000000}]}`))
		case "/api/desktop/im/groups/create":
			var req struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			createdGroup = req.Name
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/im/offline/send":
			var req struct {
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			sentText = req.Text
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/desktop/drive/api/files":
			_, _ = w.Write([]byte(`{"files":[{"file_id":"f1","name":"doc.txt","size":2048,"chunk_hashes":["a"]}]}`))
		case "/api/desktop/voice/api/rooms":
			_, _ = w.Write([]byte(`{"rooms":[{"group_id":"r1","latest_seq":1,"participants":[{"sign_pub":"p1","alias":"Alice","role":"speaker"}]}]}`))
		case "/api/plugins":
			_, _ = w.Write([]byte(`[{"id":"im","name":"Salp IM","state":"running","trust_tier":"official"}]`))
		case "/api/traffic":
			_, _ = w.Write([]byte(`{"max_relay_ratio":0.25}`))
		case "/api/netgrade":
			_, _ = w.Write([]byte(`{"grade":"A"}`))
		case "/api/tokens":
			_, _ = w.Write([]byte(`[{"id":"t1","name":"cli","scopes":["readonly"],"expires_at":"2027-01-01"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := NewApp(client, &out, LangZH)
	ctx := context.Background()
	app.Refresh(ctx)

	// 1. Verify all 5 built-in modules render cleanly in both languages
	if app.Registry().Count() != 5 {
		t.Fatalf("expected 5 built-in modules, got %d", app.Registry().Count())
	}
	for _, lang := range []Lang{LangZH, LangEN} {
		app.lang = lang
		for i := 0; i < app.Registry().Count(); i++ {
			out.Reset()
			app.active = i
			app.Render()
			if out.Len() == 0 {
				t.Fatalf("empty render for module %d lang %s", i, lang)
			}
		}
	}

	// 2. Verify Network is home (without Change Public Net), and arrow keys navigate items/tabs smoothly
	app.active = 0
	app.status.Joined = false
	if app.activeModule().ID() != "network" {
		t.Fatalf("expected default home tab to be network, got id=%q", app.activeModule().ID())
	}
	for _, act := range app.activeModule().Actions(app) {
		if act.ID == "net.relay" {
			t.Fatal("Change Public Net should be in Ops, not on the Network home screen")
		}
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyDown})
	if app.selectedIndex("network") != 1 {
		t.Fatalf("expected Down on network home to select next item, got %d", app.selectedIndex("network"))
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if app.form == nil {
		t.Fatal("expected Enter on selected network action (Create Private Group) to open modal form")
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyEsc})
	app.HandleKey(ctx, KeyEvent{Kind: KeyRight})
	if app.active != 1 {
		t.Fatalf("expected Right with empty input to switch to Groups tab, got active=%d", app.active)
	}
	// Verify no synthetic conversation is created and sub-tabs render cleanly
	if len(app.convs) != 1 || app.convs[0].ID != "peer-alice-999" {
		t.Fatalf("expected only the configured conversation, got %+v", app.convs)
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: ']'})
	if app.groupTab != 1 {
		t.Fatalf("expected ] to switch to group Drive sub-tab, got %d", app.groupTab)
	}
	app.Render()
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: ']'})
	if app.groupTab != 2 {
		t.Fatalf("expected ] to switch to group Voice sub-tab, got %d", app.groupTab)
	}
	app.Render()
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: ']'})
	if app.groupTab != 0 {
		t.Fatalf("expected ] to wrap back to Messages sub-tab, got %d", app.groupTab)
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyLeft})
	if app.active != 0 {
		t.Fatalf("expected Left with empty input to switch back to tab 0, got active=%d", app.active)
	}

	// 3. Verify visual path in Chat (no slash command!): Ctrl+K -> Enter (New Group) -> type name -> Enter
	app.active = app.Registry().IndexByID("chat")
	app.HandleKey(ctx, KeyEvent{Kind: KeyCtrlK})
	if app.palette == nil {
		t.Fatal("expected Ctrl+K to open visual action palette")
	}
	app.Render()
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if app.form == nil {
		t.Fatal("expected selecting New Group to open visual modal form")
	}
	app.Render()
	for _, r := range "研发组" {
		app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(ctx, KeyEvent{Kind: KeyEnter})
	if createdGroup != "研发组" {
		t.Fatalf("expected visual modal form to create group '研发组', got %q", createdGroup)
	}

	// 3. Verify direct chat send (select DM conversation since group:public is pinned at index 0)
	for i, c := range app.convs {
		if c.Kind == "dm" {
			app.selIdx["chat"] = i
			break
		}
	}
	app.sendChatText(ctx, "hi")
	if sentText != "hi" {
		t.Fatalf("expected sentText 'hi', got %q", sentText)
	}

	// 4. Verify third-party extensibility via Registry.Register
	ext := &mockExtModule{}
	app.Registry().Register(ext)
	idx := app.Registry().IndexByID("custom")
	if idx < 0 {
		t.Fatal("expected custom module registered")
	}
	app.active = idx
	app.HandleKey(ctx, KeyEvent{Kind: KeyRune, Rune: 'x'})
	if !ext.ran {
		t.Fatal("expected visual hotkey 'x' on registered extension module to execute")
	}

	// 5. Verify F3 mouse/text-select toggle emits ANSI mouse off/on
	out.Reset()
	app.HandleKey(ctx, KeyEvent{Kind: KeyF3})
	if app.mouseOn || !bytes.Contains(out.Bytes(), []byte(ansiMouseOff)) {
		t.Fatalf("expected F3 to disable mouse capture for text selection, mouseOn=%v", app.mouseOn)
	}
	out.Reset()
	app.HandleKey(ctx, KeyEvent{Kind: KeyF3})
	if !app.mouseOn || !bytes.Contains(out.Bytes(), []byte(ansiMouseOn)) {
		t.Fatalf("expected second F3 to re-enable mouse clicks, mouseOn=%v", app.mouseOn)
	}
}

func TestTerminalJSONDisarmsControlCharacters(t *testing.T) {
	var out struct {
		Name     string
		Sequence uint64
		Data     map[string]string
	}
	if err := decodeTerminalJSON([]byte(`{"Name":"你\u001b[2J","Sequence":18446744073709551615,"Data":{"\u009b":"\u0007"}}`), &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != "你 [2J" || out.Sequence != ^uint64(0) || out.Data[" "] != " " {
		t.Fatalf("unexpected decoded value: %+v", out)
	}
}

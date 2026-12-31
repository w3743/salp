package tui

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

func press(app *App, kinds ...KeyKind) {
	for _, kind := range kinds {
		app.HandleKey(context.Background(), KeyEvent{Kind: kind})
	}
}

func TestAccountButtonsAtNarrowTerminal(t *testing.T) {
	var out bytes.Buffer
	ctx := context.Background()
	app := NewApp(nil, &out, LangZH)
	app.width, app.height = 40, 12
	app.active = app.Registry().IndexByID("settings")
	app.settingsSub = settingsSubAccount
	app.Render()
	if !strings.Contains(out.String(), "[ 创建我的空间 ]") {
		t.Fatal("missing visible create button")
	}
	// Click the second account button (shifted down by 2 rows for settings sub-tab bar), then a pinned Cancel button.
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseLeft, X: 5, Y: 8})
	if app.form == nil || app.form.action.ID != "account.recover" {
		t.Fatal("expected click on the recovery button to open its form")
	}
	app.Render()
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseLeft, X: 2, Y: 1})
	if app.form == nil {
		t.Fatal("background tab should not receive clicks through a modal")
	}
	for _, hz := range app.hits {
		// Cancel is the rightmost button; click its first column.
		if hz.row == 6 && hz.x1 > 10 {
			app.HandleKey(ctx, KeyEvent{Kind: KeyMouseLeft, X: hz.x1, Y: hz.row})
			break
		}
	}
	if app.form != nil {
		t.Fatal("cancel must be clickable even in a short window")
	}
	app.lastRecoveryCode = "test"
	for i := 0; i < 10; i++ {
		press(app, KeyDown)
	}
	out.Reset()
	app.Render()
	wantIdx := len(app.activeModule().Actions(app)) - 1
	if !strings.Contains(out.String(), "[ 隐藏恢复码 ]") || app.selectedIndex("account") != wantIdx {
		t.Fatalf("account buttons must scroll with focus without wrapping: sel=%d want=%d", app.selectedIndex("account"), wantIdx)
	}
	press(app, KeyEnter)
	if app.lastRecoveryCode != "" {
		t.Fatal("Enter should activate the focused button")
	}
}

func TestGroupArrowFocusAndScrollablePanes(t *testing.T) {
	var out bytes.Buffer
	app := NewApp(nil, &out, LangEN)
	app.width, app.height = 40, 12
	app.active = app.Registry().IndexByID("chat")
	for i := 0; i < 10; i++ {
		c := Conversation{ID: fmt.Sprint(i), Name: fmt.Sprintf("Group%02d", i), Kind: "group"}
		for j := 0; j < 20; j++ {
			c.Messages = append(c.Messages, IMMessage{Text: fmt.Sprintf("msg%02d", j)})
		}
		app.convs = append(app.convs, c)
	}
	press(app, KeyUp)
	if app.selectedIndex("chat") != 0 {
		t.Fatal("Up at top should not wrap")
	}
	for i := 0; i < 10; i++ {
		press(app, KeyDown)
	}
	app.Render()
	if app.selectedIndex("chat") != 9 || !strings.Contains(out.String(), "Group09") {
		t.Fatal("list selection not visible")
	}
	press(app, KeyRight, KeyUp)
	app.Render()
	if app.chatFocus != chatContent || app.selectedIndex("chat") != 9 || app.msgScroll != 1 {
		t.Fatal("message scrolling changed conversation or failed to scroll")
	}
	for i := 0; i < 20; i++ {
		press(app, KeyPgUp)
		app.Render()
	}
	out.Reset()
	app.Render()
	if app.msgScroll == 0 || strings.Contains(out.String(), "msg19") {
		t.Fatal("scrolling above the oldest message should not jump to latest")
	}
	press(app, KeyRight)
	if !app.onModule("chat") || app.groupTab != 1 || app.msgScroll != 0 {
		t.Fatal("Right should switch group panes, not top-level module")
	}
	press(app, KeyLeft, KeyTab)
	app.HandleKey(context.Background(), KeyEvent{Kind: KeyRune, Rune: 'a'})
	app.HandleKey(context.Background(), KeyEvent{Kind: KeyRune, Rune: 'b'})
	press(app, KeyLeft, KeyUp)
	if app.chatFocus != chatCompose || app.cursor != 1 || app.selectedIndex("chat") != 9 || string(app.input) != "ab" {
		t.Fatal("editing must not move the selected conversation")
	}
}

func TestChatVerticalLayerNavigation(t *testing.T) {
	var out bytes.Buffer
	app := NewApp(nil, &out, LangZH)
	app.width, app.height = 100, 28
	chatIdx := app.Registry().IndexByID("chat")
	app.active = chatIdx
	app.chatFocus = chatConversations
	app.convs = []Conversation{
		{ID: "public", Key: "group:public", Name: "公共群", Kind: "group", Messages: []IMMessage{{Text: "hi"}}},
		{ID: "g2", Key: "group:g2", Name: "测试群", Kind: "group"},
	}
	app.driveFiles = []DriveFile{{FileID: "f1", GroupID: "public", Name: "a.txt", Size: 10}}

	// At top of conversations, Up ascends to top bar; Right switches top-level module; Left returns.
	press(app, KeyUp)
	if app.chatFocus != chatTopBar {
		t.Fatalf("expected Up at conversation 0 to enter chatTopBar, got %v", app.chatFocus)
	}
	app.Render()
	if !strings.Contains(out.String(), "▸群") {
		t.Fatalf("expected top bar active tab focus marker ▸群, got:\n%s", out.String())
	}
	press(app, KeyRight)
	if app.active != chatIdx+1 {
		t.Fatalf("expected Right on chatTopBar to switch to next module, active=%d want=%d", app.active, chatIdx+1)
	}
	app.active = chatIdx
	app.chatFocus = chatTopBar
	press(app, KeyDown)
	if app.chatFocus != chatConversations {
		t.Fatalf("expected Down on chatTopBar to enter chatConversations, got %v", app.chatFocus)
	}

	// In Drive at row 0, Up ascends to chatSubTabs; Right switches to Voice keeping focus on chatSubTabs.
	app.selectChatTab(1)
	app.driveSel = 0
	press(app, KeyUp)
	if app.chatFocus != chatSubTabs {
		t.Fatalf("expected Up at driveSel 0 to enter chatSubTabs, got %v", app.chatFocus)
	}
	press(app, KeyRight)
	if app.groupTab != 2 || app.chatFocus != chatSubTabs {
		t.Fatalf("expected Right on chatSubTabs to switch to Voice while staying on chatSubTabs, tab=%d focus=%v", app.groupTab, app.chatFocus)
	}
	out.Reset()
	app.Render()
	if !strings.Contains(out.String(), "▸") {
		t.Fatalf("expected sub-tab focus marker in rendered chat view")
	}
	// Up from chatSubTabs reaches chatTopBar; Down enters conversations.
	press(app, KeyUp)
	if app.chatFocus != chatTopBar {
		t.Fatalf("expected Up on chatSubTabs to reach chatTopBar, got %v", app.chatFocus)
	}
	press(app, KeyDown)
	if app.chatFocus != chatConversations {
		t.Fatalf("expected Down on chatTopBar to enter chatConversations, got %v", app.chatFocus)
	}

	// In Messages at msgScroll 0, Down enters chatCompose; Up with empty input returns to chatContent.
	app.selectChatTab(0)
	app.msgScroll = 0
	press(app, KeyDown)
	if app.chatFocus != chatCompose {
		t.Fatalf("expected Down at bottom of Messages to enter chatCompose, got %v", app.chatFocus)
	}
	press(app, KeyUp)
	if app.chatFocus != chatContent {
		t.Fatalf("expected Up from empty chatCompose to return to chatContent, got %v", app.chatFocus)
	}
}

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
	app.active = app.Registry().IndexByID("account")
	app.Render()
	if !strings.Contains(out.String(), "[ 创建主账户 ]") {
		t.Fatal("missing visible create button")
	}
	// Click the second account button, then a pinned Cancel button.
	app.HandleKey(ctx, KeyEvent{Kind: KeyMouseLeft, X: 5, Y: 6})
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
	for i := 0; i < 15; i++ {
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

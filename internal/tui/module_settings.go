package tui

import (
	"context"
	"strings"
)

const (
	settingsSubAccount = iota
	settingsSubDevices
	settingsSubOps
)

type settingsSubPage struct {
	id  string
	mod Module
}

// settingsModule merges Account, Devices, and Ops into a single top-level
// Settings tab with a clickable / keyboard-navigable sub-page hierarchy.
type settingsModule struct {
	pages []settingsSubPage
}

func newSettingsModule() *settingsModule {
	return &settingsModule{
		pages: []settingsSubPage{
			{id: "account", mod: &accountModule{}},
			{id: "devices", mod: &devicesModule{}},
			{id: "ops", mod: &opsModule{}},
		},
	}
}

func (*settingsModule) ID() string              { return "settings" }
func (*settingsModule) Title(m Messages) string { return pickStr(m, "设置", "Settings") }
func (*settingsModule) SlashName() string       { return "/settings" }

func (sm *settingsModule) activePage(app *App) settingsSubPage {
	idx := app.settingsSub
	if idx < 0 || idx >= len(sm.pages) {
		idx = 0
		app.settingsSub = 0
	}
	return sm.pages[idx]
}

func (sm *settingsModule) subIndexByID(id string) int {
	for i, p := range sm.pages {
		if p.id == id {
			return i
		}
	}
	return -1
}

func (sm *settingsModule) Refresh(ctx context.Context, app *App) {
	sm.activePage(app).mod.Refresh(ctx, app)
}

func (sm *settingsModule) ItemCount(app *App) int {
	return sm.activePage(app).mod.ItemCount(app)
}

func (sm *settingsModule) Actions(app *App) []Action {
	return sm.activePage(app).mod.Actions(app)
}

func (sm *settingsModule) BarActions(app *App) []Action {
	sub := sm.activePage(app).mod
	if p, ok := sub.(barActionsProvider); ok {
		return p.BarActions(app)
	}
	return sub.Actions(app)
}

func (sm *settingsModule) FooterHint(app *App, m Messages) string {
	subHint := pickStr(m, "1-3 或 ←→ 切换子页（账户/设备/运维）", "1-3 or ←→ switch sub-page (Account/Devices/Ops)")
	if p, ok := sm.activePage(app).mod.(footerHintProvider); ok {
		return subHint + " · " + p.FooterHint(app, m)
	}
	return subHint
}

func (sm *settingsModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	if w < 20 {
		w = 20
	}
	page := sm.activePage(app)

	// Sub-tab bar (2 rows: breadcrumb/tabs + divider)
	prefix := pickStr(m, " 设置 › ", " Settings › ")
	var sb strings.Builder
	sb.WriteString(ansiBold + ansiAccent + prefix + ansiReset)
	col := displayWidth(prefix) + 1
	for i, p := range sm.pages {
		subIdx := i
		label := string(rune('1'+i)) + " " + p.mod.Title(m)
		var chip string
		if i == app.settingsSub {
			chip = ansiAccentBg + " " + label + " " + ansiReset
		} else {
			chip = ansiKeyBadge + " " + label + " " + ansiReset
		}
		chipW := displayWidth(label) + 2
		x1 := col
		x2 := min(w, col+chipW-1)
		app.addBodyHit(0, x1, x2, func(ctx context.Context) {
			app.selectSettingsSub(ctx, subIdx)
		})
		sb.WriteString(chip)
		sb.WriteString("  ")
		col += chipW + 2
	}
	subHeader := []string{
		truncate(sb.String(), w),
		ansiMuted + truncate(strings.Repeat("─", max(10, w-2)), w) + ansiReset,
	}

	subH := max(1, h-len(subHeader))
	// Capture hit regions added by the sub-module and shift their row down by len(subHeader).
	hitStart := len(app.hits)
	subLines := page.mod.Render(app, w, subH)
	for i := hitStart; i < len(app.hits); i++ {
		app.hits[i].row += len(subHeader)
	}

	out := make([]string, 0, h)
	out = append(out, subHeader...)
	out = append(out, subLines...)
	for len(out) < h {
		out = append(out, "")
	}
	if len(out) > h {
		out = out[:h]
	}
	return out
}

func (a *App) selectSettingsSub(ctx context.Context, idx int) {
	if idx < 0 {
		idx = 0
	}
	if idx > settingsSubOps {
		idx = settingsSubOps
	}
	if a.settingsSub != idx {
		a.settingsSub = idx
		a.actSel = 0
		a.accountScroll = 0
	}
	if mod := a.activeModule(); mod != nil && mod.ID() == "settings" {
		mod.Refresh(ctx, a)
	}
}

func (a *App) onSettingsSub(id string) bool {
	mod := a.activeModule()
	if mod == nil {
		return false
	}
	if mod.ID() == id {
		return true
	}
	if sm, ok := mod.(*settingsModule); ok {
		return sm.activePage(a).id == id
	}
	return false
}

func (a *App) handleSettingsNavigation(ctx context.Context, ev KeyEvent) bool {
	if a.layer != layerBody {
		return false
	}
	switch ev.Kind {
	case KeyLeft:
		a.selectSettingsSub(ctx, (a.settingsSub+2)%3)
		return true
	case KeyRight:
		a.selectSettingsSub(ctx, (a.settingsSub+1)%3)
		return true
	case KeyRune:
		switch ev.Rune {
		case '1':
			a.selectSettingsSub(ctx, settingsSubAccount)
			return true
		case '2':
			a.selectSettingsSub(ctx, settingsSubDevices)
			return true
		case '3':
			a.selectSettingsSub(ctx, settingsSubOps)
			return true
		}
	}
	return false
}

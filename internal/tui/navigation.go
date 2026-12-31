package tui

import (
	"context"
	"strings"
)

type chatPane uint8

type uiLayer uint8

const (
	layerBody uiLayer = iota
	layerTopBar
	layerActionBar
)

const (
	chatConversations chatPane = iota
	chatContent
	chatCompose
	chatTopBar
	chatSubTabs
	chatActionBar
)

func (a *App) handleTopBarKey(ctx context.Context, ev KeyEvent, isChat bool) bool {
	modCount := a.registry.Count()
	total := modCount + 4 // modules + Refresh + Mouse + Lang + Help
	switch ev.Kind {
	case KeyLeft, KeyRight:
		delta := 1
		if ev.Kind == KeyLeft {
			delta = -1
		}
		a.topSel = moveIndex(a.topSel, delta, total)
		if a.topSel < modCount {
			a.active = a.topSel
			a.actSel = 0
			if a.onModule("chat") {
				a.chatFocus = chatTopBar
				a.layer = layerBody
			} else {
				a.layer = layerTopBar
				a.chatFocus = chatConversations
			}
		}
		return true
	case KeyDown, KeyEsc:
		a.layer = layerBody
		if isChat {
			a.chatFocus = chatConversations
		}
		return true
	case KeyUp:
		return true
	case KeyEnter:
		switch {
		case a.topSel < modCount:
			a.active = a.topSel
			a.actSel = 0
			a.layer = layerBody
			if a.onModule("chat") {
				a.chatFocus = chatConversations
			}
		case a.topSel == modCount:
			a.Refresh(ctx)
			a.setToast(a.lang.Catalog().Refreshed, false)
		case a.topSel == modCount+1:
			a.toggleMouse()
		case a.topSel == modCount+2:
			a.switchLang(a.lang.Toggle())
		case a.topSel == modCount+3:
			a.showHelp = true
		}
		return true
	}
	return true
}

func (a *App) onModule(id string) bool {
	mod := a.activeModule()
	return mod != nil && mod.ID() == id
}

func moveIndex(index, delta, count int) int {
	return min(max(0, count-1), max(0, index+delta))
}

func viewportStart(index, rows, count int) int {
	return min(max(0, index-rows+1), max(0, count-rows))
}

func (a *App) moveConversation(delta int) {
	old := a.selectedIndex("chat")
	a.selIdx["chat"] = moveIndex(old, delta, len(a.convs))
	if old != a.selectedIndex("chat") {
		a.msgScroll = 0
		a.driveSel = 0
		a.deleteConfirmID = ""
		a.voiceSel = 0
	}
}

func (a *App) selectChatTab(index int) {
	if a.groupTab != index {
		a.groupTab = index
		a.msgScroll = 0
		a.deleteConfirmID = ""
	}
	a.driveSel = moveIndex(a.driveSel, 0, len(activeDriveFiles(a)))
	if rm := activeVoiceRoom(a); rm != nil {
		a.voiceSel = moveIndex(a.voiceSel, 0, len(rm.Participants))
	} else {
		a.voiceSel = 0
	}
	a.chatFocus = chatContent
}

// Scroll in screen order. Messages are anchored to the latest line until
// scrolled, while the drive and voice views are anchored to the first line.
func (a *App) scrollChat(delta int) {
	if a.groupTab == 0 {
		delta = -delta
	}
	a.msgScroll = max(0, a.msgScroll+delta)
}

func (a *App) chatSidebarWidth() int {
	if max(40, a.width) < 72 {
		return 18
	}
	return 28
}

func (a *App) handleChatNavigation(ctx context.Context, ev KeyEvent) bool {
	command := len(a.input) > 0 && a.input[0] == '/'
	if a.chatFocus == chatTopBar {
		return a.handleTopBarKey(ctx, ev, true)
	}
	switch ev.Kind {
	case KeyTab, KeyShiftTab:
		if a.groupTab != 0 && command {
			return false // a slash command is being edited
		}
		if a.chatFocus == chatSubTabs || a.chatFocus == chatActionBar {
			if ev.Kind == KeyTab {
				a.chatFocus = chatContent
			} else {
				a.chatFocus = chatConversations
			}
			return true
		}
		n := 3
		if a.groupTab != 0 {
			n = 2
		}
		delta := 1
		if ev.Kind == KeyShiftTab {
			delta = -1
		}
		a.chatFocus = chatPane((int(a.chatFocus) + n + delta) % n)
		return true
	case KeyEsc:
		if len(a.input) == 0 {
			switch a.chatFocus {
			case chatActionBar:
				if a.groupTab == 0 {
					a.chatFocus = chatCompose
				} else {
					a.chatFocus = chatContent
				}
			case chatCompose:
				a.chatFocus = chatContent
			case chatContent:
				a.chatFocus = chatSubTabs
			case chatSubTabs:
				a.chatFocus = chatTopBar
				a.topSel = a.active
			default:
				a.chatFocus = chatConversations
			}
			return true
		}
	case KeyEnter:
		if !command && (a.chatFocus != chatCompose || strings.TrimSpace(string(a.input)) == "") {
			switch a.chatFocus {
			case chatActionBar:
				if acts := a.visibleBarActions(a.activeModule()); len(acts) > 0 {
					idx := moveIndex(a.actSel, 0, len(acts))
					a.triggerAction(ctx, acts[idx])
				}
			case chatSubTabs:
				a.chatFocus = chatContent
			case chatConversations:
				a.chatFocus = chatContent
			case chatContent:
				switch a.groupTab {
				case 1:
					actID := "group.upload"
					if len(activeDriveFiles(a)) > 0 {
						actID = "group.download"
					}
					if act, ok := findChatAction(a, actID); ok {
						a.triggerAction(ctx, act)
					}
				case 2:
					actID := "group.voice"
					if joined, _, _ := selfInVoice(a, activeVoiceRoom(a)); joined {
						actID = "group.voice.mute"
					}
					if act, ok := findChatAction(a, actID); ok {
						a.triggerAction(ctx, act)
					}
				default:
					a.chatFocus = chatCompose
				}
			}
			return true
		}
	case KeyLeft, KeyRight:
		if command || (a.chatFocus == chatCompose && len(a.input) > 0) {
			return false // generic input cursor movement
		}
		delta := 1
		if ev.Kind == KeyLeft {
			delta = -1
		}
		switch a.chatFocus {
		case chatActionBar:
			if acts := a.visibleBarActions(a.activeModule()); len(acts) > 0 {
				a.actSel = moveIndex(a.actSel, delta, len(acts))
			}
		case chatSubTabs:
			if ev.Kind == KeyLeft && a.groupTab == 0 {
				a.chatFocus = chatConversations
			} else {
				a.selectChatTab(moveIndex(a.groupTab, delta, 3))
				a.chatFocus = chatSubTabs
			}
		case chatConversations:
			if ev.Kind == KeyRight {
				a.chatFocus = chatContent
			}
		case chatContent:
			a.selectChatTab(moveIndex(a.groupTab, delta, 3))
		}
		return true
	case KeyUp, KeyDown:
		delta := 1
		if ev.Kind == KeyUp {
			delta = -1
		}
		acts := a.visibleBarActions(a.activeModule())
		switch a.chatFocus {
		case chatActionBar:
			if ev.Kind == KeyUp {
				if a.groupTab == 0 {
					a.chatFocus = chatCompose
				} else {
					a.chatFocus = chatContent
				}
			}
		case chatSubTabs:
			if ev.Kind == KeyUp {
				a.chatFocus = chatTopBar
				a.topSel = a.active
			} else {
				a.chatFocus = chatContent
			}
		case chatConversations:
			if ev.Kind == KeyUp && a.selectedIndex("chat") == 0 {
				a.chatFocus = chatTopBar
				a.topSel = a.active
			} else if ev.Kind == KeyDown && a.selectedIndex("chat") >= max(0, len(a.convs)-1) && len(acts) > 0 {
				a.chatFocus = chatActionBar
				a.actSel = moveIndex(a.actSel, 0, len(acts))
			} else {
				a.moveConversation(delta)
			}
		case chatContent:
			switch a.groupTab {
			case 1:
				files := activeDriveFiles(a)
				if ev.Kind == KeyUp && a.driveSel == 0 {
					a.chatFocus = chatSubTabs
				} else if ev.Kind == KeyDown && (len(files) == 0 || a.driveSel >= len(files)-1) && len(acts) > 0 {
					a.chatFocus = chatActionBar
					a.actSel = moveIndex(a.actSel, 0, len(acts))
				} else {
					old := a.driveSel
					a.driveSel = moveIndex(a.driveSel, delta, len(files))
					if a.driveSel != old {
						a.deleteConfirmID = ""
					}
				}
			case 2:
				rm := activeVoiceRoom(a)
				count := 0
				if rm != nil {
					count = len(rm.Participants)
				}
				if ev.Kind == KeyUp && a.voiceSel == 0 {
					a.chatFocus = chatSubTabs
				} else if ev.Kind == KeyDown && (count == 0 || a.voiceSel >= count-1) && len(acts) > 0 {
					a.chatFocus = chatActionBar
					a.actSel = moveIndex(a.actSel, 0, len(acts))
				} else if rm != nil {
					a.voiceSel = moveIndex(a.voiceSel, delta, count)
				}
			default:
				if ev.Kind == KeyUp {
					c := a.activeConv()
					if c == nil || len(c.Messages) == 0 {
						a.chatFocus = chatSubTabs
					} else {
						a.scrollChat(delta)
					}
				} else {
					if a.msgScroll == 0 {
						a.chatFocus = chatCompose
					} else {
						a.scrollChat(delta)
					}
				}
			}
		case chatCompose:
			if len(a.input) == 0 {
				if ev.Kind == KeyUp {
					a.chatFocus = chatContent
				} else if len(acts) > 0 {
					a.chatFocus = chatActionBar
					a.actSel = moveIndex(a.actSel, 0, len(acts))
				}
			}
		}
		return true
	case KeyPgUp, KeyPgDn:
		delta := max(1, a.height-9)
		if ev.Kind == KeyPgUp {
			delta = -delta
		}
		switch a.groupTab {
		case 1:
			old := a.driveSel
			a.driveSel = moveIndex(a.driveSel, delta, len(activeDriveFiles(a)))
			if a.driveSel != old {
				a.deleteConfirmID = ""
			}
		case 2:
			if rm := activeVoiceRoom(a); rm != nil {
				a.voiceSel = moveIndex(a.voiceSel, delta, len(rm.Participants))
			}
		default:
			a.scrollChat(delta)
		}
		return true
	}
	return false
}

func (a *App) chatHint(m Messages) string {
	switch a.chatFocus {
	case chatTopBar:
		return pickStr(m, "顶栏 · ←→ 切换主页面/状态按钮 · Enter 确认 · ↓ 返回会话列表", "Top bar: ←→ tabs/controls · Enter confirm · ↓ chats")
	case chatSubTabs:
		return pickStr(m, "子页签 · ←→ 切消息/网盘/语音 · ↑ 顶栏 · ↓ 内容区", "Sub-tabs: ←→ Msg/Drive/Voice · ↑ top bar · ↓ content")
	case chatActionBar:
		return pickStr(m, "操作栏 · ←→ 选按钮 · Enter 执行 · ↑ 返回", "Actions: ←→ select · Enter run · ↑ back")
	case chatConversations:
		return pickStr(m, "会话 · ↑↓ 选会话（顶端↑顶栏，底部↓操作栏） · → 内容 · 鼠标点击", "Chats: ↑↓ select (↑ top, ↓ actions) · → content · click")
	case chatContent:
		switch a.groupTab {
		case 1:
			return pickStr(m, "网盘 · ←→ 切子页 · ↑↓ 选文件（顶端↑子页签，底部↓操作栏） · Enter 下载/上传", "Drive: ←→ tabs · ↑↓ select (↑ sub-tabs, ↓ actions) · Enter open")
		case 2:
			return pickStr(m, "语音 · ←→ 切子页 · ↑↓ 选成员（顶端↑子页签，底部↓操作栏） · Enter 加入/开关麦", "Voice: ←→ tabs · ↑↓ select (↑ sub-tabs, ↓ actions) · Enter join/mute")
		default:
			return pickStr(m, "消息 · 点击消息复制 · 点群名管理 · Ctrl+V 粘贴图片 · ↑↓ 滚动", "Messages: click msg to copy · click group name to manage · Ctrl+V image")
		}
	default:
		return pickStr(m, "输入 · Enter 发送 · Ctrl+V 粘贴文本/图片 · ↑ 回消息区", "Input: Enter send · Ctrl+V paste text/image · ↑ messages")
	}
}

func (a *App) handleAccountNavigation(ctx context.Context, ev KeyEvent) bool {
	if a.layer != layerBody {
		return false
	}
	acts := a.activeModule().Actions(a)
	extra := 0
	if a.onModule("settings") {
		extra = 2
	}
	rows := max(1, max(12, a.height)-8-extra)
	if len(acts) > 0 && a.selectedIndex("account") >= len(acts) {
		a.selIdx["account"] = len(acts) - 1
	}
	switch ev.Kind {
	case KeyUp:
		if a.selectedIndex("account") == 0 {
			a.layer = layerTopBar
			a.topSel = a.active
			return true
		}
		a.selIdx["account"] = moveIndex(a.selectedIndex("account"), -1, len(acts))
		a.accountScroll = viewportStart(a.selectedIndex("account"), rows, len(acts))
		return true
	case KeyDown:
		a.selIdx["account"] = moveIndex(a.selectedIndex("account"), 1, len(acts))
		a.accountScroll = viewportStart(a.selectedIndex("account"), rows, len(acts))
		return true
	case KeyPgUp, KeyPgDn:
		delta := rows
		if ev.Kind == KeyPgUp {
			delta = -delta
		}
		a.accountScroll = max(0, a.accountScroll+delta)
		return true
	case KeyEnter:
		i := a.selectedIndex("account")
		if i < a.accountScroll || i >= a.accountScroll+rows {
			a.accountScroll = viewportStart(i, rows, len(acts))
		} else if i >= 0 && i < len(acts) {
			a.triggerAction(ctx, acts[i])
		}
		return true
	}
	return false
}

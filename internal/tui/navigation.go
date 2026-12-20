package tui

import (
	"context"
	"strings"
)

type chatPane uint8

const (
	chatConversations chatPane = iota
	chatContent
	chatCompose
)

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
	switch ev.Kind {
	case KeyTab, KeyShiftTab:
		if a.groupTab != 0 && command {
			return false // a slash command is being edited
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
			a.chatFocus = chatConversations
			return true
		}
	case KeyEnter:
		if !command && (a.chatFocus != chatCompose || strings.TrimSpace(string(a.input)) == "") {
			if a.chatFocus == chatConversations {
				a.chatFocus = chatContent
			} else if a.chatFocus == chatContent {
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
		switch a.chatFocus {
		case chatConversations:
			if ev.Kind == KeyRight {
				a.chatFocus = chatContent
			}
		case chatContent:
			delta := 1
			if ev.Kind == KeyLeft {
				delta = -1
			}
			a.selectChatTab(moveIndex(a.groupTab, delta, 3))
		}
		return true // never changes the top-level module from within Groups
	case KeyUp, KeyDown:
		delta := 1
		if ev.Kind == KeyUp {
			delta = -1
		}
		switch a.chatFocus {
		case chatConversations:
			a.moveConversation(delta)
		case chatContent:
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
	case chatConversations:
		return pickStr(m, "会话 · ↑↓ 选会话 · → 内容 · Alt+数字 切页", "Chats: ↑↓ select · → content · Alt+1…6 tabs")
	case chatContent:
		switch a.groupTab {
		case 1:
			return pickStr(m, "网盘 · ←→ 切子页 · ↑↓ 选文件 · Enter 下载/上传 · u 上传 · d 下载 · x 删除 · o 排序", "Drive: ←→ tabs · ↑↓ select · Enter download/upload · u upload · d download · x delete · o sort")
		case 2:
			return pickStr(m, "语音 · ←→ 切子页 · ↑↓ 选成员 · Enter 加入/开关麦 · v 加入 · m 闭麦/开麦 · l 离开", "Voice: ←→ tabs · ↑↓ select · Enter join/mute · v join · m mute · l leave")
		default:
			return pickStr(m, "消息 · ←→ 切子页 · ↑↓ 滚动 · Tab 切焦点", "Messages: ←→ tabs · ↑↓ scroll · Tab focus")
		}
	default:
		return pickStr(m, "输入 · ←→ 移光标 · Enter 发送 · Tab 切焦点", "Input: ←→ cursor · Enter send · Tab focus")
	}
}

func (a *App) handleAccountNavigation(ctx context.Context, ev KeyEvent) bool {
	acts := a.activeModule().Actions(a)
	rows := max(1, max(12, a.height)-8)
	if len(acts) > 0 && a.selectedIndex("account") >= len(acts) {
		a.selIdx["account"] = len(acts) - 1
	}
	switch ev.Kind {
	case KeyUp, KeyDown:
		delta := 1
		if ev.Kind == KeyUp {
			delta = -1
		}
		a.selIdx["account"] = moveIndex(a.selectedIndex("account"), delta, len(acts))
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

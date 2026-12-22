package tui

import (
	"context"
	"fmt"
	"strings"
)

type groupMgrMode uint8

const (
	groupMgrManage groupMgrMode = iota
	groupMgrCreate
	groupMgrRename
)

type groupMgrState struct {
	mode      groupMgrMode
	groupID   string
	groupName string
	epoch     uint64
	isPublic  bool
	members   []string
	input     []rune
	errMsg    string
	scroll    int
}

func (a *App) openCreateGroupView() {
	a.groupMgr = &groupMgrState{
		mode: groupMgrCreate,
	}
}

func (a *App) openGroupManageView(c *Conversation) {
	if c == nil || c.Kind != "group" {
		return
	}
	a.groupMgr = &groupMgrState{
		mode:      groupMgrManage,
		groupID:   c.ID,
		groupName: c.Name,
		epoch:     c.Epoch,
		isPublic:  c.ID == "public",
		members:   append([]string(nil), c.Members...),
	}
}

func (a *App) handleGroupMgrKey(ctx context.Context, ev KeyEvent) {
	gm := a.groupMgr
	if gm == nil {
		return
	}
	m := a.lang.Catalog()
	switch gm.mode {
	case groupMgrCreate, groupMgrRename:
		switch ev.Kind {
		case KeyEsc:
			if gm.mode == groupMgrRename {
				gm.mode = groupMgrManage
				gm.input = nil
				gm.errMsg = ""
			} else {
				a.groupMgr = nil
			}
		case KeyCtrlU:
			gm.input = nil
			gm.errMsg = ""
		case KeyBackspace:
			if len(gm.input) > 0 {
				gm.input = gm.input[:len(gm.input)-1]
			}
		case KeyEnter:
			name := strings.TrimSpace(string(gm.input))
			if name == "" {
				gm.errMsg = m.FieldRequired + m.FieldGroupName
				return
			}
			if gm.mode == groupMgrCreate {
				a.groupMgr = nil
				if act, ok := findChatAction(a, "chat.newgroup"); ok {
					a.runDirectAction(ctx, act, map[string]string{"name": name})
				}
			} else {
				// Rename currently updates display name locally until protocol-level rename sync lands.
				gm.errMsg = ""
				a.setToast(pickStr(m,
					"服务端暂不支持跨节点群改名，已保持原群名",
					"Server-synced group rename is not yet available"), true)
				gm.mode = groupMgrManage
				gm.input = nil
			}
		case KeyRune:
			gm.input = append(gm.input, ev.Rune)
			gm.errMsg = ""
		}
	default: // groupMgrManage
		switch ev.Kind {
		case KeyEsc:
			a.groupMgr = nil
		case KeyUp:
			gm.scroll = max(0, gm.scroll-1)
		case KeyDown:
			gm.scroll = min(max(0, len(gm.members)-1), gm.scroll+1)
		case KeyRune:
			switch ev.Rune {
			case 'q', 'Q':
				a.groupMgr = nil
			case 'n', 'N':
				gm.mode = groupMgrCreate
				gm.input = nil
				gm.errMsg = ""
			case 'r', 'R':
				if !gm.isPublic {
					gm.mode = groupMgrRename
					gm.input = []rune(gm.groupName)
					gm.errMsg = ""
				}
			}
		}
	}
}

func (a *App) runDirectAction(ctx context.Context, act Action, vals map[string]string) {
	m := a.lang.Catalog()
	if err := act.Run(ctx, a, vals); err != nil {
		a.setToast(m.ErrPrefix+err.Error(), true)
	}
}

func (a *App) buildGroupMgrLines(w, h int, m Messages) []string {
	gm := a.groupMgr
	if gm == nil {
		return nil
	}
	boxW := min(max(44, w-8), 72)
	padLeft := max(0, (w-boxW)/2)
	margin := strings.Repeat(" ", padLeft)
	innerW := boxW - 4

	var content []string
	var title string
	switch gm.mode {
	case groupMgrCreate:
		title = pickStr(m, "新建群聊", "New Group")
		content = append(content,
			ansiMuted+truncate(pickStr(m, "输入新群名称后按 Enter 创建，Esc 取消。", "Enter a group name and press Enter to create, Esc to cancel."), innerW)+ansiReset,
			"",
			ansiBold+m.FieldGroupName+ansiReset,
			ansiSelBg+padRight(" "+string(gm.input)+"▌", innerW)+ansiReset,
		)
		if gm.errMsg != "" {
			content = append(content, "", ansiRed+truncate(gm.errMsg, innerW)+ansiReset)
		}
		content = append(content, "")
		createLbl := pickStr(m, " 创建群聊 ", " Create Group ")
		cancelLbl := pickStr(m, " 取消 ", " Cancel ")
		btnRow := ansiAccentBg + createLbl + ansiReset + "  " + ansiKeyBadge + cancelLbl + ansiReset
		btnRowIdx := len(content)
		content = append(content, btnRow)
		_ = btnRowIdx
		return a.wrapGroupMgrBox(title, content, boxW, padLeft, margin, innerW, h, func(bodyRow int) {
			row := bodyRow + 1 + btnRowIdx
			x1 := padLeft + 3
			x2 := x1 + displayWidth(createLbl) - 1
			a.addBodyHit(row, x1, x2, func(ctx context.Context) {
				a.handleGroupMgrKey(ctx, KeyEvent{Kind: KeyEnter})
			})
			cx1 := x2 + 3
			cx2 := cx1 + displayWidth(cancelLbl) - 1
			a.addBodyHit(row, cx1, cx2, func(_ context.Context) {
				a.groupMgr = nil
			})
		})

	case groupMgrRename:
		title = pickStr(m, "群改名 · "+truncate(gm.groupName, 20), "Rename Group · "+truncate(gm.groupName, 20))
		content = append(content,
			ansiMuted+truncate(pickStr(m, "注：当前服务端暂未开放跨节点群改名同步。", "Note: Cross-node group rename sync is not yet enabled on the server."), innerW)+ansiReset,
			"",
			ansiBold+m.FieldGroupName+ansiReset,
			ansiSelBg+padRight(" "+string(gm.input)+"▌", innerW)+ansiReset,
		)
		if gm.errMsg != "" {
			content = append(content, "", ansiRed+truncate(gm.errMsg, innerW)+ansiReset)
		}
		return a.wrapGroupMgrBox(title, content, boxW, padLeft, margin, innerW, h, nil)

	default: // groupMgrManage
		title = pickStr(m, "群管理 · "+truncate(gm.groupName, 24), "Group Management · "+truncate(gm.groupName, 24))
		content = append(content,
			fmt.Sprintf("%s%s:%s  %s", ansiBold, pickStr(m, "群名称", "Name"), ansiReset, truncate(gm.groupName, innerW-12)),
			fmt.Sprintf("%s%s:%s  %s  %s", ansiBold, pickStr(m, "群 ID", "Group ID"), ansiReset, ansiAccent+truncate(gm.groupID, innerW-22)+ansiReset, ansiMuted+pickStr(m, "(点击复制)", "(click to copy)")+ansiReset),
			fmt.Sprintf("%sEpoch:%s  %d  ·  %s: %d", ansiBold, ansiReset, gm.epoch, pickStr(m, "成员数", "Members"), len(gm.members)),
			"",
		)
		idRowIdx := 1
		btnRowIdx := len(content)
		newLbl := pickStr(m, " + 新建群聊 ", " + New Group ")
		closeLbl := pickStr(m, " 关闭 (Esc) ", " Close (Esc) ")
		var btnBar string
		btnBar = ansiAccentBg + newLbl + ansiReset
		renameLbl := ""
		if !gm.isPublic {
			renameLbl = pickStr(m, " 群改名 ", " Rename ")
			btnBar += "  " + ansiKeyBadge + renameLbl + ansiReset
		}
		btnBar += "  " + ansiKeyBadge + closeLbl + ansiReset
		content = append(content, btnBar, "")
		content = append(content, ansiBold+pickStr(m, "群成员（点击成员 ID 复制）", "Members (click ID to copy)")+ansiReset)

		maxMemRows := max(2, h-len(content)-6)
		gm.scroll = min(gm.scroll, max(0, len(gm.members)-maxMemRows))
		memStartRow := len(content)
		memIDs := []string(nil)
		if len(gm.members) == 0 {
			content = append(content, ansiMuted+pickStr(m, "暂无成员", "No members")+ansiReset)
		} else {
			end := min(gm.scroll+maxMemRows, len(gm.members))
			for i := gm.scroll; i < end; i++ {
				mem := gm.members[i]
				memIDs = append(memIDs, mem)
				content = append(content, "  "+ansiMuted+"• "+ansiReset+truncate(mem, innerW-4))
			}
			if len(gm.members) > maxMemRows {
				content = append(content, ansiMuted+fmt.Sprintf("  (%d–%d / %d)", gm.scroll+1, end, len(gm.members))+ansiReset)
			}
		}

		return a.wrapGroupMgrBox(title, content, boxW, padLeft, margin, innerW, h, func(topBodyRow int) {
			// Click group ID line to copy
			gid := gm.groupID
			a.addBodyHit(topBodyRow+1+idRowIdx, padLeft+1, padLeft+boxW, func(_ context.Context) {
				a.copyText(gid)
			})
			// Action buttons
			bRow := topBodyRow + 1 + btnRowIdx
			x := padLeft + 3
			nx2 := x + displayWidth(newLbl) - 1
			a.addBodyHit(bRow, x, nx2, func(_ context.Context) {
				gm.mode = groupMgrCreate
				gm.input = nil
				gm.errMsg = ""
			})
			x = nx2 + 3
			if renameLbl != "" {
				rx2 := x + displayWidth(renameLbl) - 1
				a.addBodyHit(bRow, x, rx2, func(_ context.Context) {
					gm.mode = groupMgrRename
					gm.input = []rune(gm.groupName)
					gm.errMsg = ""
				})
				x = rx2 + 3
			}
			cx2 := x + displayWidth(closeLbl) - 1
			a.addBodyHit(bRow, x, cx2, func(_ context.Context) {
				a.groupMgr = nil
			})
			// Click any member row to copy member ID
			for idx, mem := range memIDs {
				idCopy := mem
				a.addBodyHit(topBodyRow+1+memStartRow+idx, padLeft+1, padLeft+boxW, func(_ context.Context) {
					a.copyText(idCopy)
				})
			}
		})
	}
}

func (a *App) wrapGroupMgrBox(title string, content []string, boxW, padLeft int, margin string, innerW, h int, bindHits func(topBodyRow int)) []string {
	titleChunk := " " + title + " "
	fill := max(0, boxW-3-displayWidth(titleChunk))
	topBorder := margin + ansiAccent + "╭─" + ansiBold + titleChunk + ansiReset + ansiAccent + strings.Repeat("─", fill) + "╮" + ansiReset
	botBorder := margin + ansiAccent + "╰" + strings.Repeat("─", max(0, boxW-2)) + "╯" + ansiReset

	boxH := len(content) + 2
	topPad := max(0, (h-boxH)/2)
	lines := make([]string, 0, h)
	for i := 0; i < topPad; i++ {
		lines = append(lines, "")
	}
	topBodyRow := len(lines)
	lines = append(lines, topBorder)
	for _, c := range content {
		lines = append(lines, margin+ansiAccent+"│ "+ansiReset+padRight(c, innerW)+ansiAccent+" │"+ansiReset)
	}
	lines = append(lines, botBorder)
	if bindHits != nil {
		bindHits(topBodyRow)
	}
	_ = padLeft
	return lines
}

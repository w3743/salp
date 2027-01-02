package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func activeDriveFiles(app *App) []DriveFile {
	c := app.activeConv()
	if c == nil {
		return nil
	}
	var files []DriveFile
	for _, f := range app.driveFiles {
		if c.ID == "public" {
			if f.GroupID == "" || f.GroupID == "public" {
				files = append(files, f)
			}
		} else if f.GroupID == c.ID {
			files = append(files, f)
		}
	}
	switch app.driveSort {
	case 1: // Size desc
		sort.Slice(files, func(i, j int) bool {
			if files[i].Size != files[j].Size {
				return files[i].Size > files[j].Size
			}
			return strings.ToLower(files[i].Name) < strings.ToLower(files[j].Name)
		})
	case 2: // Time desc
		sort.Slice(files, func(i, j int) bool {
			if files[i].CreatedAt != files[j].CreatedAt {
				return files[i].CreatedAt > files[j].CreatedAt
			}
			return strings.ToLower(files[i].Name) < strings.ToLower(files[j].Name)
		})
	default: // Name asc
		sort.Slice(files, func(i, j int) bool {
			li, lj := strings.ToLower(files[i].Name), strings.ToLower(files[j].Name)
			if li != lj {
				return li < lj
			}
			return files[i].FileID < files[j].FileID
		})
	}
	return files
}

func activeVoiceRoom(app *App) *VoiceRoom {
	c := app.activeConv()
	if c == nil {
		return nil
	}
	for i := range app.voiceRooms {
		if app.voiceRooms[i].GroupID == c.ID {
			return &app.voiceRooms[i]
		}
	}
	return nil
}

func selfVoiceID(app *App) string {
	if app.status.PeerID != "" {
		return app.status.PeerID
	}
	if app.imState.Self != "" {
		return app.imState.Self
	}
	return "local-tui"
}

func selfInVoice(app *App, rm *VoiceRoom) (joined bool, muted bool, signPub string) {
	if rm == nil {
		return false, false, selfVoiceID(app)
	}
	candidates := []string{app.status.PeerID, app.imState.Self, "local-tui"}
	for _, p := range rm.Participants {
		for _, id := range candidates {
			if id != "" && p.SignPub == id {
				return true, p.Muted, p.SignPub
			}
		}
	}
	if rm.Joined {
		return true, rm.MyMuted, selfVoiceID(app)
	}
	return false, false, selfVoiceID(app)
}

func driveFileIcon(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp":
		return "🖼"
	case ".mp4", ".mkv", ".mov", ".avi", ".webm":
		return "🎬"
	case ".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac":
		return "🎵"
	case ".zip", ".tar", ".gz", ".7z", ".rar", ".tgz":
		return "📦"
	case ".go", ".py", ".js", ".ts", ".rs", ".c", ".cpp", ".h", ".java", ".sh", ".ps1":
		return "💻"
	case ".json", ".yaml", ".yml", ".toml", ".ini", ".xml", ".env":
		return "⚙"
	default:
		return "📄"
	}
}

func driveSortLabel(sortIdx int, m Messages) string {
	switch sortIdx {
	case 1:
		return pickStr(m, "大小", "Size")
	case 2:
		return pickStr(m, "时间", "Time")
	default:
		return pickStr(m, "名称", "Name")
	}
}

func findChatAction(app *App, id string) (Action, bool) {
	for _, act := range (&chatModule{}).Actions(app) {
		if act.ID == id {
			return act, true
		}
	}
	return Action{}, false
}

func renderModernChat(app *App, w, h int) []string {
	m := app.lang.Catalog()
	sideW := app.chatSidebarWidth()
	mainW := w - sideW - 3
	if mainW < 18 {
		mainW = 18
	}

	side := renderWeChatSidebar(app, sideW, h, m)

	var right []string
	c := app.activeConv()
	if c == nil {
		right = append(right, "", ansiMuted+"  "+m.NoConversations+ansiReset)
	} else {
		// Row 0: Conversation Header (clickable group name to open Group Management; clicking ID copies it)
		headerStyle := ansiBold
		if app.chatFocus == chatContent {
			headerStyle = ansiAccentBg
		}
		headerName := truncate(c.Name, mainW/2)
		if c.Kind == "group" {
			nameBtn := " " + headerName + " ⚙ "
			nw := displayWidth(nameBtn)
			convCopy := *c
			app.addBodyHit(0, sideW+4, sideW+4+nw-1, func(_ context.Context) {
				app.openGroupManageView(&convCopy)
			})
			header := headerStyle + nameBtn + ansiReset
			if c.Key == "group:public" {
				if len(c.Members) > 0 {
					header += ansiMuted + fmt.Sprintf("  (%d · Epoch %d)", len(c.Members), c.Epoch) + ansiReset
				}
			} else {
				header += ansiMuted + fmt.Sprintf("  (%s · %d · Epoch %d)", m.GroupTag, len(c.Members), c.Epoch) + ansiReset
			}
			right = append(right, header)
		} else {
			convID := c.ID
			nw := displayWidth(" " + headerName + " ")
			app.addBodyHit(0, sideW+4, sideW+4+nw-1, func(_ context.Context) {
				app.copyText(convID)
			})
			header := headerStyle + " " + headerName + " " + ansiReset
			if c.Online {
				header += ansiGreen + "  ● " + m.Online + ansiReset
			} else {
				header += ansiMuted + "  ○ " + m.DMNotReady + ansiReset
			}
			right = append(right, header)
		}

		// Row 1: Modern clickable sub-tabs with live counts
		driveCount := len(activeDriveFiles(app))
		voiceCount := 0
		if rm := activeVoiceRoom(app); rm != nil {
			voiceCount = len(rm.Participants)
		}
		var subLabels []string
		if mainW < 36 {
			if isZH(m) {
				subLabels = []string{m.SubTabMsg, m.SubTabDrive, m.SubTabVoice}
			} else {
				subLabels = []string{"Msg", "Disk", "Call"}
			}
		} else {
			subLabels = []string{
				"💬 " + m.SubTabMsg,
				fmt.Sprintf("📁 %s (%d)", m.SubTabDrive, driveCount),
				fmt.Sprintf("🎧 %s (%d)", m.SubTabVoice, voiceCount),
			}
		}
		var subBar strings.Builder
		subBar.WriteString(" ")
		col := sideW + 5
		for ti, lbl := range subLabels {
			tabIdx := ti
			tw := displayWidth(lbl) + 2
			if col+tw-1 > w {
				break
			}
			app.addBodyHit(1, col, col+tw-1, func(_ context.Context) {
				app.selectChatTab(tabIdx)
			})
			if ti == app.groupTab {
				prefix := " "
				if app.chatFocus == chatSubTabs {
					prefix = "▸"
				}
				subBar.WriteString(ansiAccentBg + prefix + lbl + " " + ansiReset)
			} else {
				subBar.WriteString(ansiMuted + " " + lbl + " " + ansiReset)
			}
			subBar.WriteString(" ")
			col += tw + 1
		}
		right = append(right, subBar.String())
		right = append(right, ansiMuted+strings.Repeat("─", mainW)+ansiReset)

		// Base hit-zone to focus content pane when clicking inside body
		for row := 3; row < h; row++ {
			app.addBodyHit(row, sideW+4, w, func(_ context.Context) {
				app.chatFocus = chatContent
			})
		}
		avail := max(1, h-3)
		contentLeftCol := sideW + 4

		switch app.groupTab {
		case 1:
			right = append(right, renderExplorerDrive(app, c, mainW, avail, contentLeftCol, m)...)
		case 2:
			right = append(right, renderHeyboxVoice(app, c, mainW, avail, contentLeftCol, m)...)
		default:
			right = append(right, renderWeChatMessages(app, c, mainW, avail, contentLeftCol, m)...)
		}
	}

	out := make([]string, h)
	for i := 0; i < h; i++ {
		rLine := ""
		if i < len(right) {
			rLine = right[i]
		}
		out[i] = side[i] + ansiMuted + " │ " + ansiReset + truncate(rLine, mainW)
	}
	return out
}

func renderWeChatSidebar(app *App, sideW, h int, m Messages) []string {
	sel := app.selectedIndex("chat")
	side := make([]string, 0, h)
	sideStyle := ansiBold
	if app.chatFocus == chatConversations {
		sideStyle = ansiAccentBg
	}
	newBtn := pickStr(m, "+新建", "+New")
	newBtnW := displayWidth(newBtn) + 2
	hdrMaxW := max(6, sideW-newBtnW)
	hdr := fmt.Sprintf(" %s (%d)", m.Conversations, len(app.convs))
	if sideW >= 24 {
		hdr = fmt.Sprintf(" 💬 %s (%d)", m.Conversations, len(app.convs))
	}
	app.addBodyHit(0, sideW-newBtnW+1, sideW, func(_ context.Context) {
		app.openCreateGroupView()
	})
	side = append(side, sideStyle+padRight(hdr, hdrMaxW)+ansiReset+ansiAccentBg+" "+newBtn+" "+ansiReset)
	if len(app.convs) == 0 {
		side = append(side, ansiMuted+padRight(" "+m.NoConversations, sideW)+ansiReset)
	} else if h >= 16 && app.width >= 72 && sideW >= 22 {
		// Modern WeChat-style 2-line conversation cards (avatar/dot, name, time, preview)
		slots := max(1, (h-1)/2)
		start := viewportStart(sel, slots, len(app.convs))
		for i := start; i < min(start+slots, len(app.convs)); i++ {
			c := app.convs[i]
			idx := i
			rowIdx := len(side)
			onClick := func(_ context.Context) {
				app.chatFocus = chatConversations
				if idx == app.selectedIndex("chat") && c.Kind == "group" {
					convCopy := c
					app.openGroupManageView(&convCopy)
					return
				}
				app.moveConversation(idx - app.selectedIndex("chat"))
			}
			app.addBodyHit(rowIdx, 1, sideW, onClick)
			app.addBodyHit(rowIdx+1, 1, sideW, onClick)

			dot, dotColor := "○", ansiMuted
			if c.Online {
				dot, dotColor = "●", ansiGreen
			}
			icon := "👤"
			if c.Key == "group:public" {
				icon = "★"
			} else if c.Kind == "group" {
				icon = "👥"
			}
			tsStr := ""
			preview := ""
			if len(c.Messages) > 0 {
				last := c.Messages[len(c.Messages)-1]
				tsStr = time.Unix(last.SentAt, 0).Format("15:04")
				who := last.Author()
				if who == app.imState.Self {
					who = m.SelfLabel
				} else if len(who) > 8 {
					who = who[:8]
				}
				txt := strings.ReplaceAll(strings.ReplaceAll(last.Text, "\n", " "), "\r", "")
				if last.Image != nil {
					tag := pickStr(m, "[图片]", "[Image]")
					if txt != "" {
						txt = tag + " " + txt
					} else if last.Image.FileName != "" {
						txt = tag + " " + last.Image.FileName
					} else {
						txt = tag
					}
				}
				if who != "" {
					preview = who + ": " + txt
				} else {
					preview = txt
				}
			} else if c.Kind == "group" {
				preview = pickStr(m, fmt.Sprintf("%d 位成员", len(c.Members)), fmt.Sprintf("%d members", len(c.Members)))
			} else if c.Online {
				preview = m.Online
			} else {
				preview = m.Offline
			}

			nameW := max(6, sideW-6-displayWidth(icon)-displayWidth(tsStr))
			namePart := padRight(c.Name, nameW)
			line1Plain := icon + " " + namePart
			if tsStr != "" {
				line1Plain += " " + tsStr
			}
			line2 := padRight("    "+preview, sideW)
			if i == sel {
				side = append(side, ansiSelBg+ansiAccent+"▌"+ansiReset+ansiSelBg+dot+" "+padRight(line1Plain, sideW-3)+ansiReset)
				side = append(side, ansiSelBg+ansiMuted+line2+ansiReset)
			} else {
				side = append(side, " "+dotColor+dot+ansiReset+" "+padRight(line1Plain, sideW-3))
				side = append(side, ansiMuted+line2+ansiReset)
			}
		}
	} else {
		// Compact 1-line rows for narrow/short terminals
		start := viewportStart(sel, h-1, len(app.convs))
		for i := start; i < min(start+h-1, len(app.convs)); i++ {
			c := app.convs[i]
			idx := i
			app.addBodyHit(len(side), 1, sideW, func(_ context.Context) {
				app.chatFocus = chatConversations
				if idx == app.selectedIndex("chat") && c.Kind == "group" {
					convCopy := c
					app.openGroupManageView(&convCopy)
					return
				}
				app.moveConversation(idx - app.selectedIndex("chat"))
			})
			dot, dotColor := "○", ansiMuted
			if c.Online {
				dot, dotColor = "●", ansiGreen
			}
			prefix := ""
			if c.Key == "group:public" {
				prefix = "★ "
			} else if c.Kind == "group" {
				prefix = "[" + m.GroupTag + "] "
			}
			label := padRight(prefix+c.Name, sideW-3)
			if i == sel {
				side = append(side, ansiSelBg+" "+dot+" "+label+ansiReset)
			} else {
				side = append(side, " "+dotColor+dot+ansiReset+" "+label)
			}
		}
	}
	for len(side) < h {
		side = append(side, strings.Repeat(" ", sideW))
	}
	return side
}

func wrapMessageContent(app *App, msg IMMessage, maxW, maxImgRows int, m Messages) []string {
	var lines []string
	if msg.Image != nil {
		label := fmt.Sprintf("🖼 %s (%dx%d)", msg.Image.FileName, msg.Image.Width, msg.Image.Height)
		if msg.Image.Width == 0 || msg.Image.Height == 0 {
			label = pickStr(m, "🖼 [图片]", "🖼 [Image]")
		}
		imgCols := max(10, min(maxW, 44))
		if thumb := app.cachedImageLines(msg.Image, imgCols, maxImgRows); len(thumb) > 0 {
			lines = append(lines, thumb...)
		} else {
			lines = append(lines, ansiMuted+pickStr(m, "[图片加载中…]", "[Loading image…]")+ansiReset)
		}
		lines = append(lines, ansiMuted+truncate(label, maxW)+ansiReset)
	}
	if strings.TrimSpace(msg.Text) != "" {
		lines = append(lines, wrapText(msg.Text, maxW)...)
	}
	if len(lines) == 0 {
		lines = append(lines, "")
	}
	return lines
}

func renderWeChatMessages(app *App, c *Conversation, mainW, avail, leftCol int, m Messages) []string {
	var msgLines []string
	var msgCopyText []string // parallel slice: message text to copy when row is clicked
	appendMsgLine := func(line, copyText string) {
		msgLines = append(msgLines, line)
		msgCopyText = append(msgCopyText, copyText)
	}
	if len(c.Messages) == 0 {
		appendMsgLine("", "")
		appendMsgLine(ansiMuted+centerText(m.NoMessages, mainW)+ansiReset, "")
	} else if mainW >= 36 {
		// Modern WeChat-style left/right chat bubbles (click bubble to copy text)
		prevDay := ""
		maxBubbleTextW := max(12, min(mainW-10, mainW*2/3))
		for _, msg := range c.Messages {
			d := formatDay(msg.SentAt, m)
			if d != prevDay {
				appendMsgLine(ansiMuted+centerText("── "+d+" ──", mainW)+ansiReset, "")
				prevDay = d
			}
			ts := time.Unix(msg.SentAt, 0).Format("15:04")
			out := msg.Author() == app.imState.Self
			who := msg.Author()
			if out {
				who = m.SelfLabel
			} else if len(who) > 12 {
				who = who[:12]
			}
			copyVal := msg.Text
			wrapped := wrapMessageContent(app, msg, maxBubbleTextW, 12, m)
			innerW := 2
			for _, wl := range wrapped {
				if dw := displayWidth(wl); dw > innerW {
					innerW = dw
				}
			}
			boxW := innerW + 4
			if out {
				hdr := ts + " " + who
				if msg.Deposited {
					hdr = m.Delivered + "  " + hdr
				}
				pad := max(0, mainW-displayWidth(hdr)-2)
				appendMsgLine(strings.Repeat(" ", pad)+ansiMuted+hdr+ansiReset, copyVal)
				boxPad := strings.Repeat(" ", max(0, mainW-boxW-2))
				appendMsgLine(boxPad+ansiGreen+"╭"+strings.Repeat("─", innerW+2)+"╮"+ansiReset, copyVal)
				for _, wl := range wrapped {
					appendMsgLine(boxPad+ansiGreen+"│ "+ansiReset+padRight(wl, innerW)+ansiGreen+" │"+ansiReset, copyVal)
				}
				appendMsgLine(boxPad+ansiGreen+"╰"+strings.Repeat("─", innerW+2)+"╯"+ansiReset, copyVal)
			} else {
				appendMsgLine("  "+ansiAccent+ansiBold+who+ansiReset+" "+ansiMuted+ts+ansiReset, copyVal)
				appendMsgLine("  "+ansiMuted+"╭"+strings.Repeat("─", innerW+2)+"╮"+ansiReset, copyVal)
				for _, wl := range wrapped {
					appendMsgLine("  "+ansiMuted+"│ "+ansiReset+padRight(wl, innerW)+ansiMuted+" │"+ansiReset, copyVal)
				}
				appendMsgLine("  "+ansiMuted+"╰"+strings.Repeat("─", innerW+2)+"╯"+ansiReset, copyVal)
			}
		}
	} else {
		// Compact messages for narrow panes
		prevDay := ""
		for _, msg := range c.Messages {
			d := formatDay(msg.SentAt, m)
			if d != prevDay {
				appendMsgLine(ansiMuted+"  ── "+d+" ──"+ansiReset, "")
				prevDay = d
			}
			ts := time.Unix(msg.SentAt, 0).Format("15:04")
			out := msg.Author() == app.imState.Self
			who := msg.Author()
			if out {
				who = m.SelfLabel
			} else if len(who) > 12 {
				who = who[:12]
			}
			hdrColor := ansiGreen
			if out {
				hdrColor = ansiAccent
			}
			suffix := ""
			if out && msg.Deposited {
				suffix = " " + ansiMuted + m.Delivered + ansiReset
			}
			copyVal := msg.Text
			appendMsgLine(fmt.Sprintf("  %s%s%s %s%s%s%s", hdrColor+ansiBold, who, ansiReset, ansiMuted, ts, ansiReset, suffix), copyVal)
			for _, wl := range wrapMessageContent(app, msg, max(8, mainW-4), 8, m) {
				appendMsgLine("    "+wl, copyVal)
			}
		}
	}

	composeH := 0
	if avail >= 6 && mainW >= 24 {
		composeH = 3
	} else if avail >= 3 {
		composeH = 1
	}
	msgAvail := max(1, avail-composeH)
	app.msgScroll = min(app.msgScroll, max(0, len(msgLines)-msgAvail))
	end := len(msgLines) - app.msgScroll
	start := max(0, end-msgAvail)
	visible := append([]string(nil), msgLines[start:end]...)
	for i := 0; i < len(visible); i++ {
		if txt := msgCopyText[start+i]; txt != "" {
			tCopy := txt
			app.addBodyHit(3+i, leftCol, leftCol+mainW-1, func(_ context.Context) {
				app.copyText(tCopy)
			})
		}
	}
	if composeH == 0 {
		return visible
	}
	for len(visible) < msgAvail {
		visible = append(visible, "")
	}

	rawInput := string(app.input)
	draft := rawInput
	isSlash := strings.HasPrefix(rawInput, "/")
	focused := app.chatFocus == chatCompose || isSlash
	var placeholder string
	if c.Kind == "group" {
		placeholder = pickStr(m, "给 "+truncate(c.Name, 14)+" 发消息… (Enter 发送, Ctrl+V 粘贴图片)", "Message "+truncate(c.Name, 14)+"… (Enter send, Ctrl+V paste image)")
	} else if c.Online {
		placeholder = pickStr(m, "发送给 "+truncate(c.Name, 14)+"… (Enter 发送)", "Message "+truncate(c.Name, 14)+"… (Enter to send)")
	} else {
		placeholder = pickStr(m, "对方离线，暂不可发私聊", "Peer offline — DM unavailable")
	}

	sendLabel := pickStr(m, "[发送]", "[Send]")
	sendW := displayWidth(sendLabel)
	canSend := strings.TrimSpace(draft) != "" && (c.Kind == "group" || c.Online)
	sendStyle := ansiMuted
	if canSend {
		sendStyle = ansiAccentBg
	}

	formatInputCell := func(cellW int) string {
		if cellW <= 0 {
			return ""
		}
		if draft == "" {
			if focused && cellW >= 2 {
				ph := truncate(placeholder, max(1, cellW-2))
				return ansiAccent + "▌ " + ansiReset + ansiMuted + padRight(ph, max(0, cellW-2)) + ansiReset
			}
			return ansiMuted + padRight(placeholder, cellW) + ansiReset
		}
		if focused {
			cur := min(max(0, app.cursor), len(app.input))
			beforeRunes := app.input[:cur]
			for displayWidth(string(beforeRunes))+1 > cellW && len(beforeRunes) > 0 {
				beforeRunes = beforeRunes[1:]
			}
			before := string(beforeRunes)
			rem := max(0, cellW-displayWidth(before)-1)
			after := ""
			if rem > 0 {
				after = truncate(string(app.input[cur:]), rem)
			}
			pad := max(0, cellW-displayWidth(before)-1-displayWidth(after))
			return before + ansiAccent + "▌" + ansiReset + after + strings.Repeat(" ", pad)
		}
		return padRight(draft, cellW)
	}

	focusCompose := func(_ context.Context) {
		app.chatFocus = chatCompose
	}
	clickSend := func(ctx context.Context) {
		app.chatFocus = chatCompose
		if strings.HasPrefix(string(app.input), "/") {
			return
		}
		line := strings.TrimSpace(string(app.input))
		if line == "" {
			return
		}
		app.input = nil
		app.cursor = 0
		app.cmdSel = 0
		app.sendChatText(ctx, line)
	}

	composeRow := 3 + len(visible)
	if composeH == 3 {
		borderColor := ansiMuted
		if focused {
			borderColor = ansiAccent
		}
		title := pickStr(m, "聊天输入", "Compose")
		topPrefix := "╭─ " + title + " "
		fill := max(0, mainW-displayWidth(topPrefix)-1)
		topLine := borderColor + topPrefix + strings.Repeat("─", fill) + "╮" + ansiReset

		innerW := max(1, mainW-4)
		inputAvail := max(1, innerW-sendW-1)
		inputCell := formatInputCell(inputAvail)
		midLine := borderColor + "│ " + ansiReset + inputCell + " " + sendStyle + sendLabel + ansiReset + borderColor + " │" + ansiReset
		botLine := borderColor + "╰" + strings.Repeat("─", max(0, mainW-2)) + "╯" + ansiReset

		app.addBodyHit(composeRow, leftCol, leftCol+mainW-1, focusCompose)
		app.addBodyHit(composeRow+1, leftCol, leftCol+mainW-1, focusCompose)
		app.addBodyHit(composeRow+2, leftCol, leftCol+mainW-1, focusCompose)
		sendX1 := leftCol + 2 + inputAvail + 1
		sendX2 := sendX1 + sendW - 1
		app.addBodyHit(composeRow+1, sendX1, sendX2, clickSend)

		visible = append(visible, topLine, midLine, botLine)
	} else {
		inputAvail := max(1, mainW-sendW-3)
		inputCell := formatInputCell(inputAvail)
		barLine := ansiBarBg + " " + inputCell + " " + sendStyle + sendLabel + ansiReset + ansiBarBg + " " + ansiReset
		app.addBodyHit(composeRow, leftCol, leftCol+mainW-1, focusCompose)
		sendX1 := leftCol + 1 + inputAvail + 1
		sendX2 := sendX1 + sendW - 1
		app.addBodyHit(composeRow, sendX1, sendX2, clickSend)
		visible = append(visible, barLine)
	}
	return visible
}

func renderExplorerDrive(app *App, c *Conversation, mainW, avail, leftCol int, m Messages) []string {
	files := activeDriveFiles(app)
	lines := make([]string, 0, avail)

	// Breadcrumb address bar (row 3 in body)
	rootLabel := pickStr(m, "此群网盘", "Group Drive")
	allLabel := pickStr(m, "全部文件", "All Files")
	crumb := fmt.Sprintf(" 📁 %s › %s › %s", rootLabel, c.Name, allLabel)
	lines = append(lines, ansiBarBg+padRight(crumb, mainW)+ansiReset)

	// Clickable File Explorer toolbar (row 4 in body)
	sortLbl := driveSortLabel(app.driveSort, m)
	type tbBtn struct {
		label string
		actID string
	}
	btns := []tbBtn{
		{pickStr(m, "⬆ 上传", "⬆ Upload"), "group.upload"},
		{pickStr(m, "⬇ 下载", "⬇ Download"), "group.download"},
		{pickStr(m, "✕ 删除", "✕ Delete"), "group.delete"},
		{pickStr(m, "⟳ 刷新", "⟳ Refresh"), "group.refresh"},
		{pickStr(m, "⇅ 排序:"+sortLbl, "⇅ Sort:"+sortLbl), "group.sort"},
	}
	var tb strings.Builder
	tb.WriteString(" ")
	col := leftCol + 1
	tbBodyRow := 3 + len(lines)
	for _, b := range btns {
		bw := displayWidth(b.label) + 2
		if col+bw-1 > leftCol+mainW {
			break
		}
		if act, ok := findChatAction(app, b.actID); ok {
			if len(files) == 0 && (b.actID == "group.download" || b.actID == "group.delete") {
				tb.WriteString(ansiMuted + " " + b.label + " " + ansiReset + " ")
				col += bw + 1
				continue
			}
			actCopy := act
			app.addBodyHit(tbBodyRow, col, col+bw-1, func(ctx context.Context) {
				app.chatFocus = chatContent
				app.triggerAction(ctx, actCopy)
			})
		}
		tb.WriteString(ansiKeyBadge + " " + b.label + " " + ansiReset + " ")
		col += bw + 1
	}
	lines = append(lines, tb.String())

	// Column headers
	nameW := max(14, mainW-28)
	sizeW := 9
	chkW := 6
	idW := max(8, mainW-nameW-sizeW-chkW-8)
	nameHdr := m.ColName
	sizeHdr := m.ColSize
	if app.driveSort == 0 {
		nameHdr += " ▲"
	} else if app.driveSort == 1 {
		sizeHdr += " ▼"
	}
	lines = append(lines, ansiBold+fmt.Sprintf("  %s  %s  %s  %s",
		padRight(nameHdr, nameW), padRight(sizeHdr, sizeW), padRight(m.ColChunks, chkW), m.ColID)+ansiReset)

	// Reserve 1 bottom row for File Explorer status bar
	listH := max(1, avail-len(lines)-1)
	if len(files) == 0 {
		lines = append(lines, "")
		lines = append(lines, ansiMuted+centerText("📂 "+m.DriveEmpty, mainW)+ansiReset)
		if act, ok := findChatAction(app, "group.upload"); ok && listH >= 4 {
			cta := pickStr(m, "[ 上传第一个文件 ]", "[ Upload First File ]")
			ctaW := displayWidth(cta)
			ctaPad := max(0, (mainW-ctaW)/2)
			actCopy := act
			app.addBodyHit(3+len(lines), leftCol+ctaPad, leftCol+ctaPad+ctaW-1, func(ctx context.Context) {
				app.chatFocus = chatContent
				app.triggerAction(ctx, actCopy)
			})
			lines = append(lines, strings.Repeat(" ", ctaPad)+ansiAccent+cta+ansiReset)
		}
	} else {
		app.driveSel = moveIndex(app.driveSel, 0, len(files))
		start := viewportStart(app.driveSel, listH, len(files))
		for i := start; i < min(start+listH, len(files)); i++ {
			f := files[i]
			idx := i
			app.addBodyHit(3+len(lines), leftCol, leftCol+mainW, func(_ context.Context) {
				app.chatFocus = chatContent
				app.driveSel = idx
			})
			icon := driveFileIcon(f.Name)
			nameCell := padRight(icon+" "+f.Name, nameW)
			row := fmt.Sprintf("%s  %s  %s  %s",
				nameCell, padRight(formatBytes(f.Size), sizeW), padRight(strconv.Itoa(len(f.ChunkHashes)), chkW), truncate(f.FileID, idW))
			if i == app.driveSel {
				lines = append(lines, ansiSelBg+"▸ "+padRight(row, mainW-2)+ansiReset)
			} else {
				lines = append(lines, "  "+row)
			}
		}
	}

	for len(lines) < avail-1 {
		lines = append(lines, "")
	}
	var totalBytes int64
	for _, f := range files {
		totalBytes += f.Size
	}
	status := pickStr(m,
		fmt.Sprintf(" 共 %d 项 · 总计 %s", len(files), formatBytes(totalBytes)),
		fmt.Sprintf(" %d items · Total %s", len(files), formatBytes(totalBytes)))
	if len(files) > 0 && app.driveSel >= 0 && app.driveSel < len(files) {
		selFile := files[app.driveSel]
		// Three distinct states: catalog-only (known but not held here), saved
		// locally, and confirmed replicas on other peers. Never fold them into
		// one label: a catalog entry without LocalSaved has no local chunks, and
		// ConfirmedPeers only counts holders that acknowledged receipt.
		zhTag := "仅目录可见"
		enTag := "catalog only"
		if selFile.LocalSaved {
			zhTag = "本机已保存"
			enTag = "saved locally"
		}
		zhRemote := "远端未确认"
		enRemote := "unconfirmed"
		if n := len(selFile.ConfirmedPeers); n > 0 {
			zhRemote = fmt.Sprintf("远端已确认 %d", n)
			enRemote = fmt.Sprintf("remote x%d", n)
		}
		localTag := pickStr(m, zhTag, enTag)
		remoteTag := pickStr(m, zhRemote, enRemote)
		status += "  │  " + pickStr(m,
			fmt.Sprintf("已选: %s (%s · %d 块 · %s · %s)", truncate(selFile.Name, 18), formatBytes(selFile.Size), len(selFile.ChunkHashes), localTag, remoteTag),
			fmt.Sprintf("Selected: %s (%s · %d chunks · %s · %s)", truncate(selFile.Name, 18), formatBytes(selFile.Size), len(selFile.ChunkHashes), localTag, remoteTag))
	}
	if avail >= 5 {
		lines = append(lines, ansiBarBg+padRight(status, mainW)+ansiReset)
	}
	return lines
}

func renderHeyboxVoice(app *App, c *Conversation, mainW, avail, leftCol int, m Messages) []string {
	rm := activeVoiceRoom(app)
	joined, selfMuted, selfID := selfInVoice(app, rm)
	lines := make([]string, 0, avail)

	// Heybox Voice channel header banner
	chLeft := pickStr(m, fmt.Sprintf(" 🎧 语音频道 · #%s", c.Name), fmt.Sprintf(" 🎧 Voice Channel · #%s", c.Name))
	chRight := pickStr(m, "● 低延迟 ≤120ms · E2EE ", "● Low-latency ≤120ms · E2EE ")
	gap := max(1, mainW-displayWidth(chLeft)-displayWidth(chRight))
	banner := chLeft
	if displayWidth(chLeft)+displayWidth(chRight)+1 <= mainW {
		banner = chLeft + strings.Repeat(" ", gap) + chRight
	}
	lines = append(lines, ansiBarBg+ansiBold+padRight(banner, mainW)+ansiReset)

	// Room card header
	if rm == nil || len(rm.Participants) == 0 {
		lines = append(lines, "")
		lines = append(lines, "  "+ansiMuted+pickStr(m, "🔊 语音大厅 · 空闲，点击下方加入上麦", "🔊 Voice Lobby · Idle — join below to speak")+ansiReset)
		lines = append(lines, ansiMuted+"  "+m.VoiceEmpty+ansiReset)
	} else {
		lines = append(lines, "  "+ansiGreen+ansiBold+fmt.Sprintf("🔊 %s  ·  %s: %d  ·  seq #%d",
			pickStr(m, "语音大厅", "Voice Lobby"), m.VoiceParticipants, len(rm.Participants), rm.LatestSeq)+ansiReset)
		lines = append(lines, ansiMuted+"  "+strings.Repeat("─", max(8, mainW-4))+ansiReset)

		listH := max(1, avail-len(lines)-2)
		app.voiceSel = moveIndex(app.voiceSel, 0, len(rm.Participants))
		start := viewportStart(app.voiceSel, listH, len(rm.Participants))
		for i := start; i < min(start+listH, len(rm.Participants)); i++ {
			p := rm.Participants[i]
			idx := i
			app.addBodyHit(3+len(lines), leftCol, leftCol+mainW, func(_ context.Context) {
				app.chatFocus = chatContent
				app.voiceSel = idx
			})
			name := p.Alias
			if name == "" {
				name = truncate(p.SignPub, 16)
			}
			if p.SignPub == selfID && selfID != "" {
				name += " (" + m.SelfLabel + ")"
			}
			dot := ansiGreen + "●" + ansiReset
			mic := "🎙"
			badge := ansiGreen + pickStr(m, "● 语音中", "● Live") + ansiReset
			if p.Muted || p.ServerMuted {
				dot = ansiRed + "○" + ansiReset
				mic = "🔇"
				if p.ServerMuted {
					badge = ansiRed + pickStr(m, "[被闭麦]", "[Server Muted]") + ansiReset
				} else {
					badge = ansiYellow + pickStr(m, "[已闭麦]", "[Muted]") + ansiReset
				}
			}
			roleTag := ansiMuted + "[" + p.Role + "]" + ansiReset
			row := fmt.Sprintf("%s %s %s  %s  %s", dot, mic, padRight(name, max(10, mainW-34)), roleTag, badge)
			if i == app.voiceSel {
				padded := padRight(row, mainW-2)
				styled := strings.ReplaceAll(padded, ansiReset, ansiReset+ansiSelBg)
				lines = append(lines, ansiSelBg+"▸ "+styled+ansiReset)
			} else {
				lines = append(lines, "  "+row)
			}
		}
	}

	for len(lines) < avail-1 {
		lines = append(lines, "")
	}

	// Bottom Heybox Voice Control Dock
	if avail >= 4 {
		dockRow := 3 + len(lines)
		var dock strings.Builder
		col := leftCol + 1
		addDockBtn := func(label, style, actID string) {
			bw := displayWidth(label) + 2
			if col+bw-1 > leftCol+mainW {
				return
			}
			if act, ok := findChatAction(app, actID); ok {
				actCopy := act
				app.addBodyHit(dockRow, col, col+bw-1, func(ctx context.Context) {
					app.chatFocus = chatContent
					app.triggerAction(ctx, actCopy)
				})
			}
			dock.WriteString(style + " " + label + " " + ansiReset + "  ")
			col += bw + 2
		}
		dock.WriteString(" ")
		if !joined {
			addDockBtn(pickStr(m, "加入语音频道", "Join Voice Channel"), ansiAccentBg, "group.voice")
		} else {
			stateText := pickStr(m, "● 已连接语音 · "+truncate(c.Name, 14), "● Voice Connected · "+truncate(c.Name, 14))
			dock.WriteString(ansiGreen + ansiBold + stateText + ansiReset + "   ")
			col += displayWidth(stateText) + 3
			muteLbl := pickStr(m, "闭麦", "Mute")
			muteStyle := ansiKeyBadge
			if selfMuted {
				muteLbl = pickStr(m, "开麦", "Unmute")
				muteStyle = ansiAccentBg
			}
			addDockBtn(muteLbl, muteStyle, "group.voice.mute")
			addDockBtn(pickStr(m, "离开频道", "Leave"), ansiRed+ansiBold, "group.voice.leave")
		}
		padded := padRight(dock.String(), mainW)
		styled := strings.ReplaceAll(padded, ansiReset, ansiReset+ansiBarBg)
		lines = append(lines, ansiBarBg+styled+ansiReset)
	}
	return lines
}

func centerText(s string, w int) string {
	dw := displayWidth(s)
	if dw >= w {
		return truncate(s, w)
	}
	left := (w - dw) / 2
	return strings.Repeat(" ", left) + s
}

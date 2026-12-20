package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RegisterBuiltinModules wires all official Salp components into reg.
// External or future feature packages can call reg.Register(customMod) with the same API.
func RegisterBuiltinModules(reg *Registry) {
	reg.Register(&networkModule{})
	reg.Register(&chatModule{})
	reg.Register(&ledgerModule{})
	reg.Register(&pluginsModule{})
	reg.Register(&opsModule{})
	reg.Register(&accountModule{})
}

// 2. Unified Group Module (Messages + Group Drive + Group Voice)
type chatModule struct{}

func (*chatModule) ID() string              { return "chat" }
func (*chatModule) Title(m Messages) string { return m.TabChat }
func (*chatModule) SlashName() string       { return "/chat" }
func (*chatModule) Refresh(ctx context.Context, app *App) {
	app.refreshIM(ctx)
	if files, err := app.client.DriveFiles(ctx); err == nil {
		app.driveFiles = files
	}
	if rooms, err := app.client.VoiceRooms(ctx); err == nil {
		app.voiceRooms = rooms
	}
}
func (*chatModule) ItemCount(app *App) int { return len(app.convs) }
func (*chatModule) Actions(app *App) []Action {
	return []Action{
		{
			ID: "chat.newgroup", Key: 'n',
			Label: func(m Messages) string { return m.ActNewGroup },
			Desc:  func(m Messages) string { return m.CmdDescNewGroup },
			Slash: "/newgroup", Usage: "/newgroup <name>",
			Fields: []FormField{
				{Key: "name", Label: func(m Messages) string { return m.FieldGroupName }, Placeholder: func(m Messages) string { return "Core Team" }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				id, err := app.client.CreateGroup(ctx, v["name"])
				if err != nil {
					return err
				}
				app.refreshIM(ctx)
				for i, c := range app.convs {
					if c.Key == "group:"+id {
						app.selIdx["chat"] = i
						break
					}
				}
				app.setToast(fmt.Sprintf(app.lang.Catalog().GroupCreatedFmt, v["name"]), false)
				return nil
			},
		},
		{
			ID: "group.upload", Key: 'u',
			Label: func(m Messages) string { return m.ActUpload },
			Desc:  func(m Messages) string { return m.CmdDescUpload },
			Slash: "/upload", Usage: "/upload <local_path>",
			Fields: []FormField{
				{Key: "path", Label: func(m Messages) string { return m.FieldFilePath }, Placeholder: func(m Messages) string { return `C:\path\to\file.txt` }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				p := strings.Trim(v["path"], `"'`)
				gid := "public"
				if c := app.activeConv(); c != nil && c.ID != "" {
					gid = c.ID
				}
				rec, err := app.client.DriveUpload(ctx, gid, p)
				if err != nil {
					return err
				}
				app.selectChatTab(1)
				app.Refresh(ctx)
				app.setToast(fmt.Sprintf(app.lang.Catalog().UploadedFmt, rec.Name, formatBytes(rec.Size)), false)
				return nil
			},
		},
		{
			ID: "group.voice", Key: 'v',
			Label: func(m Messages) string { return m.ActVoiceJoin },
			Desc:  func(m Messages) string { return m.CmdDescVJoin },
			Slash: "/vjoin", Usage: "/vjoin [alias]",
			Fields: []FormField{
				{Key: "alias", Label: func(m Messages) string { return m.FieldAlias }, Placeholder: func(m Messages) string { return "me" }},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				gid := "public"
				if c := app.activeConv(); c != nil && c.ID != "" {
					gid = c.ID
				}
				if err := app.client.VoiceJoin(ctx, gid, app.status.PeerID, v["alias"]); err != nil {
					return err
				}
				app.selectChatTab(2)
				app.Refresh(ctx)
				app.setToast(fmt.Sprintf(app.lang.Catalog().VoiceJoinedFmt, gid), false)
				return nil
			},
		},
		{
			ID: "chat.sync", Key: 's',
			Label: func(m Messages) string { return m.ActSync },
			Desc:  func(m Messages) string { return m.CmdDescSync },
			Slash: "/sync", Usage: "/sync",
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				n, err := app.client.SyncOffline(ctx)
				if err != nil {
					return err
				}
				app.refreshIM(ctx)
				app.setToast(fmt.Sprintf(app.lang.Catalog().SyncedFmt, n), false)
				return nil
			},
		},
		{
			ID: "chat.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyLastMsg },
			Desc:  func(m Messages) string { return m.ActCopyLastMsg },
			Slash: "/copy", Usage: "/copy",
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				c := app.activeConv()
				if c != nil && len(c.Messages) > 0 {
					app.copyText(c.Messages[len(c.Messages)-1].Text)
					return nil
				}
				app.copyText("")
				return nil
			},
		},
		{
			ID: "chat.copyid", Key: 'i',
			Label: func(m Messages) string { return m.ActCopyID },
			Desc:  func(m Messages) string { return m.ActCopyID },
			Slash: "/copyid", Usage: "/copyid",
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				if c := app.activeConv(); c != nil && c.ID != "" {
					app.copyText(c.ID)
					return nil
				}
				id := app.status.PeerID
				if id == "" {
					id = app.imState.Self
				}
				app.copyText(id)
				return nil
			},
		},
	}
}

func (*chatModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	sideW := app.chatSidebarWidth()
	mainW := w - sideW - 3
	if mainW < 18 {
		mainW = 18
	}

	sel := app.selectedIndex("chat")
	side := make([]string, 0, h)
	sideStyle := ansiBold
	if app.chatFocus == chatConversations {
		sideStyle = ansiAccentBg
	}
	side = append(side, sideStyle+padRight(" "+m.Conversations, sideW)+ansiReset)
	if len(app.convs) == 0 {
		side = append(side, ansiMuted+padRight(" "+m.NoConversations, sideW)+ansiReset)
	} else {
		start := viewportStart(sel, h-1, len(app.convs))
		for i := start; i < min(start+h-1, len(app.convs)); i++ {
			c := app.convs[i]
			idx := i
			app.addBodyHit(len(side), 1, sideW, func(_ context.Context) {
				app.chatFocus = chatConversations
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

	var right []string
	c := app.activeConv()
	if c == nil {
		right = append(right, "", ansiMuted+"  "+m.NoConversations+ansiReset)
	} else {
		headerStyle := ansiBold
		if app.chatFocus == chatContent {
			headerStyle = ansiAccentBg
		}
		header := headerStyle + " " + truncate(c.Name, mainW/2) + " " + ansiReset
		if c.Key == "group:public" {
			if len(c.Members) > 0 {
				header += ansiMuted + fmt.Sprintf("  (%d · Epoch %d)", len(c.Members), c.Epoch) + ansiReset
			}
		} else if c.Kind == "group" {
			header += ansiMuted + fmt.Sprintf("  (%s · %d · Epoch %d)", m.GroupTag, len(c.Members), c.Epoch) + ansiReset
		} else if c.Online {
			header += ansiMuted + "  (" + m.Online + ")" + ansiReset
		} else {
			header += ansiMuted + "  (" + m.DMNotReady + ")" + ansiReset
		}
		right = append(right, header)

		// Sub-tabs: [消息] [网盘] [语音] (clickable or [ / ])
		subLabels := []string{m.SubTabMsg, m.SubTabDrive, m.SubTabVoice}
		if mainW < 31 && !isZH(m) {
			subLabels = []string{"Msg", "Disk", "Call"}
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
				subBar.WriteString(ansiSelBg + " " + lbl + " " + ansiReset)
			} else {
				subBar.WriteString(ansiMuted + "[" + lbl + "]" + ansiReset)
			}
			subBar.WriteString(" ")
			col += tw + 1
		}
		right = append(right, subBar.String())
		right = append(right, ansiMuted+strings.Repeat("─", mainW)+ansiReset)

		for row := 3; row < h; row++ {
			app.addBodyHit(row, sideW+4, w, func(_ context.Context) {
				app.chatFocus = chatContent
			})
		}
		avail := h - 3
		if avail < 1 {
			avail = 1
		}

		switch app.groupTab {
		case 1: // Group Drive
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
			if len(files) == 0 {
				right = append(right, "", ansiMuted+"  "+m.DriveEmpty+ansiReset)
			} else {
				right = append(right, ansiBold+fmt.Sprintf("  %s  %s  %s  %s",
					padRight(m.ColName, 22), padRight(m.ColSize, 10), padRight(m.ColChunks, 6), m.ColID)+ansiReset)
				for _, f := range files {
					right = append(right, fmt.Sprintf("  %s  %s  %s  %s",
						padRight(f.Name, 22), padRight(formatBytes(f.Size), 10), padRight(strconv.Itoa(len(f.ChunkHashes)), 6), truncate(f.FileID, 16)))
				}
			}
		case 2: // Group Voice
			var rooms []VoiceRoom
			for _, rm := range app.voiceRooms {
				if rm.GroupID == c.ID {
					rooms = append(rooms, rm)
				}
			}
			if len(rooms) == 0 {
				right = append(right, "", ansiMuted+"  "+m.VoiceEmpty+ansiReset)
			} else {
				for _, rm := range rooms {
					right = append(right, "  "+ansiGreen+fmt.Sprintf("● %s  (%s: %d, seq=%d)", rm.GroupID, m.VoiceParticipants, len(rm.Participants), rm.LatestSeq)+ansiReset)
					for _, p := range rm.Participants {
						name := p.Alias
						if name == "" {
							name = p.SignPub
						}
						mute := ""
						if p.Muted {
							mute = " [muted]"
						}
						right = append(right, ansiMuted+fmt.Sprintf("      - %s (%s)%s", name, p.Role, mute)+ansiReset)
					}
				}
			}
		default: // Messages
			var msgLines []string
			if len(c.Messages) == 0 {
				msgLines = append(msgLines, "", ansiMuted+"  "+m.NoMessages+ansiReset)
			} else {
				prevDay := ""
				for _, msg := range c.Messages {
					d := formatDay(msg.SentAt, m)
					if d != prevDay {
						msgLines = append(msgLines, ansiMuted+"  ── "+d+" ──"+ansiReset)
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
					msgLines = append(msgLines, fmt.Sprintf("  %s%s%s %s%s%s%s", hdrColor+ansiBold, who, ansiReset, ansiMuted, ts, ansiReset, suffix))
					for _, wl := range wrapText(msg.Text, mainW-4) {
						msgLines = append(msgLines, "    "+wl)
					}
				}
			}
			app.msgScroll = min(app.msgScroll, max(0, len(msgLines)-avail))
			end := len(msgLines) - app.msgScroll
			start := end - avail
			if start < 0 {
				start = 0
			}
			right = append(right, msgLines[start:end]...)
		}
		if app.groupTab != 0 {
			app.msgScroll = min(app.msgScroll, max(0, len(right)-3-avail))
			right = append(right[:3], right[3+app.msgScroll:]...)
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

// 1. Network Home Module (unified node/network details + direct onboarding & join entry)
type networkModule struct{}

func (*networkModule) ID() string              { return "network" }
func (*networkModule) Title(m Messages) string { return m.TabNetwork }
func (*networkModule) SlashName() string       { return "/net" }
func (*networkModule) Refresh(ctx context.Context, app *App) {
	if st, err := app.client.Status(ctx); err == nil {
		app.status = st
		app.connected = true
	} else {
		app.connected = false
	}
}

func (nm *networkModule) menuActions(app *App) []Action {
	netRun := func(endpoint string, build func(map[string]string) map[string]string, okLabel string) func(context.Context, *App, map[string]string) error {
		return func(ctx context.Context, app *App, v map[string]string) error {
			res, err := app.client.NetworkPost(ctx, endpoint, build(v))
			if err != nil {
				return err
			}
			if s, ok := res["device_code"].(string); ok && s != "" {
				app.lastOutput = s
			} else if s, ok := res["invite_code"].(string); ok && s != "" {
				app.lastOutput = s
			} else {
				app.lastOutput = fmt.Sprintf("%v", res)
			}
			app.Refresh(ctx)
			app.setToast(okLabel, false)
			return nil
		}
	}
	actJoin := Action{
		ID: "net.join", Key: 'j',
		Label: func(m Messages) string { return m.ActNetJoin },
		Desc:  func(m Messages) string { return m.ActNetJoin },
		Slash: "/join", Usage: "/join <invite>",
		Fields: []FormField{
			{Key: "invite", Label: func(m Messages) string { return m.FieldInvite }, Placeholder: func(m Messages) string { return "SALP-PRIVATE1:..." }, Required: true},
		},
		Run: netRun("/api/join", func(v map[string]string) map[string]string {
			return map[string]string{"invite": v["invite"]}
		}, "Joined private network"),
	}
	actCreate := Action{
		ID: "net.create", Key: 'c',
		Label: func(m Messages) string { return m.ActNetCreate },
		Desc:  func(m Messages) string { return m.ActNetCreate },
		Fields: []FormField{
			{Key: "network_name", Label: func(m Messages) string { return m.FieldNetName }, Placeholder: func(m Messages) string { return "my-mesh" }, Required: true},
		},
		Run: netRun("/api/network/create", func(v map[string]string) map[string]string {
			return map[string]string{"network_name": v["network_name"]}
		}, "Private network created"),
	}
	actDevice := Action{
		ID: "net.device", Key: 'd',
		Label: func(m Messages) string { return m.ActNetDevice },
		Desc:  func(m Messages) string { return m.ActNetDevice },
		Run:   netRun("/api/network/device", func(map[string]string) map[string]string { return map[string]string{} }, "Device code generated"),
	}
	actInvite := Action{
		ID: "net.invite", Key: 'i',
		Label: func(m Messages) string { return m.ActNetInvite },
		Desc:  func(m Messages) string { return m.ActNetInvite },
		Fields: []FormField{
			{Key: "device_code", Label: func(m Messages) string { return m.FieldDeviceCode }, Placeholder: func(m Messages) string { return "device_code" }, Required: true},
		},
		Run: netRun("/api/invite/create", func(v map[string]string) map[string]string {
			return map[string]string{"device_code": v["device_code"]}
		}, "Invite generated"),
	}
	actProbe := Action{
		ID: "net.probe", Key: 'p',
		Label: func(m Messages) string { return m.ActNetProbe },
		Desc:  func(m Messages) string { return m.ActNetProbe },
		Run:   netRun("/api/network/probe", func(map[string]string) map[string]string { return map[string]string{} }, "Probe completed"),
	}
	if app != nil && app.status.Joined {
		return []Action{actInvite, actJoin, actProbe, actDevice}
	}
	return []Action{actJoin, actCreate, actDevice, actProbe}
}

func (nm *networkModule) ItemCount(app *App) int { return len(nm.menuActions(app)) }

func (nm *networkModule) Actions(app *App) []Action {
	acts := nm.menuActions(app)
	acts = append(acts,
		Action{
			ID: "net.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyOutput },
			Desc:  func(m Messages) string { return m.ActCopyOutput },
			Slash: "/copy", Usage: "/copy",
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				if app.lastOutput != "" {
					app.copyText(app.lastOutput)
				} else if app.status.PeerID != "" {
					app.copyText(app.status.PeerID)
				} else {
					app.copyText(app.imState.Self)
				}
				return nil
			},
		},
		Action{
			ID: "net.refresh", Key: 'r',
			Label: func(m Messages) string { return m.ActRefresh },
			Desc:  func(m Messages) string { return m.CmdDescRefresh },
			Slash: "/refresh", Usage: "/refresh",
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				app.Refresh(ctx)
				app.setToast(app.lang.Catalog().Refreshed, false)
				return nil
			},
		},
	)
	return acts
}

func (nm *networkModule) Render(app *App, w, _ int) []string {
	m := app.lang.Catalog()
	peer := app.status.PeerID
	if peer == "" {
		peer = app.imState.Self
	}
	var privNames []string
	for _, c := range app.convs {
		if c.Kind == "group" && c.ID != "public" {
			privNames = append(privNames, c.Name)
		}
	}
	netState := ansiMuted + fmt.Sprintf(m.PrivateGroupsFmt, 0) + ansiReset
	if len(privNames) > 0 {
		netState = ansiGreen + fmt.Sprintf(m.PrivateGroupsFmt, len(privNames)) + " (" + truncate(strings.Join(privNames, ", "), w-32) + ")" + ansiReset
	}
	fab := m.NotReady
	if app.status.FabricReady {
		fab = ansiGreen + m.Ready + ansiReset
	}
	connBadge := ansiRed + "○ " + m.Offline + ansiReset
	pubState := ansiRed + "○ " + m.Offline + ansiReset
	if app.connected {
		connBadge = ansiGreen + "● " + m.Online + ansiReset
		if app.status.FabricReady || app.status.PublicNetwork {
			pubState = ansiGreen + "● " + m.PublicNetAuto + ansiReset
		} else {
			pubState = ansiYellow + "○ " + m.NotReady + ansiReset
		}
	}
	lines := []string{
		"",
		ansiBold + "  " + m.NodeStatus + ansiReset + "  " + connBadge,
		"  " + padRight(m.PeerIDLabel, 14) + ansiAccent + truncate(peer, w-18) + ansiReset,
		"  " + padRight(m.PublicNetLabel, 14) + pubState,
		"  " + padRight(m.NetworkLabel, 14) + netState,
		"  " + padRight(m.FabricLabel, 14) + fab,
		"  " + padRight("API", 14) + ansiMuted + app.client.BaseURL() + ansiReset,
	}
	if summary := formatNetgradeSummary(app.netgrade, app.lang); summary != "" {
		lines = append(lines, "  "+padRight(m.NetgradeLabel, 14)+ansiAccent+truncate(summary, w-18)+ansiReset)
	}
	if summary := formatTrafficSummary(app.traffic, app.lang); summary != "" {
		lines = append(lines, "  "+padRight(m.TrafficLabel, 14)+ansiMuted+truncate(summary, w-18)+ansiReset)
	}
	lines = append(lines,
		"",
		ansiMuted+fmt.Sprintf("  %s %d  ·  %s %d  ·  %s %d  ·  %s %d  ·  %s %d",
			m.TabChat, len(app.convs),
			m.TabDrive, len(app.driveFiles),
			m.TabVoice, len(app.voiceRooms),
			m.TabPlugins, len(app.plugins),
			m.TokensLabel, len(app.tokens))+ansiReset,
	)
	if app.status.NetworkStartFailed && app.status.NetworkStartFailure != "" {
		lines = append(lines, "", ansiRed+"  "+app.status.NetworkStartFailure+ansiReset)
	}

	// Joined devices list (local node + discovered peers / group members)
	type deviceEntry struct {
		id     string
		tag    string
		online bool
	}
	var devices []deviceEntry
	seenDev := map[string]bool{}
	if app.connected && peer != "" {
		tag := m.DeviceSelfTag
		if app.status.FabricIPv4 != "" {
			tag += " · " + app.status.FabricIPv4
		}
		devices = append(devices, deviceEntry{id: peer, tag: tag, online: true})
		seenDev[peer] = true
	}
	peerSet := map[string]bool{}
	for _, p := range app.imState.Peers {
		peerSet[p] = true
		if p != "" && !seenDev[p] {
			seenDev[p] = true
			devices = append(devices, deviceEntry{id: p, tag: m.DevicePeerTag, online: true})
		}
	}
	for _, g := range app.imState.Groups {
		for _, mem := range g.Members {
			if mem != "" && !seenDev[mem] {
				seenDev[mem] = true
				devices = append(devices, deviceEntry{id: mem, tag: m.DevicePeerTag, online: peerSet[mem]})
			}
		}
	}
	lines = append(lines, "", ansiBold+"  "+fmt.Sprintf(m.DevicesTitleFmt, len(devices))+ansiReset)
	if len(devices) == 0 {
		lines = append(lines, ansiMuted+"  "+m.NoDevices+ansiReset)
	} else {
		for _, dev := range devices {
			devID := dev.id
			app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
				app.copyText(devID)
			})
			dot := ansiMuted + "○" + ansiReset
			if dev.online {
				dot = ansiGreen + "●" + ansiReset
			}
			lines = append(lines, fmt.Sprintf("  %s %s  %s[%s]%s", dot, ansiAccent+truncate(dev.id, w-26)+ansiReset, ansiMuted, dev.tag, ansiReset))
		}
	}

	// Direct interactive onboarding / network actions list (↑/↓ + Enter or click)
	sectionTitle := m.NetOnboardTitle
	if app.status.Joined {
		sectionTitle = m.NetworkGuide
	}
	lines = append(lines, "", ansiBold+"  "+sectionTitle+ansiReset)
	acts := nm.menuActions(app)
	sel := app.selectedIndex("network")
	if sel >= len(acts) {
		sel = 0
	}
	for i, act := range acts {
		idx := i
		actCopy := act
		app.addBodyHit(len(lines), 1, w, func(ctx context.Context) {
			app.selIdx["network"] = idx
			app.triggerAction(ctx, actCopy)
		})
		row := fmt.Sprintf("[%c] %s", act.Key, act.Label(m))
		if i == sel {
			lines = append(lines, "  "+ansiSelBg+" ▸ "+padRight(row, 28)+ansiReset)
		} else {
			lines = append(lines, "     "+ansiAccent+fmt.Sprintf("[%c]", act.Key)+ansiReset+" "+act.Label(m))
		}
	}

	if app.lastOutput != "" {
		lines = append(lines, "", ansiBold+"  "+m.LastOutput+":"+ansiReset)
		for _, wl := range wrapText(app.lastOutput, w-4) {
			lines = append(lines, ansiGreen+"  "+wl+ansiReset)
		}
	}
	return lines
}

// 6. Ledger Module
type ledgerModule struct{}

func (*ledgerModule) ID() string              { return "ledger" }
func (*ledgerModule) Title(m Messages) string { return m.TabLedger }
func (*ledgerModule) SlashName() string       { return "/ledger" }
func (*ledgerModule) Refresh(context.Context, *App) {
}
func (*ledgerModule) ItemCount(app *App) int { return len(app.balances) }
func (*ledgerModule) Actions(*App) []Action {
	return []Action{
		{
			ID: "ledger.balance", Key: 'b',
			Label: func(m Messages) string { return m.ActBalance },
			Desc:  func(m Messages) string { return m.CmdDescBalance },
			Slash: "/balance", Usage: "/balance <peer_id>",
			Fields: []FormField{
				{Key: "peer", Label: func(m Messages) string { return m.ColPeer }, Placeholder: func(m Messages) string { return "peer-id" }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				bal, err := app.client.LedgerBalance(ctx, v["peer"])
				if err != nil {
					return err
				}
				app.balances[v["peer"]] = bal
				app.setToast(fmt.Sprintf(app.lang.Catalog().BalanceFmt, v["peer"], bal), false)
				return nil
			},
		},
		{
			ID: "ledger.credit", Key: 'c',
			Label: func(m Messages) string { return m.ActCredit },
			Desc:  func(m Messages) string { return m.CmdDescCredit },
			Slash: "/credit", Usage: "/credit <peer_id> <amount>",
			Fields: []FormField{
				{Key: "peer", Label: func(m Messages) string { return m.ColPeer }, Placeholder: func(m Messages) string { return "peer-id" }, Required: true},
				{Key: "amount", Label: func(m Messages) string { return m.FieldAmount }, Placeholder: func(m Messages) string { return "100" }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				amt, err := strconv.ParseInt(v["amount"], 10, 64)
				if err != nil || amt <= 0 {
					return errors.New("amount must be a positive integer")
				}
				bal, err := app.client.LedgerCredit(ctx, v["peer"], amt)
				if err != nil {
					return err
				}
				app.balances[v["peer"]] = bal
				app.setToast(fmt.Sprintf(app.lang.Catalog().CreditedFmt, v["peer"], amt, bal), false)
				return nil
			},
		},
	}
}
func (*ledgerModule) Render(app *App, _, _ int) []string {
	m := app.lang.Catalog()
	lines := []string{"", ansiBold + "  " + m.LedgerTitle + ansiReset, ""}
	if len(app.balances) == 0 {
		lines = append(lines, ansiMuted+"  "+m.LedgerEmpty+ansiReset)
		return lines
	}
	lines = append(lines, ansiBold+fmt.Sprintf("    %s  %s", padRight(m.ColPeer, 36), m.ColBalance)+ansiReset)
	keys := make([]string, 0, len(app.balances))
	for k := range app.balances {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sel := app.selectedIndex("ledger")
	for i, k := range keys {
		idx := i
		app.addBodyHit(len(lines), 1, app.width, func(_ context.Context) {
			app.selIdx["ledger"] = idx
		})
		row := fmt.Sprintf("  %s  %d", padRight(k, 36), app.balances[k])
		if i == sel {
			lines = append(lines, ansiSelBg+"▸ "+row+ansiReset)
		} else {
			lines = append(lines, "  "+row)
		}
	}
	return lines
}

// 7. Plugins Module (operates visually on selected plugin + generic tool invocation for extensibility)
type pluginsModule struct{}

func (*pluginsModule) ID() string              { return "plugins" }
func (*pluginsModule) Title(m Messages) string { return m.TabPlugins }
func (*pluginsModule) SlashName() string       { return "/plugins" }
func (*pluginsModule) Refresh(ctx context.Context, app *App) {
	if pls, err := app.client.Plugins(ctx); err == nil {
		app.plugins = pls
	}
}
func (*pluginsModule) ItemCount(app *App) int { return len(app.plugins) }
func (*pluginsModule) Actions(app *App) []Action {
	runSelected := func(act string) func(context.Context, *App, map[string]string) error {
		return func(ctx context.Context, app *App, _ map[string]string) error {
			sel := app.selectedIndex("plugins")
			if sel < 0 || sel >= len(app.plugins) {
				return errors.New("no plugin selected")
			}
			id := app.plugins[sel].ID
			if err := app.client.PluginAction(ctx, id, act); err != nil {
				return err
			}
			app.Refresh(ctx)
			app.setToast(fmt.Sprintf(app.lang.Catalog().PluginActionFmt, id, act), false)
			return nil
		}
	}
	return []Action{
		{ID: "plugin.start", Key: 's', NeedItem: true, Label: func(m Messages) string { return m.ActStart }, Desc: func(m Messages) string { return m.ActStart }, Run: runSelected("start")},
		{ID: "plugin.stop", Key: 'x', NeedItem: true, Label: func(m Messages) string { return m.ActStop }, Desc: func(m Messages) string { return m.ActStop }, Run: runSelected("stop")},
		{ID: "plugin.enable", Key: 'e', NeedItem: true, Label: func(m Messages) string { return m.ActEnable }, Desc: func(m Messages) string { return m.ActEnable }, Run: runSelected("enable")},
		{ID: "plugin.disable", Key: 'd', NeedItem: true, Label: func(m Messages) string { return m.ActDisable }, Desc: func(m Messages) string { return m.ActDisable }, Run: runSelected("disable")},
		{
			ID: "plugin.install", Key: 'i',
			Label: func(m Messages) string { return m.ActInstall },
			Desc:  func(m Messages) string { return m.ActInstall },
			Fields: []FormField{
				{Key: "path", Label: func(m Messages) string { return m.FieldPluginPath }, Placeholder: func(m Messages) string { return "./my-plugin.spkg" }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				if err := app.client.PluginInstall(ctx, strings.Trim(v["path"], `"'`)); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast("Plugin installed", false)
				return nil
			},
		},
		{
			ID: "plugin.invoke", Key: 'v', NeedItem: true,
			Label: func(m Messages) string { return m.ActInvoke },
			Desc:  func(m Messages) string { return m.ActInvoke },
			Fields: []FormField{
				{Key: "tool", Label: func(m Messages) string { return m.FieldToolName }, Placeholder: func(m Messages) string { return "status" }, Required: true},
				{Key: "args", Label: func(m Messages) string { return m.FieldToolArgs }, Placeholder: func(m Messages) string { return "{}" }, Default: "{}"},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				sel := app.selectedIndex("plugins")
				if sel < 0 || sel >= len(app.plugins) {
					return errors.New("no plugin selected")
				}
				var parsed map[string]any
				if err := json.Unmarshal([]byte(v["args"]), &parsed); err != nil {
					return errors.New("invalid JSON object")
				}
				res, err := app.client.PluginInvoke(ctx, app.plugins[sel].ID, v["tool"], parsed)
				if err != nil {
					return err
				}
				raw, _ := json.Marshal(res)
				app.lastOutput = string(raw)
				app.setToast("Tool invoked: "+v["tool"], false)
				return nil
			},
		},
	}
}
func (*pluginsModule) Render(app *App, w, _ int) []string {
	m := app.lang.Catalog()
	lines := []string{"", ansiBold + "  " + m.PluginsTitle + ansiReset, ""}
	if len(app.plugins) == 0 {
		lines = append(lines, ansiMuted+"  "+m.PluginsEmpty+ansiReset)
		return lines
	}
	sel := app.selectedIndex("plugins")
	lines = append(lines, ansiBold+fmt.Sprintf("    %s  %s  %s  %s",
		padRight(m.ColID, 14), padRight(m.ColName, 20), padRight(m.ColStatus, 12), m.ColTrust)+ansiReset)
	for i, p := range app.plugins {
		idx := i
		app.addBodyHit(len(lines), 1, app.width, func(_ context.Context) {
			if app.selIdx["plugins"] == idx {
				app.openPalette()
			} else {
				app.selIdx["plugins"] = idx
			}
		})
		row := fmt.Sprintf("  %s  %s  %s  %s",
			padRight(p.ID, 14), padRight(p.Name, 20), padRight(p.State, 12), p.TrustTier)
		if i == sel {
			lines = append(lines, ansiSelBg+"▸ "+row+ansiReset)
		} else {
			lines = append(lines, "  "+row)
		}
	}
	if app.lastOutput != "" {
		lines = append(lines, "", ansiMuted+"  "+truncate(app.lastOutput, w-4)+ansiReset)
	}
	return lines
}

// 8. Ops & Settings Module (Traffic, Netgrade, API Tokens)
type opsModule struct{}

func (*opsModule) ID() string              { return "ops" }
func (*opsModule) Title(m Messages) string { return m.TabOps }
func (*opsModule) SlashName() string       { return "/ops" }
func (*opsModule) Refresh(ctx context.Context, app *App) {
	if tr, err := app.client.Traffic(ctx); err == nil {
		app.traffic = tr
	}
	if ng, err := app.client.Netgrade(ctx); err == nil {
		app.netgrade = ng
	}
	if tks, err := app.client.Tokens(ctx); err == nil {
		app.tokens = tks
	}
}
func (*opsModule) ItemCount(app *App) int { return len(app.tokens) }
func (*opsModule) Actions(*App) []Action {
	return []Action{
		{
			ID: "ops.public_net", Key: 'f',
			Label: func(m Messages) string { return m.ActNetRelay },
			Desc:  func(m Messages) string { return m.ActNetRelay },
			Fields: []FormField{
				{Key: "relays", Label: func(m Messages) string { return m.FieldRelayURI }, Placeholder: func(m Messages) string { return "tcp://relay.example:11010" }, Required: true},
				{Key: "ipv4", Label: func(m Messages) string { return m.FieldIPv4Opt }, Placeholder: func(m Messages) string { return "10.144.0.1" }},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				res, err := app.client.NetworkPost(ctx, "/api/network/fabric", map[string]string{"relays": v["relays"], "ipv4": v["ipv4"]})
				if err != nil {
					return err
				}
				app.lastOutput = fmt.Sprintf("%v", res)
				app.Refresh(ctx)
				app.setToast(app.lang.Catalog().ActNetRelay, false)
				return nil
			},
		},
		{
			ID: "ops.ratio", Key: 't',
			Label: func(m Messages) string { return m.ActSetRatio },
			Desc:  func(m Messages) string { return m.ActSetRatio },
			Fields: []FormField{
				{Key: "ratio", Label: func(m Messages) string { return m.FieldRatio }, Placeholder: func(m Messages) string { return "0.25" }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				r, err := strconv.ParseFloat(v["ratio"], 64)
				if err != nil || r < 0.05 || r > 0.80 {
					return errors.New("ratio must be between 0.05 and 0.80")
				}
				if err := app.client.SetTrafficRatio(ctx, r); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast(fmt.Sprintf("Relay ratio set to %.2f", r), false)
				return nil
			},
		},
		{
			ID: "ops.token.create", Key: 'c',
			Label: func(m Messages) string { return m.ActCreateToken },
			Desc:  func(m Messages) string { return m.ActCreateToken },
			Fields: []FormField{
				{Key: "name", Label: func(m Messages) string { return m.ColName }, Placeholder: func(m Messages) string { return "cli-agent" }, Required: true},
				{Key: "scopes", Label: func(m Messages) string { return m.FieldScopes }, Placeholder: func(m Messages) string { return "readonly,network" }, Default: "readonly", Required: true},
				{Key: "ttl", Label: func(m Messages) string { return m.FieldTTL }, Placeholder: func(m Messages) string { return "24h" }, Default: "24h", Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				parts := strings.Split(v["scopes"], ",")
				var scopes []string
				for _, p := range parts {
					if s := strings.TrimSpace(p); s != "" {
						scopes = append(scopes, s)
					}
				}
				res, err := app.client.CreateToken(ctx, v["name"], scopes, v["ttl"])
				if err != nil {
					return err
				}
				if tok, ok := res["token"].(string); ok && tok != "" {
					app.lastOutput = "Token: " + tok
				}
				app.Refresh(ctx)
				app.setToast("Token created", false)
				return nil
			},
		},
		{
			ID: "ops.token.revoke", Key: 'd', NeedItem: true,
			Label: func(m Messages) string { return m.ActRevokeToken },
			Desc:  func(m Messages) string { return m.ActRevokeToken },
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				sel := app.selectedIndex("ops")
				if sel < 0 || sel >= len(app.tokens) {
					return errors.New("no token selected")
				}
				if err := app.client.RevokeToken(ctx, app.tokens[sel].ID); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast("Token revoked", false)
				return nil
			},
		},
		{
			ID: "ops.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyOutput },
			Desc:  func(m Messages) string { return m.ActCopyOutput },
			Slash: "/copy", Usage: "/copy",
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				if app.lastOutput != "" {
					app.copyText(app.lastOutput)
					return nil
				}
				sel := app.selectedIndex("ops")
				if sel >= 0 && sel < len(app.tokens) {
					app.copyText(app.tokens[sel].ID)
					return nil
				}
				app.copyText("")
				return nil
			},
		},
	}
}
func (*opsModule) Render(app *App, w, _ int) []string {
	m := app.lang.Catalog()
	lines := []string{"", ansiBold + "  " + m.OpsTitle + ansiReset}
	if summary := formatNetgradeSummary(app.netgrade, app.lang); summary != "" {
		lines = append(lines, "  "+padRight(m.NetgradeLabel, 14)+ansiAccent+truncate(summary, w-18)+ansiReset)
	}
	if summary := formatTrafficSummary(app.traffic, app.lang); summary != "" {
		lines = append(lines, "  "+padRight(m.TrafficLabel, 14)+ansiMuted+truncate(summary, w-18)+ansiReset)
	}
	lines = append(lines, "", ansiBold+"  "+m.TokensLabel+ansiReset)
	if len(app.tokens) == 0 {
		lines = append(lines, ansiMuted+"  "+m.TokensEmpty+ansiReset)
	} else {
		sel := app.selectedIndex("ops")
		for i, tk := range app.tokens {
			idx := i
			app.addBodyHit(len(lines), 1, app.width, func(_ context.Context) {
				if app.selIdx["ops"] == idx {
					app.openPalette()
				} else {
					app.selIdx["ops"] = idx
				}
			})
			row := fmt.Sprintf("  %s  %s  %s", padRight(tk.Name, 18), padRight(strings.Join(tk.Scopes, ","), 24), tk.ExpiresAt)
			if i == sel {
				lines = append(lines, ansiSelBg+"▸ "+row+ansiReset)
			} else {
				lines = append(lines, "  "+row)
			}
		}
	}
	if app.lastOutput != "" {
		lines = append(lines, "", ansiGreen+"  "+truncate(app.lastOutput, w-4)+ansiReset)
	}
	return lines
}

func formatNetgradeSummary(ng map[string]any, lang Lang) string {
	if len(ng) == 0 {
		return ""
	}
	var parts []string
	if role, ok := ng["active_role"].(string); ok && role != "" {
		if lang == LangZH {
			switch role {
			case "leaf":
				role = "叶节点"
			case "edge_relay":
				role = "边缘中继"
			case "core_seed":
				role = "核心种子"
			case "relay":
				role = "中继节点"
			}
		}
		parts = append(parts, role)
	}
	if conn, ok := ng["connectivity"].(map[string]any); ok {
		if v, _ := conn["has_cone_ipv4"].(bool); v {
			parts = append(parts, "IPv4 Cone NAT")
		}
		if v, _ := conn["has_global_ipv6"].(bool); v {
			if lang == LangZH {
				parts = append(parts, "公网 IPv6")
			} else {
				parts = append(parts, "Public IPv6")
			}
		} else {
			if lang == LangZH {
				parts = append(parts, "无公网 IPv6")
			} else {
				parts = append(parts, "No Public IPv6")
			}
		}
		if v, _ := conn["is_dual_stack"].(bool); v {
			if lang == LangZH {
				parts = append(parts, "双栈")
			} else {
				parts = append(parts, "Dual-stack")
			}
		}
	}
	return strings.Join(parts, " · ")
}

func formatTrafficSummary(tr map[string]any, lang Lang) string {
	if len(tr) == 0 {
		return ""
	}
	var parts []string
	if shaper, ok := tr["shaper"].(map[string]any); ok {
		if ratio, ok := shaper["max_relay_ratio"].(float64); ok {
			pct := int(ratio*100 + 0.5)
			if lang == LangZH {
				parts = append(parts, fmt.Sprintf("中继上限 %d%%", pct))
			} else {
				parts = append(parts, fmt.Sprintf("Relay cap %d%%", pct))
			}
		}
		if relayed, ok := shaper["total_relayed_bytes"].(float64); ok {
			if lang == LangZH {
				parts = append(parts, "已中继 "+formatBytes(int64(relayed)))
			} else {
				parts = append(parts, "Relayed "+formatBytes(int64(relayed)))
			}
		}
		if busy, ok := shaper["foreground_busy"].(bool); ok {
			if lang == LangZH {
				if busy {
					parts = append(parts, "前台繁忙")
				} else {
					parts = append(parts, "空闲")
				}
			} else {
				if busy {
					parts = append(parts, "Busy")
				} else {
					parts = append(parts, "Idle")
				}
			}
		}
	}
	return strings.Join(parts, " · ")
}

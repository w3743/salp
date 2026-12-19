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
	reg.Register(&chatModule{})
	reg.Register(&overviewModule{})
	reg.Register(&networkModule{})
	reg.Register(&driveModule{})
	reg.Register(&voiceModule{})
	reg.Register(&ledgerModule{})
	reg.Register(&pluginsModule{})
	reg.Register(&opsModule{})
}

// 1. Chat Module
type chatModule struct{}

func (*chatModule) ID() string              { return "chat" }
func (*chatModule) Title(m Messages) string { return m.TabChat }
func (*chatModule) SlashName() string       { return "/chat" }
func (*chatModule) Refresh(ctx context.Context, app *App) {
	app.refreshIM(ctx)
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
	}
}

func (*chatModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	sideW := 28
	if w < 72 {
		sideW = 20
	}
	mainW := w - sideW - 3
	if mainW < 18 {
		mainW = 18
	}

	sel := app.selectedIndex("chat")
	side := make([]string, 0, h)
	side = append(side, ansiBold+padRight(" "+m.Conversations, sideW)+ansiReset)
	if len(app.convs) == 0 {
		side = append(side, ansiMuted+padRight(" "+m.NoConversations, sideW)+ansiReset)
	} else {
		for i, c := range app.convs {
			if len(side) >= h {
				break
			}
			dot, dotColor := "○", ansiMuted
			if c.Online {
				dot, dotColor = "●", ansiGreen
			}
			tag := ""
			if c.Kind == "group" {
				tag = "[" + m.GroupTag + "] "
			}
			label := padRight(tag+c.Name, sideW-3)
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
		right = append(right, "", ansiBold+ansiAccent+"  "+m.WelcomeTitle+ansiReset)
		right = append(right, ansiMuted+"  "+truncate(m.WelcomeDesc, mainW-2)+ansiReset, "")
		if app.imState.Self != "" {
			right = append(right, "  "+m.WelcomeMyID+": "+ansiAccent+truncate(app.imState.Self, mainW-18)+ansiReset)
		}
		right = append(right, "")
		for _, ln := range wrapText(m.WelcomeTips, mainW-4) {
			right = append(right, ansiMuted+"  "+ln+ansiReset)
		}
	} else {
		sub := m.DMNotReady
		if c.Kind == "group" {
			sub = fmt.Sprintf("%s · %d · Epoch %d", m.GroupTag, len(c.Members), c.Epoch)
		} else if c.Online {
			sub = m.Online
		}
		right = append(right, ansiBold+" "+truncate(c.Name, mainW/2)+ansiReset+ansiMuted+"  ("+sub+")"+ansiReset)
		right = append(right, ansiMuted+strings.Repeat("─", mainW)+ansiReset)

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
		avail := h - 2
		if avail < 1 {
			avail = 1
		}
		end := len(msgLines) - app.msgScroll
		if end < avail {
			end = len(msgLines)
			app.msgScroll = 0
		}
		start := end - avail
		if start < 0 {
			start = 0
		}
		right = append(right, msgLines[start:end]...)
	}

	out := make([]string, h)
	for i := 0; i < h; i++ {
		rLine := ""
		if i < len(right) {
			rLine = right[i]
		}
		out[i] = side[i] + ansiMuted + " │ " + ansiReset + rLine
	}
	return out
}

// 2. Overview Module
type overviewModule struct{}

func (*overviewModule) ID() string              { return "overview" }
func (*overviewModule) Title(m Messages) string { return m.TabOverview }
func (*overviewModule) SlashName() string       { return "/overview" }
func (*overviewModule) Refresh(ctx context.Context, app *App) {
	if st, err := app.client.Status(ctx); err == nil {
		app.status = st
		app.connected = true
	} else {
		app.connected = false
	}
}
func (*overviewModule) ItemCount(*App) int { return 0 }
func (*overviewModule) Actions(*App) []Action {
	return []Action{
		{
			ID: "overview.refresh", Key: 'r',
			Label: func(m Messages) string { return m.ActRefresh },
			Desc:  func(m Messages) string { return m.CmdDescRefresh },
			Slash: "/refresh", Usage: "/refresh",
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				app.Refresh(ctx)
				app.setToast(app.lang.Catalog().Refreshed, false)
				return nil
			},
		},
		{
			ID: "overview.lang", Key: 'l',
			Label: func(m Messages) string { return m.ActSwitchLang },
			Desc:  func(m Messages) string { return m.CmdDescLang },
			Slash: "/lang", Usage: "/lang [zh|en]",
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.switchLang(app.lang.Toggle())
				return nil
			},
		},
	}
}
func (*overviewModule) Render(app *App, w, _ int) []string {
	m := app.lang.Catalog()
	peer := app.status.PeerID
	if peer == "" {
		peer = app.imState.Self
	}
	netState := m.NotJoined
	if app.status.Joined {
		role := m.RoleMember
		if app.status.NetworkOwner {
			role = m.RoleOwner
		}
		netState = fmt.Sprintf("%s (%s · %s)", m.Joined, app.status.Network, role)
	}
	fab := m.NotReady
	if app.status.FabricReady {
		fab = m.Ready
	}
	lines := []string{
		"",
		ansiBold + "  " + m.NodeStatus + ansiReset,
		"  " + padRight(m.PeerIDLabel, 14) + ansiAccent + truncate(peer, w-18) + ansiReset,
		"  " + padRight(m.NetworkLabel, 14) + netState,
		"  " + padRight(m.FabricLabel, 14) + fab,
		"  " + padRight("API", 14) + ansiMuted + app.client.BaseURL() + ansiReset,
		"",
		fmt.Sprintf("  %s: %d   │   %s: %d   │   %s: %d   │   %s: %d",
			m.TabChat, len(app.convs),
			m.TabDrive, len(app.driveFiles),
			m.TabVoice, len(app.voiceRooms),
			m.TabPlugins, len(app.plugins)),
	}
	if app.status.NetworkStartFailed && app.status.NetworkStartFailure != "" {
		lines = append(lines, "", ansiRed+"  "+app.status.NetworkStartFailure+ansiReset)
	}
	return lines
}

// 3. Network Module
type networkModule struct{}

func (*networkModule) ID() string              { return "network" }
func (*networkModule) Title(m Messages) string { return m.TabNetwork }
func (*networkModule) SlashName() string       { return "/net" }
func (*networkModule) Refresh(ctx context.Context, app *App) {
	if st, err := app.client.Status(ctx); err == nil {
		app.status = st
		app.connected = true
	}
}
func (*networkModule) ItemCount(*App) int { return 0 }
func (*networkModule) Actions(*App) []Action {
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
	return []Action{
		{
			ID: "net.relay", Key: 'r',
			Label: func(m Messages) string { return m.ActNetRelay },
			Desc:  func(m Messages) string { return m.ActNetRelay },
			Fields: []FormField{
				{Key: "relays", Label: func(m Messages) string { return m.FieldRelayURI }, Placeholder: func(m Messages) string { return "tcp://relay.example:11010" }, Required: true},
				{Key: "ipv4", Label: func(m Messages) string { return m.FieldIPv4Opt }, Placeholder: func(m Messages) string { return "10.144.0.1" }},
			},
			Run: netRun("/api/network/fabric", func(v map[string]string) map[string]string {
				return map[string]string{"relays": v["relays"], "ipv4": v["ipv4"]}
			}, "Relay configured"),
		},
		{
			ID: "net.create", Key: 'c',
			Label: func(m Messages) string { return m.ActNetCreate },
			Desc:  func(m Messages) string { return m.ActNetCreate },
			Fields: []FormField{
				{Key: "network_name", Label: func(m Messages) string { return m.FieldNetName }, Placeholder: func(m Messages) string { return "my-mesh" }, Required: true},
			},
			Run: netRun("/api/network/create", func(v map[string]string) map[string]string {
				return map[string]string{"network_name": v["network_name"]}
			}, "Private network created"),
		},
		{
			ID: "net.device", Key: 'd',
			Label: func(m Messages) string { return m.ActNetDevice },
			Desc:  func(m Messages) string { return m.ActNetDevice },
			Run:   netRun("/api/network/device", func(map[string]string) map[string]string { return map[string]string{} }, "Device code generated"),
		},
		{
			ID: "net.join", Key: 'j',
			Label: func(m Messages) string { return m.ActNetJoin },
			Desc:  func(m Messages) string { return m.ActNetJoin },
			Fields: []FormField{
				{Key: "invite", Label: func(m Messages) string { return m.FieldInvite }, Placeholder: func(m Messages) string { return "SALP-PRIVATE1:..." }, Required: true},
			},
			Run: netRun("/api/join", func(v map[string]string) map[string]string {
				return map[string]string{"invite": v["invite"]}
			}, "Joined private network"),
		},
		{
			ID: "net.invite", Key: 'i',
			Label: func(m Messages) string { return m.ActNetInvite },
			Desc:  func(m Messages) string { return m.ActNetInvite },
			Fields: []FormField{
				{Key: "device_code", Label: func(m Messages) string { return m.FieldDeviceCode }, Placeholder: func(m Messages) string { return "device_code" }, Required: true},
			},
			Run: netRun("/api/invite/create", func(v map[string]string) map[string]string {
				return map[string]string{"device_code": v["device_code"]}
			}, "Invite generated"),
		},
		{
			ID: "net.probe", Key: 'p',
			Label: func(m Messages) string { return m.ActNetProbe },
			Desc:  func(m Messages) string { return m.ActNetProbe },
			Run:   netRun("/api/network/probe", func(map[string]string) map[string]string { return map[string]string{} }, "Probe completed"),
		},
	}
}
func (*networkModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	ov := (&overviewModule{}).Render(app, w, h)
	ov = append(ov, "", ansiBold+"  "+m.NetworkGuide+ansiReset)
	ov = append(ov, ansiMuted+"  "+m.VisualActionTip+ansiReset)
	if app.lastOutput != "" {
		ov = append(ov, "", ansiBold+"  "+m.LastOutput+":"+ansiReset)
		for _, wl := range wrapText(app.lastOutput, w-4) {
			ov = append(ov, ansiGreen+"  "+wl+ansiReset)
		}
	}
	return ov
}

// 4. Drive Module
type driveModule struct{}

func (*driveModule) ID() string              { return "drive" }
func (*driveModule) Title(m Messages) string { return m.TabDrive }
func (*driveModule) SlashName() string       { return "/drive" }
func (*driveModule) Refresh(ctx context.Context, app *App) {
	if files, err := app.client.DriveFiles(ctx); err == nil {
		app.driveFiles = files
	}
}
func (*driveModule) ItemCount(app *App) int { return len(app.driveFiles) }
func (*driveModule) Actions(*App) []Action {
	return []Action{
		{
			ID: "drive.upload", Key: 'u',
			Label: func(m Messages) string { return m.ActUpload },
			Desc:  func(m Messages) string { return m.CmdDescUpload },
			Slash: "/upload", Usage: "/upload <local_path>",
			Fields: []FormField{
				{Key: "path", Label: func(m Messages) string { return m.FieldFilePath }, Placeholder: func(m Messages) string { return `C:\path\to\file.txt` }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				p := strings.Trim(v["path"], `"'`)
				rec, err := app.client.DriveUpload(ctx, p)
				if err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast(fmt.Sprintf(app.lang.Catalog().UploadedFmt, rec.Name, formatBytes(rec.Size)), false)
				return nil
			},
		},
	}
}
func (*driveModule) Render(app *App, _, _ int) []string {
	m := app.lang.Catalog()
	lines := []string{"", ansiBold + "  " + m.DriveTitle + ansiReset, ""}
	if len(app.driveFiles) == 0 {
		lines = append(lines, ansiMuted+"  "+m.DriveEmpty+ansiReset)
		return lines
	}
	sel := app.selectedIndex("drive")
	lines = append(lines, ansiBold+fmt.Sprintf("    %s  %s  %s  %s",
		padRight(m.ColName, 26), padRight(m.ColSize, 10), padRight(m.ColChunks, 8), m.ColID)+ansiReset)
	for i, f := range app.driveFiles {
		row := fmt.Sprintf("  %s  %s  %s  %s",
			padRight(f.Name, 26), padRight(formatBytes(f.Size), 10), padRight(strconv.Itoa(len(f.ChunkHashes)), 8), truncate(f.FileID, 20))
		if i == sel {
			lines = append(lines, ansiSelBg+"▸ "+row+ansiReset)
		} else {
			lines = append(lines, "  "+row)
		}
	}
	return lines
}

// 5. Voice Module
type voiceModule struct{}

func (*voiceModule) ID() string              { return "voice" }
func (*voiceModule) Title(m Messages) string { return m.TabVoice }
func (*voiceModule) SlashName() string       { return "/voice" }
func (*voiceModule) Refresh(ctx context.Context, app *App) {
	if rooms, err := app.client.VoiceRooms(ctx); err == nil {
		app.voiceRooms = rooms
	}
}
func (*voiceModule) ItemCount(app *App) int { return len(app.voiceRooms) }
func (*voiceModule) Actions(*App) []Action {
	return []Action{
		{
			ID: "voice.join", Key: 'j',
			Label: func(m Messages) string { return m.ActVoiceJoin },
			Desc:  func(m Messages) string { return m.CmdDescVJoin },
			Slash: "/vjoin", Usage: "/vjoin <room_id> [alias]",
			Fields: []FormField{
				{Key: "room", Label: func(m Messages) string { return m.FieldRoomID }, Placeholder: func(m Messages) string { return "room-1" }, Required: true},
				{Key: "alias", Label: func(m Messages) string { return m.FieldAlias }, Placeholder: func(m Messages) string { return "me" }},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				if err := app.client.VoiceJoin(ctx, v["room"], app.status.PeerID, v["alias"]); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast(fmt.Sprintf(app.lang.Catalog().VoiceJoinedFmt, v["room"]), false)
				return nil
			},
		},
	}
}
func (*voiceModule) Render(app *App, _, _ int) []string {
	m := app.lang.Catalog()
	lines := []string{"", ansiBold + "  " + m.VoiceTitle + ansiReset, ""}
	if len(app.voiceRooms) == 0 {
		lines = append(lines, ansiMuted+"  "+m.VoiceEmpty+ansiReset)
		return lines
	}
	sel := app.selectedIndex("voice")
	for i, rm := range app.voiceRooms {
		hdr := fmt.Sprintf("● %s  (%s: %d, seq=%d)", rm.GroupID, m.VoiceParticipants, len(rm.Participants), rm.LatestSeq)
		if i == sel {
			lines = append(lines, ansiSelBg+"▸ "+hdr+ansiReset)
		} else {
			lines = append(lines, "  "+ansiGreen+hdr+ansiReset)
		}
		for _, p := range rm.Participants {
			name := p.Alias
			if name == "" {
				name = p.SignPub
			}
			mute := ""
			if p.Muted {
				mute = " [muted]"
			}
			lines = append(lines, ansiMuted+fmt.Sprintf("      - %s (%s)%s", name, p.Role, mute)+ansiReset)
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
	}
}
func (*opsModule) Render(app *App, w, _ int) []string {
	m := app.lang.Catalog()
	lines := []string{"", ansiBold + "  " + m.OpsTitle + ansiReset}
	if len(app.netgrade) > 0 {
		raw, _ := json.Marshal(app.netgrade)
		lines = append(lines, "  "+padRight(m.NetgradeLabel, 14)+ansiAccent+truncate(string(raw), w-18)+ansiReset)
	}
	if len(app.traffic) > 0 {
		raw, _ := json.Marshal(app.traffic)
		lines = append(lines, "  "+padRight(m.TrafficLabel, 14)+ansiMuted+truncate(string(raw), w-18)+ansiReset)
	}
	lines = append(lines, "", ansiBold+"  "+m.TokensLabel+ansiReset)
	if len(app.tokens) == 0 {
		lines = append(lines, ansiMuted+"  "+m.TokensEmpty+ansiReset)
	} else {
		sel := app.selectedIndex("ops")
		for i, tk := range app.tokens {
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

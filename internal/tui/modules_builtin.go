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
	reg.Register(newSettingsModule())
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
	selectedFileName := ""
	if files := activeDriveFiles(app); len(files) > 0 && app.driveSel >= 0 && app.driveSel < len(files) {
		selectedFileName = files[app.driveSel].Name
	}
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
			ID: "group.download", Key: 'd',
			Label: func(m Messages) string { return pickStr(m, "下载文件", "Download") },
			Desc: func(m Messages) string {
				return pickStr(m, "下载选中的网盘文件到本地", "Download selected drive file")
			},
			Fields: []FormField{
				{Key: "dest", Label: func(m Messages) string { return pickStr(m, "保存路径", "Save Path") }, Placeholder: func(m Messages) string { return `C:\path\to\file` }, Default: selectedFileName, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				files := activeDriveFiles(app)
				if len(files) == 0 || app.driveSel < 0 || app.driveSel >= len(files) {
					return errors.New("no file selected")
				}
				sel := files[app.driveSel]
				dest := strings.Trim(v["dest"], `"'`)
				if _, err := app.client.DriveDownloadInGroup(ctx, sel.GroupID, sel.FileID, dest); err != nil {
					return err
				}
				app.setToast(pickStr(app.lang.Catalog(), "已下载："+dest, "Downloaded: "+dest), false)
				return nil
			},
		},
		{
			ID: "group.delete", Key: 'x',
			Label: func(m Messages) string { return pickStr(m, "删除文件", "Delete") },
			Desc: func(m Messages) string {
				return pickStr(m, "从当前群网盘移除选中文件", "Delete selected file from group drive")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				files := activeDriveFiles(app)
				if len(files) == 0 || app.driveSel < 0 || app.driveSel >= len(files) {
					return errors.New("no file selected")
				}
				sel := files[app.driveSel]
				if app.deleteConfirmID != sel.FileID || time.Since(app.deleteConfirmAt) > 5*time.Second {
					app.deleteConfirmID = sel.FileID
					app.deleteConfirmAt = time.Now()
					m := app.lang.Catalog()
					app.setToast(pickStr(m, "再次确认删除："+sel.Name, "Confirm delete again: "+sel.Name), false)
					return nil
				}
				app.deleteConfirmID = ""
				groupID := strings.TrimSpace(sel.GroupID)
				if groupID == "" {
					if c := app.activeConv(); c != nil {
						groupID = c.ID
					}
				}
				if err := app.client.DriveDeleteInGroup(ctx, groupID, sel.FileID); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.driveSel = moveIndex(app.driveSel, 0, len(activeDriveFiles(app)))
				app.setToast(pickStr(app.lang.Catalog(), "已删除："+sel.Name, "Deleted: "+sel.Name), false)
				return nil
			},
		},
		{
			ID: "group.refresh", Key: 'r',
			Label: func(m Messages) string { return m.DriveActRefresh },
			Desc: func(m Messages) string {
				return pickStr(m,
					"立即拉取同群对端文件表（后台也会周期同步；内容仍按点击拉取）",
					"Fetch peer group drive file list now (also synced in background; contents download on demand)",
				)
			},
			Slash: "/drive-refresh", Usage: "/drive-refresh",
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				gid := "public"
				if c := app.activeConv(); c != nil && c.ID != "" {
					gid = c.ID
				}
				added, err := app.client.DriveRefresh(ctx, gid)
				if err != nil {
					return err
				}
				m := app.lang.Catalog()
				app.setToast(pickStr(m,
					fmt.Sprintf("群网盘刷新：合并 %d 条新条目", added),
					fmt.Sprintf("Group drive refreshed: merged %d new item(s)", added),
				), false)
				app.selectChatTab(1)
				app.Refresh(ctx)
				return nil
			},
		},
		{
			ID: "group.sort", Key: 'o',
			Label: func(m Messages) string { return pickStr(m, "切换排序", "Sort") },
			Desc: func(m Messages) string {
				return pickStr(m, "按名称/大小/时间排序", "Cycle sort order (name/size/time)")
			},
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.driveSort = (app.driveSort + 1) % 3
				app.driveSel = 0
				m := app.lang.Catalog()
				app.setToast(pickStr(m, "排序方式："+driveSortLabel(app.driveSort, m), "Sort: "+driveSortLabel(app.driveSort, m)), false)
				return nil
			},
		},
		{
			ID: "group.voice", Key: 'v',
			Label: func(m Messages) string { return m.ActVoiceJoin },
			Desc:  func(m Messages) string { return m.CmdDescVJoin },
			Slash: "/vjoin", Usage: "/vjoin [alias]",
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
			ID: "group.voice.mute", Key: 'm',
			Label: func(m Messages) string {
				if joined, muted, _ := selfInVoice(app, activeVoiceRoom(app)); joined && muted {
					return pickStr(m, "开麦", "Unmute")
				}
				return pickStr(m, "闭麦", "Mute")
			},
			Desc: func(m Messages) string {
				return pickStr(m, "切换当前语音频道麦克风静音", "Toggle microphone mute in current voice channel")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				gid := "public"
				if c := app.activeConv(); c != nil && c.ID != "" {
					gid = c.ID
				}
				joined, muted, selfID := selfInVoice(app, activeVoiceRoom(app))
				if !joined {
					return errors.New("not in voice channel")
				}
				next := !muted
				if err := app.client.VoiceSetMute(ctx, gid, selfID, next); err != nil {
					return err
				}
				app.Refresh(ctx)
				if next {
					app.setToast(pickStr(app.lang.Catalog(), "已闭麦", "Muted"), false)
				} else {
					app.setToast(pickStr(app.lang.Catalog(), "已开麦", "Unmuted"), false)
				}
				return nil
			},
		},
		{
			ID: "group.voice.leave", Key: 'l',
			Label: func(m Messages) string { return pickStr(m, "离开语音", "Leave Voice") },
			Desc: func(m Messages) string {
				return pickStr(m, "退出当前群语音频道", "Leave current voice channel")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				gid := "public"
				if c := app.activeConv(); c != nil && c.ID != "" {
					gid = c.ID
				}
				_, _, selfID := selfInVoice(app, activeVoiceRoom(app))
				if err := app.client.VoiceLeave(ctx, gid, selfID); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast(pickStr(app.lang.Catalog(), "已离开语音频道", "Left voice channel"), false)
				return nil
			},
		},
		{
			ID: "chat.sendimage", Key: 'p',
			Label: func(m Messages) string { return pickStr(m, "发送图片", "Send Image") },
			Desc: func(m Messages) string {
				return pickStr(m, "向当前群发送图片 (PNG/JPEG/GIF, ≤2MiB)", "Send image to current group (PNG/JPEG/GIF, ≤2MiB)")
			},
			Slash: "/img", Usage: "/img <local_path> [caption]",
			Fields: []FormField{
				{Key: "path", Label: func(m Messages) string { return pickStr(m, "图片路径", "Image Path") }, Placeholder: func(m Messages) string { return `C:\path\to\photo.png` }, Required: true},
				{Key: "caption", Label: func(m Messages) string { return pickStr(m, "附言(可选)", "Caption (optional)") }, Placeholder: func(m Messages) string { return "" }},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				p := strings.Trim(v["path"], `"'`)
				c := app.activeConv()
				if c == nil || c.Kind != "group" {
					return errors.New("select a group conversation to send images")
				}
				if err := app.client.SendGroupImage(ctx, c.ID, p, v["caption"]); err != nil {
					return err
				}
				app.refreshIM(ctx)
				app.msgScroll = 0
				app.setToast(pickStr(app.lang.Catalog(), "图片已发送", "Image sent"), false)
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

func (cm *chatModule) BarActions(app *App) []Action {
	all := cm.Actions(app)
	keep := map[string]bool{}
	switch app.groupTab {
	case 1: // Drive
		keep["group.upload"] = true
		if len(activeDriveFiles(app)) > 0 {
			keep["group.download"] = true
			keep["group.delete"] = true
		}
		keep["group.sort"] = true
	case 2: // Voice
		if joined, _, _ := selfInVoice(app, activeVoiceRoom(app)); joined {
			keep["group.voice.mute"] = true
			keep["group.voice.leave"] = true
		} else {
			keep["group.voice"] = true
		}
	default: // Messages
		// Actions (new group, send image, sync mailbox, copy message/ID) were moved out of
		// the bottom bar: click group name to manage, "+New" in sidebar to create, Ctrl+V to
		// paste images, click message bubble or ID directly to copy, and sync runs automatically.
		return nil
	}
	var out []Action
	for _, a := range all {
		if keep[a.ID] {
			out = append(out, a)
		}
	}
	return out
}

func (*chatModule) Render(app *App, w, h int) []string {
	return renderModernChat(app, w, h)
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
	if np, err := app.client.NetworkPath(ctx); err == nil {
		app.networkPath = np
	}
}

// appendProbeSuffix renders the link-truth suffix (connected/latency or
// down/stage) for a probe result map; empty strings when inconclusive.
func appendProbeSuffix(msgZH, msgEN string, pr map[string]any) (string, string) {
	if up, _ := pr["connected"].(bool); up {
		return msgZH + fmt.Sprintf("（probe: connected %v ms）", pr["latency_ms"]),
			msgEN + fmt.Sprintf(" (probe: connected %v ms)", pr["latency_ms"])
	}
	if st, _ := pr["stage"].(string); st != "" {
		return msgZH + fmt.Sprintf("（probe: link down stage=%s）", st),
			msgEN + fmt.Sprintf(" (probe: link down stage=%s)", st)
	}
	return msgZH, msgEN
}

func (nm *networkModule) menuActions(app *App) []Action {
	netRun := func(endpoint string, build func(map[string]string) map[string]string, okZH, okEN string) func(context.Context, *App, map[string]string) error {
		return func(ctx context.Context, app *App, v map[string]string) error {
			// Local copies: the closure captures okZH/okEN by reference, so
			// mutating them would accumulate suffixes across repeated runs.
			msgZH, msgEN := okZH, okEN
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
			// F3: joined is config state; surface link truth right after join.
			// Prefer the node-side link_probe already carried in the join
			// response; only fall back to an explicit probe for older nodes.
			if endpoint == "/api/join" {
				if lp, ok := res["link_probe"].(map[string]any); ok {
					msgZH, msgEN = appendProbeSuffix(msgZH, msgEN, lp)
				} else if pr, perr := app.client.NetworkPost(ctx, "/api/network/probe", map[string]string{}); perr == nil {
					msgZH, msgEN = appendProbeSuffix(msgZH, msgEN, pr)
				}
			}
			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), msgZH, msgEN), false)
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
		}, "已加入私有网络", "Joined private network"),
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
		}, "已创建私有网络", "Private network created"),
	}
	actDevice := Action{
		ID: "net.device", Key: 'd',
		Label: func(m Messages) string { return m.ActNetDevice },
		Desc:  func(m Messages) string { return m.ActNetDevice },
		Run:   netRun("/api/network/device", func(map[string]string) map[string]string { return map[string]string{} }, "已生成设备码", "Device code generated"),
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
		}, "已生成邀请码", "Invite generated"),
	}
	actProbe := Action{
		ID: "net.probe", Key: 'p',
		Label: func(m Messages) string { return m.ActNetProbe },
		Desc:  func(m Messages) string { return m.ActNetProbe },
		Run:   netRun("/api/network/probe", func(map[string]string) map[string]string { return map[string]string{} }, "网络探测完成", "Probe completed"),
	}
	actNearby := Action{
		ID: "net.nearby", Key: 'y',
		Label: func(m Messages) string { return m.ActNetNearby },
		Desc:  func(m Messages) string { return m.ActNetNearby },
		Run: func(ctx context.Context, app *App, _ map[string]string) error {
			// F1 residual: the endpoint is wired (#43) and the client method
			// exists, but nothing exposed it; this action closes the loop.
			resp, err := app.client.NearbyCandidates(ctx)
			if err != nil {
				return err
			}
			addrs := make([]string, 0, len(resp.Candidates))
			for _, c := range resp.Candidates {
				addrs = append(addrs, c.Addr)
			}
			summaryZH := fmt.Sprintf("附近设备：%d 台（listen :%d）", len(resp.Candidates), resp.ListenPort)
			summaryEN := fmt.Sprintf("nearby devices: %d (listen :%d)", len(resp.Candidates), resp.ListenPort)
			if len(addrs) > 0 {
				joined := strings.Join(addrs, ", ")
				summaryZH += "：" + joined
				summaryEN += ": " + joined
			}
			summary := pickStr(app.lang.Catalog(), summaryZH, summaryEN)
			app.lastOutput = summary
			app.Refresh(ctx)
			app.setToast(summary, false)
			return nil
		},
	}
	if app != nil && app.status.Joined {
		return []Action{actInvite, actJoin, actProbe, actDevice, actNearby}
	}
	return []Action{actJoin, actCreate, actDevice, actProbe, actNearby}
}

func (nm *networkModule) ItemCount(app *App) int { return len(nm.menuActions(app)) }

func (nm *networkModule) BarActions(app *App) []Action {
	var out []Action
	for _, act := range nm.Actions(app) {
		switch act.ID {
		case "net.public_net", "net.ratio", "net.refresh":
			out = append(out, act)
		case "net.copy":
			if app.lastOutput != "" || app.status.PeerID != "" || app.imState.Self != "" {
				out = append(out, act)
			}
		}
	}
	return out
}

func (*networkModule) FooterHint(_ *App, m Messages) string {
	return pickStr(m, "↑↓ 切换层级/选操作 · ←→ 切页签/按钮 · Enter 确认 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Select · ←→ Tabs/Buttons · Enter Confirm · Click · Ctrl+C Quit")
}

func (nm *networkModule) Actions(app *App) []Action {
	acts := nm.menuActions(app)
	acts = append(acts,
		Action{
			ID: "net.public_net", Key: 'f',
			Label: func(m Messages) string { return m.ActNetRelay },
			Desc:  func(m Messages) string { return m.ActNetRelay },
			Fields: []FormField{
				{Key: "relays", Label: func(m Messages) string { return m.FieldRelayURI }, Placeholder: func(m Messages) string { return "tcp://relay.example:11010" }, Required: true},
				{Key: "ipv4", Label: func(m Messages) string { return m.FieldIPv4Opt }, Placeholder: func(m Messages) string { return "10.144.0.1" }, Default: app.status.FabricIPv4},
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
		Action{
			ID: "net.ratio", Key: 't',
			Label: func(m Messages) string { return m.ActSetRatio },
			Desc:  func(m Messages) string { return m.ActSetRatio },
			Fields: []FormField{
				{Key: "ratio", Label: func(m Messages) string { return m.FieldRatio }, Placeholder: func(m Messages) string { return "0.25" }, Default: currentRelayRatioDefault(app), Required: true},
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
				app.setToast(pickStr(app.lang.Catalog(),
					fmt.Sprintf("中继上限已设为 %.2f", r),
					fmt.Sprintf("Relay ratio set to %.2f", r)), false)
				return nil
			},
		},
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

func formatNetworkPathLine(np NetworkPathStatus, m Messages) string {
	var label string
	switch np.Mode {
	case "direct":
		label = pickStr(m, "直连", "direct")
	case "relay":
		if np.IsPrimary {
			label = pickStr(m, "中继(主)", "relay (primary)")
		} else {
			label = pickStr(m, "中继(备)", "relay (backup)")
		}
	default:
		label = pickStr(m, "等待选路", "waiting")
	}
	out := pickStr(m, "当前路径：", "Path: ") + label
	if np.ActiveAddr != "" {
		out += " · " + np.ActiveAddr
	}
	if np.ListenPort > 0 {
		out += fmt.Sprintf(" · :%d", np.ListenPort)
	}
	return out
}

func (nm *networkModule) Render(app *App, w, h int) []string {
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
	connBadge := ansiRed + "○ " + m.Offline + ansiReset
	if app.connected {
		parts := []string{ansiGreen + "● " + m.Online + ansiReset}
		if app.status.FabricReady || app.status.PublicNetwork {
			parts = append(parts, ansiGreen+m.PublicNetAuto+ansiReset)
		}
		if app.status.FabricReady {
			parts = append(parts, ansiGreen+m.Ready+ansiReset)
		} else {
			parts = append(parts, ansiYellow+m.NotReady+ansiReset)
		}
		connBadge = strings.Join(parts, ansiMuted+" · "+ansiReset)
	}
	lines := []string{
		"",
		ansiBold + "  " + m.NodeStatus + ansiReset + "  " + connBadge,
		"  " + padRight(m.PeerIDLabel, 14) + ansiAccent + truncate(peer, w-18) + ansiReset,
		"  " + padRight(m.NetworkLabel, 14) + netState,
	}
	if summary := formatNetgradeSummary(app.netgrade, app.lang); summary != "" {
		lines = append(lines, "  "+padRight(m.NetgradeLabel, 14)+ansiAccent+truncate(summary, w-18)+ansiReset)
	}
	if summary := formatTrafficSummary(app.traffic, app.lang); summary != "" {
		bar := ""
		if shaper, ok := app.traffic["shaper"].(map[string]any); ok {
			if ratio, ok := shaper["max_relay_ratio"].(float64); ok {
				bar = ansiAccent + ratioBar(ratio) + ansiReset + " "
			}
		}
		lines = append(lines, "  "+padRight(m.TrafficLabel, 14)+bar+ansiMuted+truncate(summary, max(10, w-30))+ansiReset)
	}
	if u := app.status.Update; u != nil {
		if u.NeedsRestart {
			ver := u.AppliedVersion
			if ver == "" {
				ver = u.CurrentVersion
			}
			msg := pickStr(m, fmt.Sprintf("已自动更新至 %s，下次打开生效", ver), fmt.Sprintf("Update %s applied — restart Salp to activate", ver))
			lines = append(lines, ansiGreen+ansiBold+"  "+truncate(msg, max(10, w-4))+ansiReset)
		} else if u.StagedVersion != "" {
			msg := pickStr(m, fmt.Sprintf("发现已校验更新 %s，退出时自动更新或可在“设置 → 运维”立即应用", u.StagedVersion), fmt.Sprintf("Verified update %s staged — auto-applies on exit or apply in Settings → Ops", u.StagedVersion))
			lines = append(lines, ansiYellow+ansiBold+"  "+truncate(msg, max(10, w-4))+ansiReset)
		}
	}
	if app.status.NetworkStartFailed && app.status.NetworkStartFailure != "" {
		lines = append(lines, "", ansiRed+"  "+app.status.NetworkStartFailure+ansiReset)
	}
	if app.networkPath.Mode != "" {
		lines = append(lines, "  "+formatNetworkPathLine(app.networkPath, m))
	}

	devices := buildJoinedDevices(app)
	acts := nm.menuActions(app)
	outLines := []string(nil)
	if app.lastOutput != "" {
		outLines = wrapText(app.lastOutput, max(10, w-4))
		if len(outLines) > 2 && h > 0 && h <= 22 {
			outLines = []string{outLines[0], truncate(strings.Join(outLines[1:], " "), max(10, w-4))}
		}
	}

	// Only show online device count on the Network home page so thousands of devices never flood it.
	// Clicking this row jumps directly to the live Devices tab.
	devLine := fmt.Sprintf("  %s", ansiBold+fmt.Sprintf(m.DevicesTitleFmt, len(devices))+ansiReset)
	if len(devices) == 0 {
		devLine += ansiMuted + "  " + m.NoDevices + ansiReset
	} else {
		devLine += ansiGreen + fmt.Sprintf("  ● %s %d", pickStr(m, "在线", "online"), len(devices)) + ansiReset
		devLine += ansiAccent + pickStr(m, "  [查看全部 →]", "  [View all →]") + ansiReset
	}
	lines = append(lines, "")
	app.addBodyHit(len(lines), 1, w, func(ctx context.Context) {
		if idx := app.registry.IndexByID("settings"); idx >= 0 {
			app.active = idx
			app.topSel = idx
			app.actSel = 0
			app.layer = layerBody
			app.selectSettingsSub(ctx, settingsSubDevices)
		}
	})
	lines = append(lines, devLine)

	if len(outLines) > 0 {
		outText := app.lastOutput
		lines = append(lines, "")
		app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
			app.copyText(outText)
		})
		lines = append(lines, ansiBold+"  "+m.LastOutput+":"+ansiReset)
		for _, wl := range outLines {
			app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
				app.copyText(outText)
			})
			lines = append(lines, ansiGreen+"  "+wl+ansiReset)
		}
	}

	// Direct interactive onboarding / network actions list (↑/↓ + Enter or click)
	sectionTitle := m.NetOnboardTitle
	if app.status.Joined {
		sectionTitle = m.NetworkGuide
	}
	lines = append(lines, "", ansiBold+"  "+sectionTitle+ansiReset)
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
		row := act.Label(m)
		if i == sel && app.layer == layerBody {
			lines = append(lines, "  "+ansiSelBg+" ▸ "+padRight(row, max(10, w-5))+ansiReset)
		} else {
			lines = append(lines, "     "+row)
		}
	}
	return lines
}

// 6. Ledger Module
type ledgerModule struct{}

func (*ledgerModule) ID() string              { return "ledger" }
func (*ledgerModule) Title(m Messages) string { return m.TabLedger }
func (*ledgerModule) SlashName() string       { return "/ledger" }

func ledgerKeys(app *App) []string {
	self := app.status.PeerID
	keys := make([]string, 0, len(app.balances))
	hasSelf := false
	for k := range app.balances {
		if self != "" && k == self {
			hasSelf = true
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if hasSelf {
		keys = append([]string{self}, keys...)
	}
	return keys
}

func selectedLedgerPeer(app *App) string {
	keys := ledgerKeys(app)
	sel := app.selectedIndex("ledger")
	if sel >= 0 && sel < len(keys) {
		return keys[sel]
	}
	if app.status.PeerID != "" {
		return app.status.PeerID
	}
	return app.imState.Self
}

func (*ledgerModule) Refresh(ctx context.Context, app *App) {
	if app.client == nil || !app.connected || app.status.PeerID == "" {
		return
	}
	if bal, err := app.client.LedgerBalance(ctx, app.status.PeerID); err == nil {
		app.balances[app.status.PeerID] = bal
	}
	others := 0
	for _, k := range ledgerKeys(app) {
		if k == app.status.PeerID {
			continue
		}
		if others >= 8 {
			break
		}
		if bal, err := app.client.LedgerBalance(ctx, k); err == nil {
			app.balances[k] = bal
		}
		others++
	}
}

func (*ledgerModule) ItemCount(app *App) int { return len(app.balances) }

func (*ledgerModule) Actions(app *App) []Action {
	defPeer := selectedLedgerPeer(app)
	return []Action{
		{
			ID: "ledger.transfer", Key: 't',
			Label: func(m Messages) string { return pickStr(m, "交换贡献", "Transfer") },
			Desc: func(m Messages) string {
				return pickStr(m, "向指定节点交换/转移贡献值（每台设备初始 100，不可凭空增发）", "Transfer contribution points to a peer (100 initial, no minting)")
			},
			Slash: "/transfer", Usage: "/transfer <peer_id> <amount>",
			Fields: []FormField{
				{Key: "peer", Label: func(m Messages) string { return m.ColPeer }, Placeholder: func(m Messages) string { return "peer-id" }, Default: defPeer, Required: true},
				{Key: "amount", Label: func(m Messages) string { return m.FieldAmount }, Placeholder: func(m Messages) string { return "10" }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				amt, err := strconv.ParseInt(v["amount"], 10, 64)
				if err != nil || amt <= 0 {
					return errors.New("amount must be a positive integer")
				}
				from := app.status.PeerID
				if from == "" {
					from = app.imState.Self
				}
				if from == "" {
					return errors.New("local peer id unavailable")
				}
				fromBal, toBal, err := app.client.LedgerTransfer(ctx, from, v["peer"], amt)
				if err != nil {
					return err
				}
				app.balances[from] = fromBal
				app.balances[v["peer"]] = toBal
				app.setToast(pickStr(app.lang.Catalog(),
					fmt.Sprintf("已向 %s 交换 %d 贡献（本机剩余 %d）", shortID(v["peer"]), amt, fromBal),
					fmt.Sprintf("Transferred %d to %s (remaining %d)", amt, shortID(v["peer"]), fromBal)), false)
				return nil
			},
		},
		{
			ID: "ledger.balance", Key: 'b',
			Label: func(m Messages) string { return m.ActBalance },
			Desc:  func(m Messages) string { return m.CmdDescBalance },
			Slash: "/balance", Usage: "/balance <peer_id>",
			Fields: []FormField{
				{Key: "peer", Label: func(m Messages) string { return m.ColPeer }, Placeholder: func(m Messages) string { return "peer-id" }, Default: defPeer, Required: true},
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
			ID: "ledger.refresh", Key: 'r',
			Label: func(m Messages) string { return pickStr(m, "刷新贡献", "Refresh Points") },
			Desc: func(m Messages) string {
				return pickStr(m, "立即刷新选中或本机节点贡献", "Refresh selected or self peer points")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				peer := selectedLedgerPeer(app)
				if peer == "" {
					return errors.New("no peer selected")
				}
				bal, err := app.client.LedgerBalance(ctx, peer)
				if err != nil {
					return err
				}
				app.balances[peer] = bal
				app.setToast(fmt.Sprintf(app.lang.Catalog().BalanceFmt, shortID(peer), bal), false)
				return nil
			},
		},
		{
			ID: "ledger.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyID },
			Desc:  func(m Messages) string { return pickStr(m, "复制选中节点的 PeerID", "Copy selected peer ID") },
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.copyText(selectedLedgerPeer(app))
				return nil
			},
		},
	}
}

func (lm *ledgerModule) BarActions(app *App) []Action {
	hasPeer := selectedLedgerPeer(app) != ""
	var out []Action
	for _, act := range lm.Actions(app) {
		if act.ID == "ledger.copy" && !hasPeer {
			continue
		}
		out = append(out, act)
	}
	return out
}

func (*ledgerModule) FooterHint(app *App, m Messages) string {
	if len(app.balances) > 0 {
		return pickStr(m, "↑↓ 切换层级/选节点 · ←→ 切页签/按钮 · Enter 操作栏 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Peer · ←→ Tabs/Buttons · Enter Actions · Click · Ctrl+C Quit")
	}
	return pickStr(m, "↑↓ 切换层级/选按钮 · ←→ 切页签/按钮 · Enter 确认 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Action · ←→ Tabs/Buttons · Enter Confirm · Click · Ctrl+C Quit")
}

func (*ledgerModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	lines := []string{ansiBold + ansiAccent + " " + m.LedgerTitle + ansiReset}
	keys := ledgerKeys(app)
	self := app.status.PeerID
	if bal, ok := app.balances[self]; ok && self != "" {
		lines = append(lines, fmt.Sprintf(" %s%s%s  %s%d%s  %s(%s %d)%s",
			ansiMuted, pickStr(m, "本机贡献:", "Self Points:"),
			ansiReset,
			ansiGreen+ansiBold, bal, ansiReset,
			ansiMuted, pickStr(m, "已追踪节点", "Tracked peers"), len(keys), ansiReset,
		))
	} else {
		lines = append(lines, "")
	}
	if len(keys) == 0 {
		lines = append(lines, "", ansiMuted+"  "+m.LedgerEmpty+ansiReset)
		return lines
	}
	lines = append(lines, "")
	lines = append(lines, ansiBold+fmt.Sprintf("    %s  %s", padRight(m.ColPeer, 36), m.ColBalance)+ansiReset)
	sel := app.selectedIndex("ledger")
	if sel >= len(keys) {
		sel = len(keys) - 1
		app.selIdx["ledger"] = sel
	}
	listH := max(1, h-len(lines))
	start := viewportStart(sel, listH, len(keys))
	for i := start; i < min(start+listH, len(keys)); i++ {
		k := keys[i]
		idx := i
		app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
			if app.selIdx["ledger"] == idx {
				app.openPalette()
			} else {
				app.selIdx["ledger"] = idx
			}
		})
		displayPeer := k
		if self != "" && k == self {
			displayPeer = k + " " + pickStr(m, "[本机]", "[Self]")
		}
		row := fmt.Sprintf("  %s  %d", padRight(truncate(displayPeer, 36), 36), app.balances[k])
		if i == sel {
			lines = append(lines, ansiSelBg+"▸ "+padRight(row, max(10, w-2))+ansiReset)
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
	if app.client == nil {
		return
	}
	if pls, err := app.client.Plugins(ctx); err == nil {
		app.plugins = pls
	}
}
func (*pluginsModule) ItemCount(app *App) int { return len(app.plugins) }

func selectedPlugin(app *App) *PluginInfo {
	sel := app.selectedIndex("plugins")
	if sel >= 0 && sel < len(app.plugins) {
		return &app.plugins[sel]
	}
	return nil
}

func (*pluginsModule) Actions(app *App) []Action {
	runSelected := func(act string) func(context.Context, *App, map[string]string) error {
		return func(ctx context.Context, app *App, _ map[string]string) error {
			p := selectedPlugin(app)
			if p == nil {
				return errors.New("no plugin selected")
			}
			id := p.ID
			if err := app.client.PluginAction(ctx, id, act); err != nil {
				return err
			}
			app.Refresh(ctx)
			app.setToast(fmt.Sprintf(app.lang.Catalog().PluginActionFmt, id, act), false)
			return nil
		}
	}
	p := selectedPlugin(app)
	isRunning := p != nil && strings.EqualFold(p.State, "running")
	isDisabled := p != nil && strings.EqualFold(p.State, "disabled")
	runAction, runZH, runEN := "start", "启动插件", "Start"
	if isRunning {
		runAction, runZH, runEN = "stop", "停止插件", "Stop"
	}
	enAction, enZH, enEN := "disable", "禁用插件", "Disable"
	if isDisabled {
		enAction, enZH, enEN = "enable", "启用插件", "Enable"
	}
	return []Action{
		{
			ID: "plugin.toggle_run", Key: 's', NeedItem: true,
			Label: func(m Messages) string { return pickStr(m, runZH, runEN) },
			Desc:  func(m Messages) string { return pickStr(m, runZH, runEN) },
			Run:   runSelected(runAction),
		},
		{
			ID: "plugin.toggle_enable", Key: 'e', NeedItem: true,
			Label: func(m Messages) string { return pickStr(m, enZH, enEN) },
			Desc:  func(m Messages) string { return pickStr(m, enZH, enEN) },
			Run:   runSelected(enAction),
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
				sel := selectedPlugin(app)
				if sel == nil {
					return errors.New("no plugin selected")
				}
				var parsed map[string]any
				if err := json.Unmarshal([]byte(v["args"]), &parsed); err != nil {
					return errors.New("invalid JSON object")
				}
				res, err := app.client.PluginInvoke(ctx, sel.ID, v["tool"], parsed)
				if err != nil {
					return err
				}
				raw, _ := json.Marshal(res)
				app.lastOutput = string(raw)
				app.setToast(pickStr(app.lang.Catalog(), "已调用工具："+v["tool"], "Tool invoked: "+v["tool"]), false)
				return nil
			},
		},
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
				app.setToast(pickStr(app.lang.Catalog(), "插件已安装", "Plugin installed"), false)
				return nil
			},
		},
		{
			ID: "plugin.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyOutput },
			Desc:  func(m Messages) string { return m.ActCopyOutput },
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.copyText(app.lastOutput)
				return nil
			},
		},
	}
}

func (pm *pluginsModule) BarActions(app *App) []Action {
	var out []Action
	for _, act := range pm.Actions(app) {
		if len(app.plugins) == 0 && act.NeedItem {
			continue
		}
		if act.ID == "plugin.copy" && app.lastOutput == "" {
			continue
		}
		out = append(out, act)
	}
	return out
}

func (*pluginsModule) FooterHint(app *App, m Messages) string {
	if len(app.plugins) > 0 {
		return pickStr(m, "↑↓ 切换层级/选插件 · ←→ 切页签/按钮 · Enter 操作栏 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Plugin · ←→ Tabs/Buttons · Enter Actions · Click · Ctrl+C Quit")
	}
	return pickStr(m, "↑↓ 切换层级/选按钮 · ←→ 切页签/按钮 · Enter 安装 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Action · ←→ Tabs/Buttons · Enter Install · Click · Ctrl+C Quit")
}

func pluginStateBadge(state string) string {
	switch strings.ToLower(state) {
	case "running":
		return ansiGreen + "● " + state + ansiReset
	case "disabled", "starting":
		return ansiYellow + "▲ " + state + ansiReset
	case "error", "failed":
		return ansiRed + "✗ " + state + ansiReset
	default:
		return ansiMuted + "○ " + state + ansiReset
	}
}

func (*pluginsModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	lines := []string{ansiBold + ansiAccent + " " + m.PluginsTitle + ansiReset}
	if len(app.plugins) == 0 {
		lines = append(lines, "", ansiMuted+"  "+m.PluginsEmpty+ansiReset)
		return lines
	}
	sel := app.selectedIndex("plugins")
	if sel >= len(app.plugins) {
		sel = len(app.plugins) - 1
		app.selIdx["plugins"] = sel
	}
	cur := app.plugins[sel]
	lines = append(lines, fmt.Sprintf(" %s%s%s  %s  %s(%s)%s",
		ansiBold, cur.Name, ansiReset, pluginStateBadge(cur.State), ansiMuted, cur.ID, ansiReset))
	lines = append(lines, "")
	lines = append(lines, ansiBold+fmt.Sprintf("    %s  %s  %s  %s",
		padRight(m.ColID, 14), padRight(m.ColName, 20), padRight(m.ColStatus, 14), m.ColTrust)+ansiReset)

	reserve := 0
	if app.lastOutput != "" {
		reserve = 2
	}
	listH := max(1, h-len(lines)-reserve)
	start := viewportStart(sel, listH, len(app.plugins))
	for i := start; i < min(start+listH, len(app.plugins)); i++ {
		p := app.plugins[i]
		idx := i
		app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
			if app.selIdx["plugins"] == idx {
				app.openPalette()
			} else {
				app.selIdx["plugins"] = idx
			}
		})
		dot := "○"
		dotColor := ansiMuted
		switch strings.ToLower(p.State) {
		case "running":
			dot, dotColor = "●", ansiGreen
		case "disabled", "starting":
			dot, dotColor = "▲", ansiYellow
		case "error", "failed":
			dot, dotColor = "✗", ansiRed
		}
		stateCell := padRight(dot+" "+p.State, 14)
		if i == sel {
			row := fmt.Sprintf("  %s  %s  %s  %s",
				padRight(p.ID, 14), padRight(p.Name, 20), stateCell, p.TrustTier)
			lines = append(lines, ansiSelBg+"▸ "+padRight(row, max(10, w-2))+ansiReset)
		} else {
			row := fmt.Sprintf("  %s  %s  %s%s%s  %s",
				padRight(p.ID, 14), padRight(p.Name, 20), dotColor, stateCell, ansiReset, p.TrustTier)
			lines = append(lines, "  "+row)
		}
	}
	if app.lastOutput != "" {
		outStr := app.lastOutput
		lines = append(lines, "")
		app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
			app.copyText(outStr)
		})
		lines = append(lines, ansiMuted+"  "+truncate(outStr, max(10, w-4))+ansiReset)
	}
	return lines
}

// 8. Ops & Settings Module (Traffic, Netgrade, API Tokens)
type opsModule struct{}

func (*opsModule) ID() string              { return "ops" }
func (*opsModule) Title(m Messages) string { return m.TabOps }
func (*opsModule) SlashName() string       { return "/ops" }
func (*opsModule) Refresh(ctx context.Context, app *App) {
	if app.client == nil {
		return
	}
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

func currentRelayRatioDefault(app *App) string {
	if shaper, ok := app.traffic["shaper"].(map[string]any); ok {
		if r, ok := shaper["max_relay_ratio"].(float64); ok && r >= 0.05 && r <= 0.80 {
			return fmt.Sprintf("%.2f", r)
		}
	}
	return ""
}

func (*opsModule) Actions(app *App) []Action {
	u := app.status.Update
	var updateAct Action
	if u != nil && u.NeedsRestart {
		updateAct = Action{
			ID: "ops.update.restart", Key: 'u',
			Label: func(m Messages) string { return pickStr(m, "重启生效", "Restart Now") },
			Desc: func(m Messages) string {
				return pickStr(m, "优雅重启本地节点以启用新版本", "Gracefully restart local node to activate the new version")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				if err := app.client.RestartForUpdate(ctx); err != nil {
					return err
				}
				app.setToast(pickStr(app.lang.Catalog(),
					"已通知节点重启，请重新打开 Salp 连接新版本",
					"Node restart requested — reopen Salp to connect to the new version"), false)
				return nil
			},
		}
	} else if u != nil && u.StagedVersion != "" {
		updateAct = Action{
			ID: "ops.update.apply", Key: 'u',
			Label: func(m Messages) string { return pickStr(m, "应用更新", "Apply Update") },
			Desc: func(m Messages) string {
				return pickStr(m, "应用已校验的暂存更新（需重启生效）", "Apply verified staged update (restart required)")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				res, err := app.client.ApplyUpdate(ctx)
				if err != nil {
					return err
				}
				app.lastOutput = pickStr(app.lang.Catalog(),
					fmt.Sprintf("已应用更新 %s（旧版本备份于 %s），请重启 Salp 生效", res.AppliedVersion, res.BackupPath),
					fmt.Sprintf("Applied update %s (backup: %s). Restart Salp to activate.", res.AppliedVersion, res.BackupPath))
				app.Refresh(ctx)
				app.setToast(pickStr(app.lang.Catalog(),
					fmt.Sprintf("已应用更新 %s，请重启 Salp 生效", res.AppliedVersion),
					fmt.Sprintf("Update %s applied — restart Salp", res.AppliedVersion)), false)
				return nil
			},
		}
	} else {
		updateAct = Action{
			ID: "ops.update.check", Key: 'u',
			Label: func(m Messages) string { return pickStr(m, "检查更新", "Check Update") },
			Desc: func(m Messages) string {
				return pickStr(m, "检查签名更新镜像并暂存新版本", "Check signed update mirrors and stage newer release")
			},
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				res, err := app.client.CheckUpdate(ctx)
				if err != nil {
					return err
				}
				app.Refresh(ctx)
				if res.Checking {
					app.setToast(pickStr(app.lang.Catalog(),
						"正在检查/下载更新，请稍候…",
						"Checking/downloading update, please wait…"), false)
				} else if res.StagedVersion != "" {
					app.setToast(pickStr(app.lang.Catalog(),
						fmt.Sprintf("发现并暂存更新 %s，请在下方选择「应用更新」", res.StagedVersion),
						fmt.Sprintf("Staged update %s — select Apply Update below", res.StagedVersion)), false)
				} else if res.LastError != "" {
					app.setToast(app.lang.Catalog().ErrPrefix+res.LastError, true)
				} else {
					app.setToast(pickStr(app.lang.Catalog(), "当前已是最新版本", "Already up to date"), false)
				}
				return nil
			},
		}
	}
	rollbackAct := Action{
		ID: "ops.update.rollback", Key: 'r',
		Label: func(m Messages) string { return pickStr(m, "回滚更新", "Rollback Update") },
		Desc: func(m Messages) string {
			return pickStr(m, "恢复上一版本备份可执行文件（需重启生效）", "Restore previous executable backup (restart required)")
		},
		Run: func(ctx context.Context, app *App, _ map[string]string) error {
			if _, err := app.client.RollbackUpdate(ctx); err != nil {
				return err
			}
			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), "已回滚到上一版本，请重启 Salp 生效", "Rolled back to previous version — restart Salp"), false)
			return nil
		},
	}
	return []Action{
		updateAct,
		rollbackAct,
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
				app.setToast(pickStr(app.lang.Catalog(), "令牌已创建", "Token created"), false)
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
				app.setToast(pickStr(app.lang.Catalog(), "令牌已吊销", "Token revoked"), false)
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

func (om *opsModule) BarActions(app *App) []Action {
	var out []Action
	for _, act := range om.Actions(app) {
		if act.ID == "ops.update.rollback" && (app.status.Update == nil || app.status.Update.BackupPath == "") {
			continue
		}
		if act.ID == "ops.token.revoke" && len(app.tokens) == 0 {
			continue
		}
		if act.ID == "ops.copy" && app.lastOutput == "" && len(app.tokens) == 0 {
			continue
		}
		out = append(out, act)
	}
	return out
}

func (*opsModule) FooterHint(app *App, m Messages) string {
	if len(app.tokens) > 0 {
		return pickStr(m, "↑↓ 切换层级/选令牌 · ←→ 切页签/按钮 · Enter 操作栏 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Token · ←→ Tabs/Buttons · Enter Actions · Click · Ctrl+C Quit")
	}
	return pickStr(m, "↑↓ 切换层级/选按钮 · ←→ 切页签/按钮 · Enter 确认 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Action · ←→ Tabs/Buttons · Enter Confirm · Click · Ctrl+C Quit")
}

func ratioBar(ratio float64) string {
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	filled := int(ratio*10 + 0.5)
	if filled > 10 {
		filled = 10
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", 10-filled) + "]"
}

func (*opsModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	lines := []string{ansiBold + ansiAccent + " " + m.OpsTitle + ansiReset}
	lines = append(lines, "  "+padRight(pickStr(m, "更新", "Update"), 14)+formatUpdateSummary(app.status.Version, app.status.Update, m, max(10, w-18)))
	lines = append(lines, "", ansiBold+fmt.Sprintf("  %s (%d)", m.TokensLabel, len(app.tokens))+ansiReset)
	if len(app.tokens) == 0 {
		lines = append(lines, ansiMuted+"  "+m.TokensEmpty+ansiReset)
	} else {
		sel := app.selectedIndex("ops")
		if sel >= len(app.tokens) {
			sel = len(app.tokens) - 1
			app.selIdx["ops"] = sel
		}
		lines = append(lines, ansiBold+fmt.Sprintf("    %s  %s  %s",
			padRight(m.ColName, 18), padRight(pickStr(m, "权限范围", "Scopes"), 24), pickStr(m, "到期时间", "Expires"))+ansiReset)
		reserve := 0
		if app.lastOutput != "" {
			reserve = 2
		}
		listH := max(1, h-len(lines)-reserve)
		start := viewportStart(sel, listH, len(app.tokens))
		for i := start; i < min(start+listH, len(app.tokens)); i++ {
			tk := app.tokens[i]
			idx := i
			app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
				if app.selIdx["ops"] == idx {
					app.openPalette()
				} else {
					app.selIdx["ops"] = idx
				}
			})
			row := fmt.Sprintf("  %s  %s  %s", padRight(tk.Name, 18), padRight(strings.Join(tk.Scopes, ","), 24), tk.ExpiresAt)
			if i == sel {
				lines = append(lines, ansiSelBg+"▸ "+padRight(row, max(10, w-2))+ansiReset)
			} else {
				lines = append(lines, "  "+row)
			}
		}
	}
	if app.lastOutput != "" {
		outStr := app.lastOutput
		lines = append(lines, "")
		app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
			app.copyText(outStr)
		})
		lines = append(lines, ansiGreen+"  "+truncate(outStr, max(10, w-4))+ansiReset)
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

func formatUpdateSummary(version string, u *UpdateStatus, m Messages, maxW int) string {
	cur := strings.TrimSpace(version)
	if u != nil && strings.TrimSpace(u.CurrentVersion) != "" {
		cur = strings.TrimSpace(u.CurrentVersion)
	}
	if cur == "" {
		cur = "dev"
	}
	if u == nil {
		return ansiMuted + truncate(cur, maxW) + ansiReset
	}
	switch {
	case u.NeedsRestart:
		label := cur
		if u.AppliedVersion != "" {
			label = fmt.Sprintf("%s → %s (%s)", cur, u.AppliedVersion, pickStr(m, "下次打开生效", "restart required"))
		} else {
			label = fmt.Sprintf("%s (%s)", cur, pickStr(m, "下次打开生效", "restart required"))
		}
		return ansiGreen + truncate(label, maxW) + ansiReset
	case u.StagedVersion != "":
		label := fmt.Sprintf("%s → %s (%s)", cur, u.StagedVersion, pickStr(m, "已暂存，退出时自动更新或点「应用更新」", "staged; auto-applies on exit or Apply"))
		return ansiYellow + truncate(label, maxW) + ansiReset
	case u.Checking:
		return ansiAccent + truncate(fmt.Sprintf("%s · %s", cur, pickStr(m, "检查中…", "checking…")), maxW) + ansiReset
	case !u.Enabled:
		return ansiMuted + truncate(fmt.Sprintf("%s · %s", cur, pickStr(m, "未启用（当前为非正式签名版）", "disabled (unsigned dev build)")), maxW) + ansiReset
	case u.LastError != "":
		return ansiYellow + truncate(fmt.Sprintf("%s · %s", cur, u.LastError), maxW) + ansiReset
	default:
		return ansiGreen + truncate(fmt.Sprintf("%s · %s", cur, pickStr(m, "已是最新", "up to date")), maxW) + ansiReset
	}
}

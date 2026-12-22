package tui

import (
	"context"
	"fmt"
	"strings"
)

type deviceEntry struct {
	id     string
	tag    string
	addr   string
	online bool
	isSelf bool
}

// buildJoinedDevices merges local node, active PublicPeers (with real TTL/heartbeat
// online status), and historical group/IM members (marked offline honestly instead
// of hardcoded online).
func buildJoinedDevices(app *App) []deviceEntry {
	m := app.lang.Catalog()
	peer := app.status.PeerID
	if peer == "" {
		peer = app.imState.Self
	}
	var devices []deviceEntry
	seen := map[string]bool{}
	if app.connected && peer != "" {
		addr := app.status.FabricIPv4
		if app.status.FabricListenPort > 0 {
			if addr != "" {
				addr += fmt.Sprintf(":%d", app.status.FabricListenPort)
			} else {
				addr = fmt.Sprintf(":%d", app.status.FabricListenPort)
			}
		}
		devices = append(devices, deviceEntry{
			id:     peer,
			tag:    m.DeviceSelfTag,
			addr:   addr,
			online: true,
			isSelf: true,
		})
		seen[peer] = true
	}
	for _, pp := range app.status.PublicPeers {
		if pp.PeerID == "" || seen[pp.PeerID] {
			continue
		}
		seen[pp.PeerID] = true
		addr := pp.FabricIPv4
		if addr == "" {
			addr = pp.LANAddr
		}
		devices = append(devices, deviceEntry{
			id:     pp.PeerID,
			tag:    m.DevicePeerTag,
			addr:   addr,
			online: pp.Online,
		})
	}
	addOffline := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		devices = append(devices, deviceEntry{
			id:     id,
			tag:    m.DevicePeerTag,
			online: false,
		})
	}
	for _, id := range app.status.PublicGroupMembers {
		addOffline(id)
	}
	for _, p := range app.imState.Peers {
		addOffline(p)
	}
	for _, g := range app.imState.Groups {
		for _, mem := range g.Members {
			addOffline(mem)
		}
	}
	return devices
}

func countDeviceStatus(devices []deviceEntry) (online, offline int) {
	for _, d := range devices {
		if d.online {
			online++
		} else {
			offline++
		}
	}
	return online, offline
}

func filteredJoinedDevices(app *App) []deviceEntry {
	all := buildJoinedDevices(app)
	switch app.deviceFilter {
	case 1:
		out := make([]deviceEntry, 0, len(all))
		for _, d := range all {
			if d.online {
				out = append(out, d)
			}
		}
		return out
	case 2:
		out := make([]deviceEntry, 0, len(all))
		for _, d := range all {
			if !d.online {
				out = append(out, d)
			}
		}
		return out
	default:
		return all
	}
}

// devicesModule lists all joined devices with scrolling and online/offline filters
// so the Network home screen stays compact even with 1000+ devices.
type devicesModule struct{}

func (*devicesModule) ID() string              { return "devices" }
func (*devicesModule) Title(m Messages) string { return pickStr(m, "设备", "Devices") }
func (*devicesModule) SlashName() string       { return "/devices" }
func (*devicesModule) Refresh(ctx context.Context, app *App) {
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
func (*devicesModule) ItemCount(app *App) int { return len(filteredJoinedDevices(app)) }

func (dm *devicesModule) Actions(app *App) []Action {
	return []Action{
		{
			ID: "devices.filter", Key: 'f',
			Label: func(m Messages) string {
				switch app.deviceFilter {
				case 1:
					return pickStr(m, "筛选: 在线", "Filter: Online")
				case 2:
					return pickStr(m, "筛选: 离线", "Filter: Offline")
				default:
					return pickStr(m, "筛选: 全部", "Filter: All")
				}
			},
			Desc: func(m Messages) string {
				return pickStr(m, "切换全部/在线/离线设备筛选", "Cycle All / Online / Offline device filter")
			},
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.deviceFilter = (app.deviceFilter + 1) % 3
				app.selIdx["devices"] = 0
				return nil
			},
		},
		{
			ID: "devices.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyID },
			Desc: func(m Messages) string {
				return pickStr(m, "复制选中设备的节点 ID", "Copy selected device PeerID")
			},
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				list := filteredJoinedDevices(app)
				sel := app.selectedIndex("devices")
				if sel >= 0 && sel < len(list) {
					app.copyText(list[sel].id)
				} else {
					app.copyText("")
				}
				return nil
			},
		},
		{
			ID: "devices.refresh", Key: 'r',
			Label: func(m Messages) string { return m.ActRefresh },
			Desc:  func(m Messages) string { return m.CmdDescRefresh },
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				app.Refresh(ctx)
				app.setToast(app.lang.Catalog().Refreshed, false)
				return nil
			},
		},
	}
}

func (dm *devicesModule) BarActions(app *App) []Action {
	var out []Action
	hasItems := len(filteredJoinedDevices(app)) > 0
	for _, a := range dm.Actions(app) {
		if a.ID == "devices.copy" && !hasItems {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (*devicesModule) FooterHint(_ *App, m Messages) string {
	return pickStr(m, "↑↓/滚轮 浏览设备 · 点击行复制节点 ID · 顶栏切页签 · 自动刷新中", "↑↓/Wheel scroll · Click row to copy PeerID · Auto-refreshing")
}

func (*devicesModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	all := buildJoinedDevices(app)
	onlineCount, offlineCount := countDeviceStatus(all)
	list := filteredJoinedDevices(app)

	title := fmt.Sprintf(" %s", fmt.Sprintf(m.DevicesTitleFmt, len(all)))
	stats := pickStr(m,
		fmt.Sprintf("  ● 在线 %d  ·  ○ 离线/历史 %d  ·  自动刷新", onlineCount, offlineCount),
		fmt.Sprintf("  ● %d online  ·  ○ %d offline/history  ·  Auto-refresh", onlineCount, offlineCount))
	lines := []string{ansiBold + ansiAccent + title + ansiReset + ansiMuted + stats + ansiReset}

	// Clickable filter pills
	filterLabels := []string{
		pickStr(m, fmt.Sprintf("全部 (%d)", len(all)), fmt.Sprintf("All (%d)", len(all))),
		pickStr(m, fmt.Sprintf("在线 (%d)", onlineCount), fmt.Sprintf("Online (%d)", onlineCount)),
		pickStr(m, fmt.Sprintf("离线/历史 (%d)", offlineCount), fmt.Sprintf("Offline (%d)", offlineCount)),
	}
	var pillBar string
	col := 3
	for i, lbl := range filterLabels {
		idx := i
		pw := displayWidth(lbl) + 2
		app.addBodyHit(len(lines), col, col+pw-1, func(_ context.Context) {
			app.deviceFilter = idx
			app.selIdx["devices"] = 0
		})
		if app.deviceFilter == i {
			pillBar += ansiAccentBg + " " + lbl + " " + ansiReset + " "
		} else {
			pillBar += ansiKeyBadge + " " + lbl + " " + ansiReset + " "
		}
		col += pw + 1
	}
	lines = append(lines, "  "+pillBar)
	lines = append(lines, ansiMuted+truncate(strings.Repeat("─", max(10, w-2)), w)+ansiReset)

	if len(list) == 0 {
		lines = append(lines, "", ansiMuted+"  "+m.NoDevices+ansiReset)
		return lines
	}

	sel := app.selectedIndex("devices")
	if sel >= len(list) {
		sel = len(list) - 1
		app.selIdx["devices"] = sel
	}
	if sel < 0 {
		sel = 0
		app.selIdx["devices"] = 0
	}

	listH := max(1, h-len(lines)-1)
	start := viewportStart(sel, listH, len(list))
	end := min(start+listH, len(list))
	for i := start; i < end; i++ {
		dev := list[i]
		idx := i
		devID := dev.id
		app.addBodyHit(len(lines), 1, w, func(_ context.Context) {
			app.selIdx["devices"] = idx
			app.copyText(devID)
		})
		dot := ansiMuted + "○" + ansiReset
		statusWord := pickStr(m, "离线/历史", "offline")
		if dev.online {
			dot = ansiGreen + "●" + ansiReset
			statusWord = pickStr(m, "在线", "online")
		}
		tag := dev.tag
		if dev.addr != "" {
			tag += " · " + dev.addr
		}
		tag += " · " + statusWord
		maxIDW := max(12, w-displayWidth(tag)-10)
		row := fmt.Sprintf("%s %s  %s[%s]%s", dot, truncate(dev.id, maxIDW), ansiMuted, tag, ansiReset)
		if i == sel && app.layer == layerBody {
			lines = append(lines, ansiSelBg+"▸ "+padRight(row, max(10, w-2))+ansiReset)
		} else {
			lines = append(lines, "  "+row)
		}
	}
	for len(lines) < h-1 {
		lines = append(lines, "")
	}
	pos := pickStr(m,
		fmt.Sprintf("  显示 %d–%d / 共 %d 台设备 · 点击行复制节点 ID", start+1, end, len(list)),
		fmt.Sprintf("  Showing %d–%d of %d devices · Click row to copy PeerID", start+1, end, len(list)))
	lines = append(lines, ansiMuted+truncate(pos, max(10, w-2))+ansiReset)
	return lines
}

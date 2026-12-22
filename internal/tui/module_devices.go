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

// buildJoinedDevices returns ONLY currently online devices (local node + active
// PublicPeers with live heartbeat). Historical/offline members are intentionally
// not retained or displayed so 10,000+ transient devices never consume storage.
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
		if pp.PeerID == "" || !pp.Online || seen[pp.PeerID] {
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
			online: true,
		})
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

// devicesModule lists currently online devices with scrolling so the Network
// home screen stays compact even with thousands of peers.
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
func (*devicesModule) ItemCount(app *App) int { return len(buildJoinedDevices(app)) }

func (dm *devicesModule) Actions(app *App) []Action {
	return []Action{
		{
			ID: "devices.copy", Key: 'y',
			Label: func(m Messages) string { return m.ActCopyID },
			Desc: func(m Messages) string {
				return pickStr(m, "复制选中设备的节点 ID", "Copy selected device PeerID")
			},
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				list := buildJoinedDevices(app)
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
	hasItems := len(buildJoinedDevices(app)) > 0
	for _, a := range dm.Actions(app) {
		if a.ID == "devices.copy" && !hasItems {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (*devicesModule) FooterHint(_ *App, m Messages) string {
	return pickStr(m, "↑↓/滚轮 浏览在线设备 · 点击行复制节点 ID · 不保留历史离线设备 · 自动刷新中", "↑↓/Wheel scroll online devices · Click to copy PeerID · No history saved")
}

func (*devicesModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	list := buildJoinedDevices(app)

	title := fmt.Sprintf(" %s", fmt.Sprintf(m.DevicesTitleFmt, len(list)))
	stats := pickStr(m,
		fmt.Sprintf("  ● 当前在线 %d  ·  仅显示在线设备（不保存历史） · 自动刷新", len(list)),
		fmt.Sprintf("  ● %d online  ·  Live only (no history saved) · Auto-refresh", len(list)))
	lines := []string{
		ansiBold + ansiAccent + title + ansiReset + ansiMuted + stats + ansiReset,
		ansiMuted + truncate(strings.Repeat("─", max(10, w-2)), w) + ansiReset,
	}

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
		tag := dev.tag
		if dev.addr != "" {
			tag += " · " + dev.addr
		}
		maxIDW := max(12, w-displayWidth(tag)-10)
		row := fmt.Sprintf("%s●%s %s  %s[%s]%s", ansiGreen, ansiReset, truncate(dev.id, maxIDW), ansiMuted, tag, ansiReset)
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
		fmt.Sprintf("  显示 %d–%d / 共 %d 台在线设备 · 点击行复制节点 ID", start+1, end, len(list)),
		fmt.Sprintf("  Showing %d–%d of %d online devices · Click row to copy PeerID", start+1, end, len(list)))
	lines = append(lines, ansiMuted+truncate(pos, max(10, w-2))+ansiReset)
	return lines
}

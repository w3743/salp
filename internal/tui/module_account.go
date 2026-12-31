package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// accountModule provides a dedicated Account Settings screen for managing the
// root human AccountIdentity, recovery code backup, device certificate issuing
// and binding, and sub-device revocations.
type accountModule struct{}

func (*accountModule) ID() string { return "account" }
func (*accountModule) Title(m Messages) string {
	if strings.Contains(m.LangBadge, "中文") {
		return "账户"
	}
	return "Account"
}
func (*accountModule) SlashName() string { return "/account" }

func (*accountModule) Refresh(ctx context.Context, app *App) {
	if st, err := app.client.Account(ctx); err == nil {
		app.account = st
	}
}

func (mod *accountModule) ItemCount(app *App) int {
	return len(mod.Actions(app))
}

func isZH(m Messages) bool {
	return strings.Contains(m.LangBadge, "中文")
}

func pickStr(m Messages, zh, en string) string {
	if isZH(m) {
		return zh
	}
	return en
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12] + "…"
	}
	return id
}

func (*accountModule) Actions(app *App) []Action {
	st := app.account
	actCreate := Action{
		ID:    "account.create",
		Key:   'c',
		Label: func(m Messages) string { return pickStr(m, "创建我的空间", "Create Space") },
		Desc: func(m Messages) string {
			return pickStr(m, "创建一个属于你的空间并自动接入本机", "Create your space and connect this device")
		},
		Slash: "/acc-create", Usage: "/acc-create <name> [device_name]",
		Fields: []FormField{
			{Key: "display_name", Label: func(m Messages) string { return pickStr(m, "空间昵称", "Display Name") }, Placeholder: func(Messages) string { return "Alice" }, Required: true},
			{Key: "device_name", Label: func(m Messages) string { return pickStr(m, "本机设备名", "Device Name") }, Placeholder: func(m Messages) string { return pickStr(m, "家里电脑", "My Laptop") }},
		},
		Run: func(ctx context.Context, app *App, v map[string]string) error {
			out, err := app.client.AccountCreate(ctx, v["display_name"], v["device_name"])
			if err != nil {
				return err
			}
			if code, ok := out["recovery_code"].(string); ok {
				app.lastRecoveryCode = code
			}

			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), "空间已创建，请用「复制恢复码」备份", "Space created. Use Copy Recovery Code to back it up."), false)
			return nil
		},
	}
	actRecover := Action{
		ID:    "account.recover",
		Key:   'r',
		Label: func(m Messages) string { return pickStr(m, "恢复码找回", "Recover Space") },
		Desc: func(m Messages) string {
			return pickStr(m, "用恢复码找回空间并重新接入本机", "Recover your space from a recovery code")
		},
		Slash: "/acc-recover", Usage: "/acc-recover <recovery_code> [name]",
		Fields: []FormField{
			{Key: "recovery_code", Label: func(m Messages) string {
				return pickStr(m, "空间恢复码", "Recovery Code")
			}, Placeholder: func(Messages) string { return "SALP-ACC1-..." }, Required: true},
			{Key: "display_name", Label: func(m Messages) string { return pickStr(m, "空间昵称", "Display Name") }, Placeholder: func(Messages) string { return "Alice" }},
			{Key: "device_name", Label: func(m Messages) string { return pickStr(m, "新设备名", "Device Name") }, Placeholder: func(m Messages) string { return pickStr(m, "重装后的电脑", "Reinstalled PC") }},
		},
		Run: func(ctx context.Context, app *App, v map[string]string) error {
			out, err := app.client.AccountRecover(ctx, v["recovery_code"], v["display_name"], v["device_name"])
			if err != nil {
				return err
			}
			app.lastRecoveryCode = ""
			if raw, err := json.Marshal(out); err == nil {
				app.lastAccountOut = string(raw)
				app.lastOutput = app.lastAccountOut
			}
			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), "空间已恢复并重新接入本机", "Space recovered and device connected"), false)
			return nil
		},
	}
	actIssue := Action{
		ID:    "account.issue",
		Key:   'i',
		Label: func(m Messages) string { return pickStr(m, "添加新设备", "Add Device") },
		Desc: func(m Messages) string {
			return pickStr(m, "为另一台设备生成加入通行码", "Create a join pass for another device")
		},
		Slash: "/acc-issue", Usage: "/acc-issue <device_code> <device_name> [days]",
		Fields: []FormField{
			{Key: "device_pubkey", Label: func(m Messages) string { return pickStr(m, "新设备识别码", "Device Code") }, Placeholder: func(m Messages) string {
				return pickStr(m, "在新设备上复制本机识别码", "Copy Device Code from the new device")
			}, Required: true},
			{Key: "device_name", Label: func(m Messages) string { return pickStr(m, "设备名称", "Device Name") }, Placeholder: func(m Messages) string { return pickStr(m, "随身笔记本", "Phone / Laptop") }, Required: true},
			{Key: "valid_days", Label: func(m Messages) string { return pickStr(m, "有效天数", "Valid Days") }, Default: "365"},
		},
		Run: func(ctx context.Context, app *App, v map[string]string) error {
			days := 365
			if s := strings.TrimSpace(v["valid_days"]); s != "" {
				if n, err := strconv.Atoi(s); err == nil && n > 0 {
					days = n
				}
			}
			out, err := app.client.AccountIssueDevice(ctx, v["device_pubkey"], v["device_name"], days)
			if err != nil {
				return err
			}
			certJSON := ""
			if cert, ok := out["cert"]; ok {
				if raw, err := json.Marshal(cert); err == nil {
					certJSON = string(raw)
				}
			}
			if certJSON == "" {
				raw, _ := json.Marshal(out)
				certJSON = string(raw)
			}
			app.lastAccountOut = certJSON
			app.lastOutput = certJSON
			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), "加入通行码已生成，请用「复制最近通行码」复制", "Join pass created. Use Copy Last Pass."), false)
			return nil
		},
	}
	actBind := Action{
		ID:    "account.bind",
		Key:   'b',
		Label: func(m Messages) string { return pickStr(m, "输入加入通行码", "Enter Join Pass") },
		Desc: func(m Messages) string {
			return pickStr(m, "粘贴另一台设备生成的加入通行码", "Paste the join pass issued by your space")
		},
		Slash: "/acc-bind", Usage: "/acc-bind <join_pass>",
		Fields: []FormField{
			{Key: "cert_json", Label: func(m Messages) string { return pickStr(m, "加入通行码", "Join Pass") }, Placeholder: func(m Messages) string { return pickStr(m, "粘贴通行码内容", "Paste join pass here") }, Required: true},
		},
		Run: func(ctx context.Context, app *App, v map[string]string) error {
			if _, err := app.client.AccountBindDevice(ctx, v["cert_json"]); err != nil {
				return err
			}
			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), "本机已成功加入空间", "This device has joined the space"), false)
			return nil
		},
	}
	actRevoke := Action{
		ID:    "account.revoke",
		Key:   'x',
		Label: func(m Messages) string { return pickStr(m, "移除旧设备", "Remove Device") },
		Desc: func(m Messages) string {
			return pickStr(m, "移除丢失或不再使用的设备", "Remove a lost or retired device")
		},
		Slash: "/acc-revoke", Usage: "/acc-revoke <device_id> [reason]",
		Fields: []FormField{
			{Key: "peer_id", Label: func(m Messages) string { return pickStr(m, "设备编号", "Device ID") }, Placeholder: func(m Messages) string { return pickStr(m, "从设备列表中复制", "Copy from Devices list") }, Required: true},
			{Key: "reason", Label: func(m Messages) string { return pickStr(m, "移除原因", "Reason") }, Placeholder: func(m Messages) string { return pickStr(m, "设备丢失 / 重装", "Lost / reinstalled") }},
		},
		Run: func(ctx context.Context, app *App, v map[string]string) error {
			out, err := app.client.AccountRevokeDevice(ctx, v["peer_id"], v["reason"])
			if err != nil {
				return err
			}
			if raw, err := json.Marshal(out); err == nil {
				app.lastAccountOut = string(raw)
				app.lastOutput = app.lastAccountOut
			}
			app.Refresh(ctx)
			app.setToast(pickStr(app.lang.Catalog(), "已移除该设备", "Device removed"), false)
			return nil
		},
	}
	actCopy := Action{
		ID:  "account.copy",
		Key: 'y',
		Label: func(m Messages) string {
			if app.lastRecoveryCode != "" {
				return pickStr(m, "复制恢复码", "Copy Recovery Code")
			}
			return pickStr(m, "复制本机识别码", "Copy Device Code")
		},
		Desc: func(m Messages) string {
			return pickStr(m, "有新恢复码时复制恢复码，否则复制本机识别码", "Copy recovery code if shown, else copy device code")
		},
		Slash: "/acc-copy", Usage: "/acc-copy",
		Run: func(_ context.Context, app *App, _ map[string]string) error {
			if app.lastRecoveryCode != "" {
				app.copyText(app.lastRecoveryCode)
				return nil
			}
			app.copyText(app.account.DevicePubKey)
			return nil
		},
	}
	actCopyOut := Action{
		ID:    "account.copyout",
		Key:   'p',
		Label: func(m Messages) string { return pickStr(m, "复制最近通行码", "Copy Last Pass") },
		Desc: func(m Messages) string {
			return pickStr(m, "复制最近生成的加入通行码或移除记录", "Copy the last generated join pass or removal record")
		},
		Slash: "/acc-copyout", Usage: "/acc-copyout",
		Run: func(_ context.Context, app *App, _ map[string]string) error {
			app.copyText(app.lastAccountOut)
			return nil
		},
	}
	actClearCode := Action{
		ID:    "account.clearcode",
		Key:   'k',
		Label: func(m Messages) string { return pickStr(m, "隐藏恢复码", "Clear Code") },
		Desc: func(m Messages) string {
			return pickStr(m, "备份完成后清除屏幕上的临时恢复码", "Clear the one-time recovery code from screen")
		},
		Slash: "/acc-clear", Usage: "/acc-clear",
		Run: func(_ context.Context, app *App, _ map[string]string) error {
			app.lastRecoveryCode = ""
			app.setToast(pickStr(app.lang.Catalog(), "已从屏幕清除恢复码", "Recovery code cleared from screen"), false)
			return nil
		},
	}

	var acts []Action
	switch {
	case !st.HasAccount && !st.Bound:
		acts = append(acts, actCreate, actRecover, actBind)
		if app.lastRecoveryCode != "" || st.DevicePubKey != "" {
			acts = append(acts, actCopy)
		}
		if app.lastRecoveryCode != "" {
			acts = append(acts, actClearCode)
		}
	case st.HasAccount:
		if app.lastRecoveryCode != "" {
			acts = append(acts, actCopy, actClearCode)
		}
		acts = append(acts, actIssue, actRevoke)
		if app.lastAccountOut != "" {
			acts = append(acts, actCopyOut)
		}
		if app.lastRecoveryCode == "" && st.DevicePubKey != "" {
			acts = append(acts, actCopy)
		}
		acts = append(acts, actRecover)
	default: // !st.HasAccount && st.Bound
		if st.DevicePubKey != "" {
			acts = append(acts, actCopy)
		}
		acts = append(acts, actBind, actRecover)
		if app.lastRecoveryCode != "" {
			acts = append(acts, actClearCode)
		}
	}
	return acts
}

func (mod *accountModule) BarActions(app *App) []Action {
	if app.lastRecoveryCode == "" && app.account.DevicePubKey == "" {
		return nil
	}
	for _, act := range mod.Actions(app) {
		if act.ID == "account.copy" {
			return []Action{act}
		}
	}
	return nil
}

func (*accountModule) FooterHint(_ *App, m Messages) string {
	return pickStr(m, "↑↓ 切换层级/选操作 · ←→ 切页签/按钮 · Enter 确认 · 鼠标点击 · Ctrl+C 退出", "↑↓ Layer/Select · ←→ Tabs/Buttons · Enter Confirm · Click · Ctrl+C Quit")
}

func (mod *accountModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	st := app.account
	if w < 20 {
		w = 20
	}
	header := make([]string, 0, 2)
	title := pickStr(m, "我的空间与设备", "My Space & Devices")
	header = append(header, truncate(ansiBold+ansiAccent+" "+title+ansiReset, w))

	accStatus := ansiYellow + pickStr(m, "尚未创建或加入空间", "No space on this device yet") + ansiReset
	if st.HasAccount {
		name := st.DisplayName
		if name == "" {
			name = "-"
		}
		accStatus = ansiGreen + pickStr(m, "已登录我的空间", "Space unlocked") + ansiReset +
			"  " + ansiBold + name + ansiReset + "  " + ansiMuted + "(" + shortID(st.AccountID) + ")" + ansiReset
	} else if st.Bound && st.AccountID != "" {
		accStatus = ansiGreen + pickStr(m, "已加入空间", "Joined space") + ansiReset +
			"  " + ansiMuted + "(" + shortID(st.AccountID) + ")" + ansiReset
	}
	if st.Bound && st.DeviceName != "" {
		accStatus += "  " + ansiMuted + st.DeviceName + ansiReset
	}
	header = append(header, truncate(" "+accStatus, w))
	headerRows := len(header)

	type bodyRow struct {
		text  string
		x1    int
		x2    int
		onHit func(ctx context.Context)
	}
	var rowsList []bodyRow
	addRow := func(s string, onHit func(ctx context.Context)) {
		rowsList = append(rowsList, bodyRow{text: s, x1: 1, x2: w, onHit: onHit})
	}

	buttons := mod.Actions(app)
	sel := app.selectedIndex("account")
	if len(buttons) == 0 {
		sel = 0
	} else if sel < 0 {
		sel = 0
	} else if sel >= len(buttons) {
		sel = len(buttons) - 1
	}
	app.selIdx["account"] = sel

	for i, action := range buttons {
		idx := i
		actCopy := action
		label := action.Label(m)
		style, marker := ansiKeyBadge, "   "
		if i == sel {
			style, marker = ansiAccentBg, " ▸ "
		}
		rowsList = append(rowsList, bodyRow{
			text: marker + style + "[ " + label + " ]" + ansiReset,
			x1:   4,
			x2:   min(w, 7+displayWidth(label)),
			onHit: func(ctx context.Context) {
				app.selIdx["account"] = idx
				app.triggerAction(ctx, actCopy)
			},
		})
	}
	addRow("", nil)

	devStatus := ansiYellow + pickStr(m, "尚未加入空间", "Not joined to a space") + ansiReset
	if st.Bound {
		exp := ""
		if st.CertExpiresAt > 0 {
			exp = " · " + pickStr(m, "到期 ", "exp ") + time.Unix(st.CertExpiresAt, 0).Format("2006-01-02")
		}
		devName := st.DeviceName
		if devName == "" {
			devName = pickStr(m, "未命名设备", "Unnamed")
		}
		devStatus = ansiGreen + pickStr(m, "已加入", "Joined") + ansiReset +
			" · " + ansiBold + devName + ansiReset + ansiMuted + exp + ansiReset
	}
	addRow(" "+pickStr(m, "本机状态: ", "Device:   ")+devStatus, nil)

	peerID := st.DevicePeerID
	if peerID == "" {
		peerID = app.status.PeerID
	}
	if peerID != "" {
		pid := peerID
		addRow(" "+pickStr(m, "设备编号: ", "Device ID:   ")+ansiMuted+pid+ansiReset, func(_ context.Context) {
			app.copyText(pid)
		})
	} else {
		addRow(" "+pickStr(m, "设备编号: ", "Device ID:   ")+ansiMuted+"-"+ansiReset, nil)
	}
	if st.DevicePubKey != "" {
		pub := st.DevicePubKey
		addRow(" "+pickStr(m, "本机识别码: ", "Device Code: ")+ansiMuted+pub+ansiReset, func(_ context.Context) {
			app.copyText(pub)
		})
	}

	// One-time recovery code banner (only shown right after creation)
	if app.lastRecoveryCode != "" {
		rc := app.lastRecoveryCode
		copyRC := func(_ context.Context) { app.copyText(rc) }
		addRow(ansiBold+ansiYellow+" "+pickStr(m, "⚠ 一次性恢复码（请立即离线备份，关闭后不再显示）:", "⚠ One-time Recovery Code (save offline now — shown once):")+ansiReset, nil)
		addRow("   "+ansiBold+ansiGreen+rc+ansiReset, copyRC)
		addRow("   "+ansiMuted+pickStr(m, "点击恢复码即可复制 · 备份好后选择「隐藏恢复码」", "Click code to copy · Clear once saved")+ansiReset, copyRC)
	}

	// Revoked devices (always shown so users know the list exists even when empty)
	addRow("", nil)
	addRow(ansiBold+fmt.Sprintf(" "+pickStr(m, "已移除设备 (%d)", "Removed Devices (%d)"), len(st.Revocations))+ansiReset, nil)
	if len(st.Revocations) == 0 {
		addRow("  "+ansiMuted+pickStr(m, "暂无已移除设备（可使用上方「移除旧设备」加入此列表）", "No removed devices yet (use Remove Device above to add one)")+ansiReset, nil)
	} else {
		for _, rev := range st.Revocations {
			reason := rev.Reason
			if reason == "" {
				reason = "-"
			}
			revPeer := rev.PeerID
			addRow(fmt.Sprintf("  %s#%d%s %s  %s%s%s", ansiMuted, rev.Seq, ansiReset, shortID(rev.PeerID), ansiMuted, reason, ansiReset), func(_ context.Context) {
				app.copyText(revPeer)
			})
		}
	}

	// Last issued cert / revocation output preview
	if app.lastAccountOut != "" {
		lastOut := app.lastAccountOut
		copyOut := func(_ context.Context) { app.copyText(lastOut) }
		addRow("", nil)
		addRow(ansiBold+" "+pickStr(m, "最近生成的通行码:", "Last Issued Pass:")+ansiReset, copyOut)
		addRow("  "+ansiMuted+truncate(lastOut, max(10, w-4))+ansiReset, copyOut)
	}

	rows := max(0, h-headerRows)
	app.accountScroll = min(app.accountScroll, max(0, len(rowsList)-rows))
	out := append(make([]string, 0, h), header...)
	for j := app.accountScroll; j < min(app.accountScroll+rows, len(rowsList)); j++ {
		item := rowsList[j]
		if item.onHit != nil {
			app.addBodyHit(len(out), item.x1, item.x2, item.onHit)
		}
		out = append(out, truncate(item.text, w))
	}
	for len(out) < h {
		out = append(out, "")
	}
	return out
}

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
	return []Action{
		{
			ID:    "account.create",
			Key:   'c',
			Label: func(m Messages) string { return pickStr(m, "创建主账户", "Create Account") },
			Desc: func(m Messages) string {
				return pickStr(m, "创建统一主账户并自动绑定本机", "Create a root account and bind this device")
			},
			Slash: "/acc-create", Usage: "/acc-create <name> [device_name]",
			Fields: []FormField{
				{Key: "display_name", Label: func(m Messages) string { return pickStr(m, "昵称 / 姓名", "Display Name") }, Placeholder: func(Messages) string { return "Alice" }, Required: true},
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
				app.setToast(pickStr(app.lang.Catalog(), "主账户已创建，请用「复制恢复码」按钮备份", "Account created. Use Copy Recovery Code to back it up."), false)
				return nil
			},
		},
		{
			ID:    "account.recover",
			Key:   'r',
			Label: func(m Messages) string { return pickStr(m, "恢复码恢复", "Recover Account") },
			Desc: func(m Messages) string {
				return pickStr(m, "用恢复码找回主账户并重新绑定本机", "Recover your root account from a recovery code")
			},
			Slash: "/acc-recover", Usage: "/acc-recover <recovery_code> [name]",
			Fields: []FormField{
				{Key: "recovery_code", Label: func(m Messages) string {
					return pickStr(m, "恢复码 (SALP-ACC1-...)", "Recovery Code (SALP-ACC1-...)")
				}, Placeholder: func(Messages) string { return "SALP-ACC1-..." }, Required: true},
				{Key: "display_name", Label: func(m Messages) string { return pickStr(m, "昵称", "Display Name") }, Placeholder: func(Messages) string { return "Alice" }},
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
				app.setToast(pickStr(app.lang.Catalog(), "主账户已恢复并重新绑定本机", "Account recovered and device bound"), false)
				return nil
			},
		},
		{
			ID:    "account.issue",
			Key:   'i',
			Label: func(m Messages) string { return pickStr(m, "签发新设备", "Issue Device Cert") },
			Desc: func(m Messages) string {
				return pickStr(m, "为另一台设备签发账户授权证书", "Sign a DeviceCert for another device")
			},
			Slash: "/acc-issue", Usage: "/acc-issue <device_pubkey> <device_name> [days]",
			Fields: []FormField{
				{Key: "device_pubkey", Label: func(m Messages) string { return pickStr(m, "新设备公钥", "Device Public Key") }, Placeholder: func(Messages) string { return "base64url ed25519 pubkey" }, Required: true},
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
				app.setToast(pickStr(app.lang.Catalog(), "设备证书已签发，请用「复制最近凭证」按钮", "Device cert issued. Use Copy Last Output."), false)
				return nil
			},
		},
		{
			ID:    "account.bind",
			Key:   'b',
			Label: func(m Messages) string { return pickStr(m, "绑定设备证书", "Bind Device Cert") },
			Desc: func(m Messages) string {
				return pickStr(m, "导入主账户签发的 DeviceCert JSON", "Import a signed DeviceCert JSON for this device")
			},
			Slash: "/acc-bind", Usage: "/acc-bind <cert_json>",
			Fields: []FormField{
				{Key: "cert_json", Label: func(m Messages) string { return pickStr(m, "设备证书 JSON", "DeviceCert JSON") }, Placeholder: func(Messages) string { return `{"v":1,...}` }, Required: true},
			},
			Run: func(ctx context.Context, app *App, v map[string]string) error {
				if _, err := app.client.AccountBindDevice(ctx, v["cert_json"]); err != nil {
					return err
				}
				app.Refresh(ctx)
				app.setToast(pickStr(app.lang.Catalog(), "本机已成功绑定到主账户", "This device is now bound to the account"), false)
				return nil
			},
		},
		{
			ID:    "account.revoke",
			Key:   'x',
			Label: func(m Messages) string { return pickStr(m, "吊销旧设备", "Revoke Device") },
			Desc: func(m Messages) string {
				return pickStr(m, "吊销丢失或废弃的子设备 PeerID", "Revoke a lost or retired sub-device PeerID")
			},
			Slash: "/acc-revoke", Usage: "/acc-revoke <peer_id> [reason]",
			Fields: []FormField{
				{Key: "peer_id", Label: func(m Messages) string { return pickStr(m, "旧设备 PeerID", "Device PeerID") }, Placeholder: func(Messages) string { return "32-char hex peer id" }, Required: true},
				{Key: "reason", Label: func(m Messages) string { return pickStr(m, "吊销原因", "Reason") }, Placeholder: func(m Messages) string { return pickStr(m, "设备丢失 / 重装", "Lost / reinstalled") }},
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
				app.setToast(pickStr(app.lang.Catalog(), "已签发设备吊销记录", "Device revocation signed and saved"), false)
				return nil
			},
		},
		{
			ID:  "account.copy",
			Key: 'y',
			Label: func(m Messages) string {
				if app.lastRecoveryCode != "" {
					return pickStr(m, "复制恢复码", "Copy Recovery Code")
				}
				return pickStr(m, "复制本机公钥", "Copy Device Public Key")
			},
			Desc: func(m Messages) string {
				return pickStr(m, "有新恢复码时复制恢复码，否则复制本机公钥", "Copy recovery code if shown, else copy device public key")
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
		},
		{
			ID:    "account.copyout",
			Key:   'p',
			Label: func(m Messages) string { return pickStr(m, "复制最近凭证", "Copy Last Output") },
			Desc: func(m Messages) string {
				return pickStr(m, "复制上次签发的设备证书或吊销记录", "Copy the last issued cert or revocation JSON")
			},
			Slash: "/acc-copyout", Usage: "/acc-copyout",
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.copyText(app.lastAccountOut)
				return nil
			},
		},
		{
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
		},
	}
}

func (mod *accountModule) Render(app *App, w, h int) []string {
	m := app.lang.Catalog()
	st := app.account
	if w < 20 {
		w = 20
	}
	lines := make([]string, 0, h)
	add := func(s string) {
		if len(lines) < h {
			lines = append(lines, truncate(s, w))
		}
	}

	// Section 1: Account overview card
	title := pickStr(m, "账户与多设备设置", "Account & Multi-Device Settings")
	add(ansiBold + ansiAccent + " " + title + ansiReset)
	add(ansiMuted + " " + pickStr(m, "↑↓ 选择 · Enter / 点击操作 · PgUp/PgDn 翻页", "↑↓ select · Enter / click · PgUp/PgDn scroll") + ansiReset)

	accStatus := ansiYellow + pickStr(m, "未创建 / 未恢复主账户", "No root account on this device") + ansiReset
	if st.HasAccount {
		name := st.DisplayName
		if name == "" {
			name = "-"
		}
		accStatus = ansiGreen + pickStr(m, "已持有主账户", "Root account loaded") + ansiReset +
			"  " + ansiBold + name + ansiReset + "  " + ansiMuted + "(" + shortID(st.AccountID) + ")" + ansiReset
	} else if st.Bound && st.AccountID != "" {
		accStatus = ansiGreen + pickStr(m, "已通过证书绑定主账户", "Bound via DeviceCert") + ansiReset +
			"  " + ansiMuted + "(" + shortID(st.AccountID) + ")" + ansiReset
	}
	if st.Bound {
		accStatus += "  " + ansiMuted + st.DeviceName + ansiReset
	}
	add(" " + accStatus)
	header := lines
	headerRows := len(header)
	lines = nil
	buttons := mod.Actions(app)
	for i, action := range buttons {
		style, marker := ansiKeyBadge, "   "
		if i == app.selectedIndex("account") {
			style, marker = ansiAccentBg, " ▸ "
		}
		lines = append(lines, marker+style+"[ "+action.Label(m)+" ]"+ansiReset)
	}
	add = func(s string) { lines = append(lines, s) }
	add("")

	devStatus := ansiYellow + pickStr(m, "未绑定设备证书", "No DeviceCert bound") + ansiReset
	if st.Bound {
		exp := ""
		if st.CertExpiresAt > 0 {
			exp = " · " + pickStr(m, "到期 ", "exp ") + time.Unix(st.CertExpiresAt, 0).Format("2006-01-02")
		}
		devName := st.DeviceName
		if devName == "" {
			devName = pickStr(m, "未命名设备", "Unnamed")
		}
		devStatus = ansiGreen + pickStr(m, "已绑定", "Bound") + ansiReset +
			" · " + ansiBold + devName + ansiReset + ansiMuted + exp + ansiReset
	}
	add(" " + pickStr(m, "本机状态: ", "Device:   ") + devStatus)

	peerID := st.DevicePeerID
	if peerID == "" {
		peerID = app.status.PeerID
	}
	add(" " + pickStr(m, "PeerID:   ", "PeerID:   ") + ansiMuted + peerID + ansiReset)
	if st.DevicePubKey != "" {
		add(" " + pickStr(m, "配对公钥: ", "PubKey:   ") + ansiMuted + st.DevicePubKey + ansiReset)
	}

	// Section 2: One-time recovery code banner (only shown right after creation)
	if app.lastRecoveryCode != "" {
		add(ansiBold + ansiYellow + " " + pickStr(m, "⚠ 一次性恢复码（请立即离线备份，关闭后不再显示）:", "⚠ One-time Recovery Code (save offline now — shown once):") + ansiReset)
		add("   " + ansiBold + ansiGreen + app.lastRecoveryCode + ansiReset)
		add("   " + ansiMuted + pickStr(m, "请先复制备份，再点「隐藏恢复码」", "Copy the code before choosing Clear Code") + ansiReset)
	}

	// Section 4: Revoked devices
	if len(st.Revocations) > 0 {
		add("")
		add(ansiBold + fmt.Sprintf(" "+pickStr(m, "已吊销设备 (%d)", "Revoked Devices (%d)"), len(st.Revocations)) + ansiReset)
		for _, rev := range st.Revocations {
			reason := rev.Reason
			if reason == "" {
				reason = "-"
			}
			add(fmt.Sprintf("  %s#%d%s %s  %s%s%s", ansiMuted, rev.Seq, ansiReset, shortID(rev.PeerID), ansiMuted, reason, ansiReset))
		}
	}

	// Section 5: Last issued cert / revocation output preview
	if app.lastAccountOut != "" {
		add("")
		add(ansiBold + " " + pickStr(m, "最近生成的凭证 / 输出:", "Last Issued Output:") + ansiReset)
		add("  " + ansiMuted + truncate(app.lastAccountOut, max(10, w-4)) + ansiReset)
	}

	rows := max(0, h-headerRows)
	app.accountScroll = min(app.accountScroll, max(0, len(lines)-rows))
	out := append(make([]string, 0, h), header...)
	for j := app.accountScroll; j < min(app.accountScroll+rows, len(lines)); j++ {
		if j < len(buttons) {
			i := j
			label := buttons[i].Label(m)
			app.addBodyHit(len(out), 4, min(w, 7+displayWidth(label)), func(ctx context.Context) {
				app.selIdx["account"] = i
				app.triggerAction(ctx, buttons[i])
			})
		}
		out = append(out, truncate(lines[j], w))
	}
	for len(out) < h {
		out = append(out, "")
	}
	return out
}

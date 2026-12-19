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

func (*accountModule) ItemCount(app *App) int {
	return len(app.account.Revocations)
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
				if raw, err := json.Marshal(out); err == nil {
					app.lastAccountOut = string(raw)
					app.lastOutput = app.lastAccountOut
				}
				app.Refresh(ctx)
				app.setToast(pickStr(app.lang.Catalog(), "主账户已创建，请按 y 立即复制并保存恢复码", "Account created — press y to copy and save your recovery code"), false)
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
				app.setToast(pickStr(app.lang.Catalog(), "已签发设备证书，按 p 复制发给新设备绑定", "Device cert issued — press p to copy for binding"), false)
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
			ID:    "account.copy",
			Key:   'y',
			Label: func(m Messages) string { return pickStr(m, "复制恢复码/公钥", "Copy Code/PubKey") },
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
			Label: func(m Messages) string { return pickStr(m, "复制证书/输出", "Copy Last Cert") },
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

func (*accountModule) Render(app *App, w, h int) []string {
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
	add(ansiMuted + " " + strings.Repeat("─", max(4, w-2)) + ansiReset)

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
	add(" " + pickStr(m, "主账户:   ", "Account:  ") + accStatus)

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
		add(" " + pickStr(m, "配对公钥: ", "PubKey:   ") + ansiMuted + st.DevicePubKey + ansiReset +
			ansiAccent + pickStr(m, "  [按 y 复制]", "  [y to copy]") + ansiReset)
	}

	// Section 2: One-time recovery code banner (only shown right after creation)
	if app.lastRecoveryCode != "" {
		add("")
		add(ansiBold + ansiYellow + " " + pickStr(m, "⚠ 一次性恢复码（请立即离线备份，关闭后不再显示）:", "⚠ One-time Recovery Code (save offline now — shown once):") + ansiReset)
		add("   " + ansiBold + ansiGreen + app.lastRecoveryCode + ansiReset)
		add("   " + ansiMuted + pickStr(m, "按 y 复制恢复码 · 备份好后按 k 从屏幕隐藏", "Press y to copy · Press k to clear once saved") + ansiReset)
	}

	// Section 3: Guided quick-start steps for usability
	add("")
	add(ansiBold + " " + pickStr(m, "使用指引", "Quick Guide") + ansiReset)
	if !st.HasAccount && !st.Bound {
		add("  " + pickStr(m, "1. 首次使用：按 c 创建主账户，保存屏幕上的恢复码。", "1. First time: press c to create a root account and save the recovery code."))
		add("  " + pickStr(m, "2. 卸载重装：按 r 输入恢复码，恢复同一个账户 ID。", "2. Reinstall: press r with your recovery code to restore the same AccountID."))
		add("  " + pickStr(m, "3. 添加副机：按 y 复制本机公钥 → 在主机按 i 签发证书 → 本机按 b 绑定。", "3. Secondary device: press y to copy pubkey -> issue on primary (i) -> bind here (b)."))
	} else if st.HasAccount {
		add("  " + pickStr(m, "• 添加新设备：让新设备复制配对公钥 → 本机按 i 签发证书 → 按 p 复制发给新设备绑定。", "• Add device: copy new device pubkey -> press i to issue -> press p to copy cert."))
		add("  " + pickStr(m, "• 旧设备丢失/重装：按 x 输入旧设备 PeerID 进行吊销。", "• Lost/reinstalled device: press x with old PeerID to revoke it."))
	} else {
		add("  " + pickStr(m, "• 本机作为子设备运行，不保存主账户根密钥（更安全）。", "• Running as a bound sub-device without storing the root account key."))
		add("  " + pickStr(m, "• 如需管理其他设备或吊销，请在主设备操作或按 r 用恢复码恢复。", "• To manage or revoke devices, use your primary device or press r to recover."))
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
		add(ansiBold + " " + pickStr(m, "最近生成的凭证 / 输出 [按 p 复制]:", "Last Issued Output [press p to copy]:") + ansiReset)
		add("  " + ansiMuted + truncate(app.lastAccountOut, max(10, w-4)) + ansiReset)
	}

	for len(lines) < h {
		lines = append(lines, "")
	}
	return lines
}

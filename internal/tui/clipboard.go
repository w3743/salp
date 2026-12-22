package tui

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// copyToClipboard writes text via both OSC 52 (works in Windows Terminal / modern terminals / SSH)
// and native OS clipboard utilities (clip / pbcopy / wl-copy / xclip / xsel) when available.
func copyToClipboard(termOut io.Writer, text string) error {
	if text == "" {
		return errors.New("nothing to copy")
	}
	// 1. Emit OSC 52 escape sequence for terminal-native clipboard integration.
	if termOut != nil {
		enc := base64.StdEncoding.EncodeToString([]byte(text))
		_, _ = io.WriteString(termOut, "\x1b]52;c;"+enc+"\x07")
	}
	// 2. Best-effort OS clipboard command so Ctrl+V works even in older terminals.
	var candidates [][]string
	switch runtime.GOOS {
	case "windows":
		candidates = [][]string{{"clip"}}
	case "darwin":
		candidates = [][]string{{"pbcopy"}}
	default:
		candidates = [][]string{
			{"wl-copy"},
			{"xclip", "-selection", "clipboard"},
			{"xsel", "--clipboard", "--input"},
		}
	}
	for _, argv := range candidates {
		path, err := exec.LookPath(argv[0])
		if err != nil {
			continue
		}
		cmd := exec.Command(path, argv[1:]...)
		cmd.Stdin = bytes.NewBufferString(text)
		if cmd.Run() == nil {
			return nil
		}
	}
	return nil
}

func isImageFileExt(p string) bool {
	switch strings.ToLower(filepath.Ext(strings.Trim(strings.TrimSpace(p), `"'`))) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp":
		return true
	}
	return false
}

// readClipboardImage attempts to read an image (or image file drop) from the OS
// clipboard into a file path. When temp is true, the caller should remove the file.
func readClipboardImage(ctx context.Context) (imgPath string, temp bool, err error) {
	switch runtime.GOOS {
	case "windows":
		tmpPath := filepath.Join(os.TempDir(), "salp-paste-"+time.Now().Format("20060102150405.000")+".png")
		ps := `Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; ` +
			`if ([System.Windows.Forms.Clipboard]::ContainsImage()) { ` +
			`$img = [System.Windows.Forms.Clipboard]::GetImage(); ` +
			`$img.Save('` + strings.ReplaceAll(tmpPath, "'", "''") + `', [System.Drawing.Imaging.ImageFormat]::Png); ` +
			`$img.Dispose(); Write-Output 'TEMP:` + strings.ReplaceAll(tmpPath, "'", "''") + `'; exit 0 }; ` +
			`if ([System.Windows.Forms.Clipboard]::ContainsFileDropList()) { ` +
			`$files = [System.Windows.Forms.Clipboard]::GetFileDropList(); ` +
			`if ($files.Count -gt 0) { Write-Output ('FILE:' + $files[0]); exit 0 } }; ` +
			`exit 1`
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-STA", "-Command", ps)
		out, runErr := cmd.Output()
		if runErr != nil {
			return "", false, runErr
		}
		line := strings.TrimSpace(string(out))
		if strings.HasPrefix(line, "TEMP:") {
			return strings.TrimPrefix(line, "TEMP:"), true, nil
		}
		if strings.HasPrefix(line, "FILE:") {
			p := strings.TrimPrefix(line, "FILE:")
			if isImageFileExt(p) {
				return p, false, nil
			}
		}
		return "", false, errors.New("no image in clipboard")

	case "darwin":
		if path, e := exec.LookPath("pngpaste"); e == nil {
			tmpPath := filepath.Join(os.TempDir(), "salp-paste-"+time.Now().Format("20060102150405.000")+".png")
			if exec.CommandContext(ctx, path, tmpPath).Run() == nil {
				return tmpPath, true, nil
			}
		}
		return "", false, errors.New("no image in clipboard")

	default:
		for _, argv := range [][]string{
			{"wl-paste", "--type", "image/png"},
			{"xclip", "-selection", "clipboard", "-t", "image/png", "-o"},
		} {
			path, e := exec.LookPath(argv[0])
			if e != nil {
				continue
			}
			cmd := exec.CommandContext(ctx, path, argv[1:]...)
			data, runErr := cmd.Output()
			if runErr == nil && len(data) > 0 {
				tmpPath := filepath.Join(os.TempDir(), "salp-paste-"+time.Now().Format("20060102150405.000")+".png")
				if os.WriteFile(tmpPath, data, 0o600) == nil {
					return tmpPath, true, nil
				}
			}
		}
		return "", false, errors.New("no image in clipboard")
	}
}

func readClipboardText(ctx context.Context) (string, error) {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-STA", "-Command",
			`Add-Type -AssemblyName System.Windows.Forms; if ([System.Windows.Forms.Clipboard]::ContainsText()) { [System.Windows.Forms.Clipboard]::GetText() }`)
		out, err := cmd.Output()
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(out), "\r\n"), nil
	case "darwin":
		out, err := exec.CommandContext(ctx, "pbpaste").Output()
		return string(out), err
	default:
		for _, argv := range [][]string{
			{"wl-paste", "--no-newline"},
			{"xclip", "-selection", "clipboard", "-o"},
			{"xsel", "--clipboard", "--output"},
		} {
			path, e := exec.LookPath(argv[0])
			if e != nil {
				continue
			}
			if out, err := exec.CommandContext(ctx, path, argv[1:]...).Output(); err == nil {
				return string(out), nil
			}
		}
		return "", errors.New("clipboard text unavailable")
	}
}

func (a *App) handlePaste(ctx context.Context) {
	m := a.lang.Catalog()
	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	// In Group Messages view, Ctrl+V first tries sending a clipboard image (or copied image file).
	if a.onModule("chat") && a.groupTab == 0 {
		if c := a.activeConv(); c != nil && c.Kind == "group" {
			if imgPath, temp, err := readClipboardImage(pctx); err == nil && imgPath != "" {
				if temp {
					defer os.Remove(imgPath)
				}
				caption := strings.TrimSpace(string(a.input))
				if strings.HasPrefix(caption, "/") {
					caption = ""
				}
				if err := a.client.SendGroupImage(pctx, c.ID, imgPath, caption); err != nil {
					a.setToast(m.ErrPrefix+err.Error(), true)
					return
				}
				if caption != "" {
					a.input = nil
					a.cursor = 0
					a.cmdSel = 0
				}
				a.refreshIM(pctx)
				a.msgScroll = 0
				a.setToast(pickStr(m, "已粘贴并发送图片", "Pasted and sent image"), false)
				return
			}
		}
	}

	txt, err := readClipboardText(pctx)
	if err != nil || txt == "" {
		return
	}
	// If the user pasted a local image file path into a group chat, send it as an image directly.
	if a.onModule("chat") && a.groupTab == 0 {
		trimmed := strings.Trim(strings.TrimSpace(txt), `"'`)
		if c := a.activeConv(); c != nil && c.Kind == "group" && isImageFileExt(trimmed) {
			if fi, statErr := os.Stat(trimmed); statErr == nil && !fi.IsDir() {
				if err := a.client.SendGroupImage(pctx, c.ID, trimmed, ""); err != nil {
					a.setToast(m.ErrPrefix+err.Error(), true)
					return
				}
				a.refreshIM(pctx)
				a.msgScroll = 0
				a.setToast(pickStr(m, "已粘贴并发送图片", "Pasted and sent image"), false)
				return
			}
		}
	}
	// Otherwise paste single-line text into the input box.
	clean := strings.ReplaceAll(strings.ReplaceAll(txt, "\r", " "), "\n", " ")
	runes := []rune(clean)
	a.chatFocus = chatCompose
	next := make([]rune, 0, len(a.input)+len(runes))
	next = append(next, a.input[:a.cursor]...)
	next = append(next, runes...)
	next = append(next, a.input[a.cursor:]...)
	a.input = next
	a.cursor += len(runes)
	a.cmdSel = 0
}

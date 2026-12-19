package tui

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os/exec"
	"runtime"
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

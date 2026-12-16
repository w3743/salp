package autostart

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
)

const backend = "macos_launchagent"

func entryPath() (string, error) {
	d, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "Library", "LaunchAgents", "io.salp.desktop.plist"), nil
}
func renderEntry(args []string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>io.salp.desktop</string><key>RunAtLoad</key><true/><key>ProgramArguments</key><array>`)
	for _, a := range args {
		b.WriteString("<string>")
		_ = xml.EscapeText(&b, []byte(a))
		b.WriteString("</string>")
	}
	b.WriteString("</array></dict></plist>\n")
	return b.String()
}

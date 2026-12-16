package autostart

import (
	"os"
	"path/filepath"
	"strings"
)

const backend = "linux_xdg"

func entryPath() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "autostart", "salp-desktop.desktop"), nil
}
func renderEntry(args []string) string {
	var words []string
	// Exec syntax and the Desktop Entry value parser consume escapes separately.
	quote := strings.NewReplacer("\\", "\\\\\\\\", "\"", "\\\\\"", "$", "\\\\$", "`", "\\\\`", "%", "%%", "\t", "\\t")
	for _, a := range args {
		words = append(words, "\""+quote.Replace(a)+"\"")
	}
	return "[Desktop Entry]\nType=Application\nName=Salp\nTerminal=false\nExec=" + strings.Join(words, " ") + "\n"
}

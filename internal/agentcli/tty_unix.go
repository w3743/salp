//go:build linux || darwin

package agentcli

import (
	"golang.org/x/sys/unix"
	"io"
	"os"
)

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	_, e := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	return e == nil
}

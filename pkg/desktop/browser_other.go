//go:build !windows

package desktop

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
)

func OpenURL(raw string) error {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" || !address(u.Host) {
		return fmt.Errorf("invalid console URL")
	}
	command := "xdg-open"
	if runtime.GOOS == "darwin" {
		command = "open"
	}
	c := exec.Command(command, raw)
	if e = c.Start(); e != nil {
		return e
	}
	go c.Wait()
	return nil
}
func StartupError(e error) { fmt.Fprintln(os.Stderr, "salp:", e) }

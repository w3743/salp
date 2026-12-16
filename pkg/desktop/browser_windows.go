package desktop

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

func OpenURL(raw string) error {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" || !address(u.Host) {
		return fmt.Errorf("invalid console URL")
	}
	c := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", raw)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if e = c.Start(); e != nil {
		return e
	}
	go c.Wait()
	return nil
}

func StartupError(e error) {
	fmt.Fprintln(os.Stderr, "salp:", e)
	msg, err := syscall.UTF16PtrFromString("Salp 无法启动：\n" + e.Error())
	if err != nil {
		return
	}
	title, _ := syscall.UTF16PtrFromString("Salp")
	user32 := syscall.NewLazyDLL("user32.dll")
	_, _, _ = user32.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(title)), 0x10)
}

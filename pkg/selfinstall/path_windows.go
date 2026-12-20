//go:build windows

package selfinstall

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	envRegKey        = `Environment`
	hwndBroadcast    = 0xffff
	wmSettingChange  = 0x001a
	smtoAbortIfHung  = 0x0002
	envBroadcastWait = 1000
)

var (
	user32DLL             = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimout = user32DLL.NewProc("SendMessageTimeoutW")
)

func ensureDirOnUserPath(dir string) (bool, error) {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, envRegKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer key.Close()

	cur, _, err := key.GetStringValue("Path")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return false, fmt.Errorf("read user PATH: %w", err)
	}
	next, changed := addPathEntry(cur, dir, ";", true)
	if !changed {
		return false, nil
	}
	if err := key.SetExpandStringValue("Path", next); err != nil {
		return false, fmt.Errorf("update user PATH: %w", err)
	}
	broadcastEnvironmentChange()
	return true, nil
}

func removeDirFromUserPath(dir string) (bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, envRegKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer key.Close()

	cur, _, err := key.GetStringValue("Path")
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read user PATH: %w", err)
	}
	next, changed := removePathEntry(cur, dir, ";", true)
	if !changed {
		return false, nil
	}
	if err := key.SetExpandStringValue("Path", next); err != nil {
		return false, fmt.Errorf("update user PATH: %w", err)
	}
	broadcastEnvironmentChange()
	return true, nil
}

func broadcastEnvironmentChange() {
	envPtr, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = procSendMessageTimout.Call(
		uintptr(hwndBroadcast),
		uintptr(wmSettingChange),
		0,
		uintptr(unsafe.Pointer(envPtr)),
		uintptr(smtoAbortIfHung),
		uintptr(envBroadcastWait),
		uintptr(unsafe.Pointer(&result)),
	)
}

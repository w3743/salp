//go:build windows

package transport

import (
	"syscall"
	"unsafe"
)

// platformOnACPower reports the mains power state via GetSystemPowerStatus
// (SALP-L19: battery hosts should not be elected edge relay by default).
func platformOnACPower() *bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetSystemPowerStatus")
	var status [8]byte
	r1, _, _ := proc.Call(uintptr(unsafe.Pointer(&status[0])))
	if r1 == 0 {
		return nil
	}
	onAC := status[0] == 1
	return &onAC
}

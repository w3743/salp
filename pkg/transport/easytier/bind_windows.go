package easytier

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetTcpTable")

// An exclusive wildcard listener can yield WSAEACCES. Never treat a denied
// bind as a conflict without independent evidence from the IPv4 listener table.
func listenerOccupied(addr string, err error) bool {
	if errors.Is(err, windows.WSAEADDRINUSE) {
		return true
	}
	if !errors.Is(err, windows.WSAEACCES) || !strings.HasPrefix(addr, "tcp://") {
		return false
	}
	ep, e := netip.ParseAddrPort(strings.TrimPrefix(addr, "tcp://"))
	if e != nil || !ep.Addr().Is4() || ep.Port() == 0 {
		return false
	}
	size := uint32(4096)
	for attempt := 0; attempt < 3 && size >= 4 && size <= 4<<20; attempt++ {
		b := make([]byte, size)
		code, _, _ := getTCPTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		return code == 0 && size <= uint32(len(b)) && tableHasListener(b[:size], ep)
	}
	return false
}

// MIB_TCPTABLE starts with a DWORD count followed by five-DWORD MIB_TCPROWs.
// Address and port are in network byte order, state and count in host order.
func tableHasListener(b []byte, ep netip.AddrPort) bool {
	const rowSize = 20
	if len(b) < 4 {
		return false
	}
	count := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if count > uint32(len(b)/rowSize) {
		return false
	}
	for ; count > 0; count-- {
		if binary.LittleEndian.Uint32(b) == 2 && binary.BigEndian.Uint16(b[8:]) == ep.Port() {
			ip := netip.AddrFrom4([4]byte(b[4:8]))
			if ip.IsUnspecified() || ip == ep.Addr() {
				return true
			}
		}
		b = b[rowSize:]
	}
	return false
}

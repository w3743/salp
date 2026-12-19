package node

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Network List Manager interfaces derive from IDispatch. Slots follow netlistmgr.h.
type nlmObject struct{ methods *[19]uintptr }

func (o *nlmObject) release() { syscall.SyscallN(o.methods[2], uintptr(unsafe.Pointer(o))) }
func (o *nlmObject) read(slot int, out unsafe.Pointer) error {
	hr, _, _ := syscall.SyscallN(o.methods[slot], uintptr(unsafe.Pointer(o)), uintptr(out))
	if int32(hr) != 0 {
		return fmt.Errorf("NLM method %d: HRESULT %#x", slot, hr)
	}
	return nil
}

func connectionProfile(c *nlmObject) (windows.GUID, bool, error) {
	defer c.release()
	var id windows.GUID
	if err := c.read(12, unsafe.Pointer(&id)); err != nil {
		return id, false, err
	}
	var network *nlmObject
	if err := c.read(7, unsafe.Pointer(&network)); err != nil {
		return id, false, err
	}
	defer network.release()
	var category int32
	err := network.read(18, unsafe.Pointer(&category))
	return id, category == 1, err // NLM_NETWORK_CATEGORY_PRIVATE
}

func privateAdapters(ctx context.Context) (map[windows.GUID]bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE means this thread was already initialized in the same apartment.
	if err := windows.CoInitializeEx(0, 0); err != nil && err != syscall.Errno(1) {
		return nil, err
	}
	defer windows.CoUninitialize()
	class := windows.GUID{Data1: 0xdcb00c01, Data2: 0x570f, Data3: 0x4a9b, Data4: [8]byte{0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b}}
	iid := class
	iid.Data1 = 0xdcb00000
	var manager *nlmObject
	create := windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	hr, _, _ := create.Call(uintptr(unsafe.Pointer(&class)), 0, 1, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&manager)))
	if int32(hr) != 0 {
		return nil, fmt.Errorf("Network List Manager: HRESULT %#x", hr)
	}
	defer manager.release()
	var iter *nlmObject
	if err := manager.read(9, unsafe.Pointer(&iter)); err != nil {
		return nil, err
	}
	defer iter.release()
	result := make(map[windows.GUID]bool)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var c *nlmObject
		var count uint32
		hr, _, _ = syscall.SyscallN(iter.methods[8], uintptr(unsafe.Pointer(iter)), 1, uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&count)))
		if int32(hr) == 1 && count == 0 {
			return result, nil
		}
		if int32(hr) != 0 || count != 1 || c == nil {
			return nil, fmt.Errorf("NLM Next: HRESULT %#x", hr)
		}
		id, private, err := connectionProfile(c)
		if err != nil {
			return nil, err
		}
		_, duplicate := result[id]
		result[id] = private && !duplicate
	}
}

func desktopLANLinks(ctx context.Context) ([]desktopLANLink, error) {
	profiles, err := privateAdapters(ctx)
	if err != nil {
		return nil, err
	}
	nics, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var links []desktopLANLink
	for _, nic := range nics {
		if nic.Flags&net.FlagUp == 0 {
			continue
		}
		row := windows.MibIfRow2{InterfaceIndex: uint32(nic.Index)}
		if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
			return nil, err
		}
		// Bit zero is HardwareInterface in MIB_IF_ROW2.
		if row.InterfaceAndOperStatusFlags&1 == 0 || !profiles[row.InterfaceGuid] {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return nil, err
		}
		link := desktopLANLink{index: nic.Index, flags: nic.Flags, physical: true, privateProfile: true}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				link.addresses = append(link.addresses, prefix)
			}
		}
		links = append(links, link)
	}
	return links, nil
}

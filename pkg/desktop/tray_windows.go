package desktop

import (
	"context"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/w3743/salp/pkg/autostart"
)

const trayMessage = 0x8001

type windowClass struct {
	size, style                        uint32
	callback                           uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
	smallIcon                          uintptr
}
type winPoint struct{ x, y int32 }
type winMessage struct {
	hwnd           uintptr
	msg            uint32
	wparam, lparam uintptr
	time           uint32
	point          winPoint
	private        uint32
}
type notifyIcon struct {
	size               uint32
	hwnd               uintptr
	id, flags, message uint32
	icon               uintptr
	tip                [128]uint16
	state, stateMask   uint32
	info               [256]uint16
	version            uint32
	title              [64]uint16
	infoFlags          uint32
	guid               [16]byte
	balloonIcon        uintptr
}

func winText(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func RunTray(ctx context.Context, console string, startup autostart.Item, quit func()) error {
	if ctx.Err() != nil {
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	u := syscall.NewLazyDLL("user32.dll")
	k := syscall.NewLazyDLL("kernel32.dll")
	sh := syscall.NewLazyDLL("shell32.dll")
	notify := sh.NewProc("Shell_NotifyIconW")
	register := u.NewProc("RegisterClassExW")
	def := u.NewProc("DefWindowProcW")
	destroy := u.NewProc("DestroyWindow")
	post := u.NewProc("PostMessageW")
	postQuit := u.NewProc("PostQuitMessage")
	clipboard := func(hwnd uintptr) error {
		raw, e := syscall.UTF16FromString(console)
		if e != nil {
			return e
		}
		if ok, _, err := u.NewProc("OpenClipboard").Call(hwnd); ok == 0 {
			return err
		}
		defer u.NewProc("CloseClipboard").Call()
		free := k.NewProc("GlobalFree")
		buf, _, err := k.NewProc("GlobalAlloc").Call(0x42, uintptr(len(raw)*2))
		if buf == 0 {
			return err
		}
		owned := true
		defer func() {
			if owned {
				free.Call(buf)
			}
		}()
		p, _, err := k.NewProc("GlobalLock").Call(buf)
		if p == 0 {
			return err
		}
		syscall.NewLazyDLL("ntdll.dll").NewProc("RtlMoveMemory").Call(p, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)*2))
		k.NewProc("GlobalUnlock").Call(buf)
		if ok, _, err := u.NewProc("EmptyClipboard").Call(); ok == 0 {
			return err
		}
		if ok, _, err := u.NewProc("SetClipboardData").Call(13, buf); ok == 0 {
			return err
		}
		owned = false
		return nil
	}
	show := func(err error) {
		if err != nil {
			StartupError(err)
		}
	}
	var icon notifyIcon
	// Register the Explorer restart notification so it can recreate the icon.
	taskbar, _, _ := u.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(winText("TaskbarCreated"))))
	menu := func(hwnd uintptr) {
		h, _, _ := u.NewProc("CreatePopupMenu").Call()
		if h == 0 {
			return
		}
		defer u.NewProc("DestroyMenu").Call(h)
		appendMenu := u.NewProc("AppendMenuW")
		appendMenu.Call(h, 0, 1, uintptr(unsafe.Pointer(winText("打开控制台"))))
		state, err := startup.Status()
		var flags uintptr
		if state.Enabled {
			flags |= 8
		}
		if err != nil || !state.Supported {
			flags |= 1
		}
		appendMenu.Call(h, flags, 2, uintptr(unsafe.Pointer(winText("开机自启"))))
		appendMenu.Call(h, 0, 3, uintptr(unsafe.Pointer(winText("复制本地地址"))))
		appendMenu.Call(h, 0x800, 0, 0)
		appendMenu.Call(h, 0, 4, uintptr(unsafe.Pointer(winText("退出 Salp"))))
		var pt winPoint
		u.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
		u.NewProc("SetForegroundWindow").Call(hwnd)
		cmd, _, _ := u.NewProc("TrackPopupMenu").Call(h, 0x102, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
		post.Call(hwnd, 0, 0, 0)
		if ctx.Err() != nil {
			return
		}
		switch cmd {
		case 1:
			show(OpenURL(console))
		case 2:
			if state.Supported && err == nil {
				_, e := startup.Set(!state.Enabled)
				show(e)
			}
		case 3:
			show(clipboard(hwnd))
		case 4:
			quit()
		}
	}
	callback := syscall.NewCallback(func(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
		switch msg {
		case 0x10:
			u.NewProc("EndMenu").Call()
			destroy.Call(hwnd)
			return 0
		case 2:
			postQuit.Call(0)
			return 0
		case trayMessage:
			if ctx.Err() == nil {
				switch l & 0xffff {
				case 0x202, 0x203:
					show(OpenURL(console))
				case 0x205, 0x7b:
					menu(hwnd)
				}
			}
			return 0
		default:
			if taskbar != 0 && uintptr(msg) == taskbar {
				notify.Call(0, uintptr(unsafe.Pointer(&icon)))
				return 0
			}
		}
		r, _, _ := def.Call(hwnd, uintptr(msg), w, l)
		return r
	})
	instance, _, e := k.NewProc("GetModuleHandleW").Call(0)
	if instance == 0 {
		return fmt.Errorf("tray module handle: %w", e)
	}
	name := winText("SalpDesktopTray")
	class := windowClass{callback: callback, instance: instance, name: name}
	class.size = uint32(unsafe.Sizeof(class))
	if atom, _, err := register.Call(uintptr(unsafe.Pointer(&class))); atom == 0 {
		return fmt.Errorf("register Salp tray window: %w", err)
	}
	defer u.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(name)), instance)
	hwnd, _, err := u.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(winText("Salp"))), 0, 0, 0, 0, 0, 0, 0, instance, 0)
	if hwnd == 0 {
		return fmt.Errorf("create Salp tray window: %w", err)
	}
	defer destroy.Call(hwnd)
	trayIcon, _, err := u.NewProc("LoadIconW").Call(0, 32512)
	if trayIcon == 0 {
		return fmt.Errorf("load Salp tray icon: %w", err)
	}
	icon = notifyIcon{size: uint32(unsafe.Sizeof(icon)), hwnd: hwnd, id: 1, flags: 7, message: trayMessage, icon: trayIcon}
	tip, _ := syscall.UTF16FromString("Salp 控制台（点击打开）")
	copy(icon.tip[:], tip)
	if ok, _, err := notify.Call(0, uintptr(unsafe.Pointer(&icon))); ok == 0 {
		return fmt.Errorf("add Salp tray icon: %w", err)
	}
	defer func() { notify.Call(2, uintptr(unsafe.Pointer(&icon))) }()
	stop := context.AfterFunc(ctx, func() { post.Call(hwnd, 0x10, 0, 0) })
	defer stop()
	get := u.NewProc("GetMessageW")
	translate := u.NewProc("TranslateMessage")
	dispatch := u.NewProc("DispatchMessageW")
	for {
		var m winMessage
		r, _, err := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case -1:
			return fmt.Errorf("Salp tray message: %w", err)
		case 0:
			return nil
		}
		translate.Call(uintptr(unsafe.Pointer(&m)))
		dispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}

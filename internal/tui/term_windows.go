//go:build windows

package tui

import (
	"os"

	"golang.org/x/sys/windows"
)

type termState struct {
	inHandle  windows.Handle
	outHandle windows.Handle
	inMode    uint32
	outMode   uint32
}

func enterRawMode() (*termState, error) {
	inH := windows.Handle(os.Stdin.Fd())
	outH := windows.Handle(os.Stdout.Fd())
	var inMode, outMode uint32
	if err := windows.GetConsoleMode(inH, &inMode); err != nil {
		return nil, err
	}
	if err := windows.GetConsoleMode(outH, &outMode); err != nil {
		return nil, err
	}
	// Disable QuickEdit so mouse clicks reach the TUI as VT/SGR mouse events.
	rawIn := (inMode &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_QUICK_EDIT_MODE)) |
		windows.ENABLE_VIRTUAL_TERMINAL_INPUT | windows.ENABLE_MOUSE_INPUT | windows.ENABLE_EXTENDED_FLAGS
	rawOut := outMode | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if err := windows.SetConsoleMode(inH, rawIn); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(outH, rawOut); err != nil {
		_ = windows.SetConsoleMode(inH, inMode)
		return nil, err
	}
	return &termState{inHandle: inH, outHandle: outH, inMode: inMode, outMode: outMode}, nil
}

func (s *termState) restore() {
	if s == nil {
		return
	}
	_ = windows.SetConsoleMode(s.inHandle, s.inMode)
	_ = windows.SetConsoleMode(s.outHandle, s.outMode)
}

func termSize() (int, int) {
	outH := windows.Handle(os.Stdout.Fd())
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(outH, &info); err != nil {
		return 100, 30
	}
	w := int(info.Window.Right-info.Window.Left) + 1
	h := int(info.Window.Bottom-info.Window.Top) + 1
	if w < 40 {
		w = 40
	}
	if h < 12 {
		h = 12
	}
	return w, h
}

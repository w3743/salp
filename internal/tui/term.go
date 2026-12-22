package tui

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"
)

// KeyKind identifies a normalized terminal key or mouse event.
type KeyKind int

const (
	KeyRune KeyKind = iota
	KeyEnter
	KeyBackspace
	KeyDelete
	KeyTab
	KeyShiftTab
	KeyEsc
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyHome
	KeyEnd
	KeyPgUp
	KeyPgDn
	KeyF2
	KeyF3
	KeyCtrlC
	KeyCtrlK
	KeyCtrlL
	KeyCtrlR
	KeyCtrlU
	KeyCtrlV
	KeyCtrlW
	KeyAltDigit
	KeyMouseLeft
	KeyMouseWheelUp
	KeyMouseWheelDown
)

// KeyEvent represents one decoded keyboard or SGR mouse event.
// X and Y are 1-based terminal cell coordinates for mouse events.
type KeyEvent struct {
	Kind KeyKind
	Rune rune
	X    int
	Y    int
}

// decodeKeys parses raw bytes read from a VT-enabled stdin into KeyEvents.
func decodeKeys(buf []byte) []KeyEvent {
	var out []KeyEvent
	for len(buf) > 0 {
		b := buf[0]
		switch {
		case b == 0x03: // Ctrl+C
			out = append(out, KeyEvent{Kind: KeyCtrlC})
			buf = buf[1:]
		case b == 0x0b: // Ctrl+K (visual action palette)
			out = append(out, KeyEvent{Kind: KeyCtrlK})
			buf = buf[1:]
		case b == 0x0c: // Ctrl+L
			out = append(out, KeyEvent{Kind: KeyCtrlL})
			buf = buf[1:]
		case b == 0x12: // Ctrl+R
			out = append(out, KeyEvent{Kind: KeyCtrlR})
			buf = buf[1:]
		case b == 0x15: // Ctrl+U
			out = append(out, KeyEvent{Kind: KeyCtrlU})
			buf = buf[1:]
		case b == 0x16: // Ctrl+V (paste text or image)
			out = append(out, KeyEvent{Kind: KeyCtrlV})
			buf = buf[1:]
		case b == 0x17: // Ctrl+W
			out = append(out, KeyEvent{Kind: KeyCtrlW})
			buf = buf[1:]
		case b == '\r' || b == '\n':
			out = append(out, KeyEvent{Kind: KeyEnter})
			if b == '\r' && len(buf) > 1 && buf[1] == '\n' {
				buf = buf[2:]
			} else {
				buf = buf[1:]
			}
		case b == '\t':
			out = append(out, KeyEvent{Kind: KeyTab})
			buf = buf[1:]
		case b == 0x7f || b == 0x08:
			out = append(out, KeyEvent{Kind: KeyBackspace})
			buf = buf[1:]
		case b == 0x1b:
			ev, consumed := parseEscape(buf)
			if consumed > 0 {
				if ev.Kind != KeyRune || ev.Rune != 0 {
					out = append(out, ev)
				}
				buf = buf[consumed:]
			} else {
				out = append(out, KeyEvent{Kind: KeyEsc})
				buf = buf[1:]
			}
		case b < 0x20:
			buf = buf[1:]
		default:
			r, n := utf8.DecodeRune(buf)
			if r != utf8.RuneError || n == 1 {
				out = append(out, KeyEvent{Kind: KeyRune, Rune: r})
			}
			buf = buf[n:]
		}
	}
	return out
}

func parseEscape(buf []byte) (KeyEvent, int) {
	if len(buf) == 1 {
		return KeyEvent{Kind: KeyEsc}, 1
	}
	// Alt + 1..9
	if len(buf) >= 2 && buf[1] >= '1' && buf[1] <= '9' {
		return KeyEvent{Kind: KeyAltDigit, Rune: rune(buf[1])}, 2
	}
	// SS3 sequences: ESC O ...
	if buf[1] == 'O' && len(buf) >= 3 {
		switch buf[2] {
		case 'Q':
			return KeyEvent{Kind: KeyF2}, 3
		case 'R':
			return KeyEvent{Kind: KeyF3}, 3
		case 'A':
			return KeyEvent{Kind: KeyUp}, 3
		case 'B':
			return KeyEvent{Kind: KeyDown}, 3
		case 'C':
			return KeyEvent{Kind: KeyRight}, 3
		case 'D':
			return KeyEvent{Kind: KeyLeft}, 3
		case 'H':
			return KeyEvent{Kind: KeyHome}, 3
		case 'F':
			return KeyEvent{Kind: KeyEnd}, 3
		}
		return KeyEvent{}, 3
	}
	// CSI sequences: ESC [ ...
	if buf[1] == '[' {
		end := 2
		for end < len(buf) && (buf[end] < 0x40 || buf[end] > 0x7e) {
			end++
		}
		if end >= len(buf) {
			return KeyEvent{Kind: KeyEsc}, 1
		}
		seq := buf[2 : end+1]
		consumed := end + 1

		// SGR Mouse: ESC [ < Cb ; Cx ; Cy M/m
		if len(seq) > 1 && seq[0] == '<' {
			final := seq[len(seq)-1]
			parts := strings.Split(string(seq[1:len(seq)-1]), ";")
			if len(parts) == 3 {
				cb, e1 := strconv.Atoi(parts[0])
				cx, e2 := strconv.Atoi(parts[1])
				cy, e3 := strconv.Atoi(parts[2])
				if e1 == nil && e2 == nil && e3 == nil {
					if final == 'M' {
						switch {
						case cb == 0:
							return KeyEvent{Kind: KeyMouseLeft, X: cx, Y: cy}, consumed
						case cb == 64:
							return KeyEvent{Kind: KeyMouseWheelUp, X: cx, Y: cy}, consumed
						case cb == 65:
							return KeyEvent{Kind: KeyMouseWheelDown, X: cx, Y: cy}, consumed
						}
					}
				}
			}
			return KeyEvent{}, consumed
		}

		switch {
		case bytes.Equal(seq, []byte("A")):
			return KeyEvent{Kind: KeyUp}, consumed
		case bytes.Equal(seq, []byte("B")):
			return KeyEvent{Kind: KeyDown}, consumed
		case bytes.Equal(seq, []byte("C")):
			return KeyEvent{Kind: KeyRight}, consumed
		case bytes.Equal(seq, []byte("D")):
			return KeyEvent{Kind: KeyLeft}, consumed
		case bytes.Equal(seq, []byte("H")) || bytes.Equal(seq, []byte("1~")):
			return KeyEvent{Kind: KeyHome}, consumed
		case bytes.Equal(seq, []byte("F")) || bytes.Equal(seq, []byte("4~")):
			return KeyEvent{Kind: KeyEnd}, consumed
		case bytes.Equal(seq, []byte("Z")):
			return KeyEvent{Kind: KeyShiftTab}, consumed
		case bytes.Equal(seq, []byte("3~")):
			return KeyEvent{Kind: KeyDelete}, consumed
		case bytes.Equal(seq, []byte("5~")):
			return KeyEvent{Kind: KeyPgUp}, consumed
		case bytes.Equal(seq, []byte("6~")):
			return KeyEvent{Kind: KeyPgDn}, consumed
		case bytes.Equal(seq, []byte("12~")):
			return KeyEvent{Kind: KeyF2}, consumed
		case bytes.Equal(seq, []byte("13~")):
			return KeyEvent{Kind: KeyF3}, consumed
		default:
			return KeyEvent{}, consumed
		}
	}
	return KeyEvent{Kind: KeyEsc}, 1
}

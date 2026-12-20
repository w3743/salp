package tui

import (
	"fmt"
	"strings"
	"unicode"
)

// runeWidth estimates terminal cell width for r (2 for East Asian Wide/Fullwidth & CJK, 0 for combining/control, 1 otherwise).
func runeWidth(r rune) int {
	if r < 32 || r == 0x7f || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x2E80 && r <= 0x303E) ||
		(r >= 0x3040 && r <= 0xA4CF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}

// displayWidth returns the visible terminal cell width of s (ignoring ANSI CSI escape sequences).
func displayWidth(s string) int {
	w := 0
	inEsc := false
	for _, r := range s {
		if inEsc {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				inEsc = false
			}
			continue
		}
		if r == 0x1b {
			inEsc = true
			continue
		}
		w += runeWidth(r)
	}
	return w
}

// truncate trims a terminal line so its terminal cell width does not exceed maxW, adding "…" if cut.
func truncate(s string, maxW int) string {
	if maxW <= 0 {
		return ""
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", " ")
	if displayWidth(s) <= maxW {
		return s
	}
	if maxW == 1 {
		return "…"
	}
	var b strings.Builder
	w := 0
	limit := maxW - 1
	inEsc := false
	for _, r := range s {
		if r == 0x1b {
			inEsc = true
		}
		if inEsc {
			b.WriteRune(r)
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				inEsc = false
			}
			continue
		}
		rw := runeWidth(r)
		if w+rw > limit {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	b.WriteRune('…')
	// Styled terminal text may be clipped before its closing reset.
	if strings.ContainsRune(s, 0x1b) {
		b.WriteString(ansiReset)
	}
	return b.String()
}

// padRight truncates or right-pads plain text s with spaces to exact terminal cell width w.
func padRight(s string, w int) string {
	if w <= 0 {
		return ""
	}
	t := truncate(s, w)
	dw := displayWidth(t)
	if dw >= w {
		return t
	}
	return t + strings.Repeat(" ", w-dw)
}

// wrapText splits s into lines each having terminal cell width <= maxW.
func wrapText(s string, maxW int) []string {
	if maxW <= 1 {
		return []string{s}
	}
	rawLines := strings.Split(strings.ReplaceAll(s, "\r", ""), "\n")
	var out []string
	for _, line := range rawLines {
		if line == "" {
			out = append(out, "")
			continue
		}
		var cur strings.Builder
		w := 0
		for _, r := range line {
			rw := runeWidth(r)
			if w+rw > maxW && w > 0 {
				out = append(out, cur.String())
				cur.Reset()
				w = 0
			}
			cur.WriteRune(r)
			w += rw
		}
		out = append(out, cur.String())
	}
	return out
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

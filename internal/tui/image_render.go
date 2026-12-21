package tui

import (
	"bytes"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strings"
)

// RenderImageHalfBlocks decodes PNG/JPEG/GIF bytes and renders them as
// aspect-ratio-preserving 24-bit TrueColor Unicode half-block rows (`▀`).
// Each terminal row represents 2 vertical pixels (top=foreground, bottom=background).
func RenderImageHalfBlocks(raw []byte, maxCols, maxRows int) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty image")
	}
	if maxCols < 4 {
		maxCols = 4
	}
	if maxRows < 2 {
		maxRows = 2
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	srcW, srcH := b.Dx(), b.Dy()
	if srcW <= 0 || srcH <= 0 {
		return nil, fmt.Errorf("invalid image bounds")
	}
	maxPixH := maxRows * 2
	cols := maxCols
	pixH := int(float64(srcH) * float64(cols) / float64(srcW))
	if pixH > maxPixH {
		pixH = maxPixH
		cols = int(float64(srcW) * float64(pixH) / float64(srcH))
	}
	if cols < 2 {
		cols = 2
	}
	if pixH < 2 {
		pixH = 2
	}
	if pixH%2 == 1 {
		pixH++
	}
	sampleRGB := func(tx, ty int) (uint8, uint8, uint8) {
		x0 := b.Min.X + tx*srcW/cols
		x1 := b.Min.X + (tx+1)*srcW/cols
		y0 := b.Min.Y + ty*srcH/pixH
		y1 := b.Min.Y + (ty+1)*srcH/pixH
		if x1 <= x0 {
			x1 = x0 + 1
		}
		if y1 <= y0 {
			y1 = y0 + 1
		}
		if x1 > b.Max.X {
			x1 = b.Max.X
		}
		if y1 > b.Max.Y {
			y1 = b.Max.Y
		}
		var sumR, sumG, sumB, count uint64
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				sumR += uint64(r >> 8)
				sumG += uint64(g >> 8)
				sumB += uint64(bl >> 8)
				count++
			}
		}
		if count == 0 {
			return 0, 0, 0
		}
		return uint8(sumR / count), uint8(sumG / count), uint8(sumB / count)
	}

	rows := pixH / 2
	lines := make([]string, 0, rows)
	var sb strings.Builder
	for r := 0; r < rows; r++ {
		sb.Reset()
		yTop := r * 2
		yBot := yTop + 1
		for x := 0; x < cols; x++ {
			tr, tg, tb := sampleRGB(x, yTop)
			br, bg, bb := sampleRGB(x, yBot)
			fmt.Fprintf(&sb, "\x1b[38;2;%d;%d;%dm\x1b[48;2;%d;%d;%dm▀", tr, tg, tb, br, bg, bb)
		}
		sb.WriteString(ansiReset)
		lines = append(lines, sb.String())
	}
	return lines, nil
}

func (a *App) cachedImageLines(img *IMImage, maxCols, maxRows int) []string {
	if img == nil || img.ID == "" {
		return nil
	}
	if a.imgLines == nil {
		a.imgLines = make(map[string][]string)
	}
	key := fmt.Sprintf("%s:%d:%d", img.ID, maxCols, maxRows)
	if lines, ok := a.imgLines[key]; ok {
		return lines
	}
	raw, ok := a.imgBytes[img.ID]
	if !ok || len(raw) == 0 {
		return nil
	}
	if len(a.imgLines) >= maxCachedImageRenders {
		a.imgLines = make(map[string][]string)
	}
	lines, err := RenderImageHalfBlocks(raw, maxCols, maxRows)
	if err != nil {
		a.imgLines[key] = nil
		return nil
	}
	a.imgLines[key] = lines
	return lines
}

package im

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"path/filepath"
	"strings"
)

const (
	// MaxImageBytes caps a single chat image attachment (2 MiB raw).
	MaxImageBytes = 2 << 20
	// MaxImageDim caps image width/height to guard against decompression bombs.
	MaxImageDim = 4096
	// MaxImagePixels caps total decoded pixel count.
	MaxImagePixels = 16_000_000

	groupImageWirePrefix = "\x00SALPIMG1:"
)

// ImageAttachment carries metadata for an image embedded in a chat message.
// DataB64 is populated only inside encrypted wire payloads and stripped before
// storing in memory, messages.json, or /bootstrap API responses.
type ImageAttachment struct {
	ID       string `json:"id,omitempty"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	Width    int    `json:"width,omitempty"`
	Height   int    `json:"height,omitempty"`
	Size     int    `json:"size,omitempty"`
	DataB64  string `json:"data_b64,omitempty"`
}

type richWirePayload struct {
	Text  string          `json:"text,omitempty"`
	Image ImageAttachment `json:"image"`
}

func isValidMediaID(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	b, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(b) == id
}

func sanitizedBaseName(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == "/" || base == `\` {
		return "image"
	}
	if len(base) > 96 {
		base = base[:96]
	}
	return base
}

func imageMimeFromFormat(format string) (string, bool) {
	switch strings.ToLower(format) {
	case "png":
		return "image/png", true
	case "jpeg":
		return "image/jpeg", true
	case "gif":
		return "image/gif", true
	default:
		return "", false
	}
}

// ValidateAndNormalizeImage validates raw image bytes (PNG/JPEG/GIF, <= 2 MiB,
// <= 4096x4096, <= 16 MP) and returns sanitized attachment metadata without DataB64.
func ValidateAndNormalizeImage(fileName string, raw []byte) (*ImageAttachment, error) {
	if len(raw) == 0 {
		return nil, errors.New("im: empty image data")
	}
	if len(raw) > MaxImageBytes {
		return nil, fmt.Errorf("im: image exceeds %d byte limit", MaxImageBytes)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("im: unsupported or corrupt image: %w", err)
	}
	mime, ok := imageMimeFromFormat(format)
	if !ok {
		return nil, fmt.Errorf("im: unsupported image format %q (supported: png, jpeg, gif)", format)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxImageDim || cfg.Height > MaxImageDim {
		return nil, fmt.Errorf("im: invalid image dimensions %dx%d", cfg.Width, cfg.Height)
	}
	if int64(cfg.Width)*int64(cfg.Height) > MaxImagePixels {
		return nil, fmt.Errorf("im: image pixel count exceeds limit (%dx%d)", cfg.Width, cfg.Height)
	}
	if _, _, err := image.Decode(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("im: image decode failed: %w", err)
	}
	sum := sha256.Sum256(raw)
	return &ImageAttachment{
		ID:       hex.EncodeToString(sum[:16]),
		FileName: sanitizedBaseName(fileName),
		MimeType: mime,
		Width:    cfg.Width,
		Height:   cfg.Height,
		Size:     len(raw),
	}, nil
}

func encodeGroupPayload(text string, img *ImageAttachment, raw []byte) ([]byte, error) {
	if img == nil {
		return []byte(text), nil
	}
	wire := richWirePayload{
		Text: text,
		Image: ImageAttachment{
			ID:       img.ID,
			FileName: img.FileName,
			MimeType: img.MimeType,
			Width:    img.Width,
			Height:   img.Height,
			Size:     len(raw),
			DataB64:  base64.StdEncoding.EncodeToString(raw),
		},
	}
	body, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(groupImageWirePrefix)+len(body))
	out = append(out, groupImageWirePrefix...)
	out = append(out, body...)
	return out, nil
}

func decodeGroupPayload(pt []byte) (string, *ImageAttachment, []byte) {
	if !bytes.HasPrefix(pt, []byte(groupImageWirePrefix)) {
		return string(pt), nil, nil
	}
	var wire richWirePayload
	if err := json.Unmarshal(pt[len(groupImageWirePrefix):], &wire); err != nil {
		return string(pt), nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(wire.Image.DataB64)
	if err != nil {
		return wire.Text, nil, nil
	}
	meta, err := ValidateAndNormalizeImage(wire.Image.FileName, raw)
	if err != nil {
		return wire.Text, nil, nil
	}
	return wire.Text, meta, raw
}

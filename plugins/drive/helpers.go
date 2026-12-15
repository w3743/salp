package drive

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// IsPrivateOrLoopbackIP reports whether remoteAddr is a private, loopback or
// CGNAT address.
func IsPrivateOrLoopbackIP(remoteAddr string) (string, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host, false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return host, ip.IsLoopback()
	}
	if ip4.IsLoopback() || ip4.IsPrivate() {
		return host, true
	}
	// RFC 6598 CGNAT / Virtual Mesh (100.64.0.0/10)
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return host, true
	}
	return host, false
}

// SanitizeFilename reduces raw to a safe flat filename.
func SanitizeFilename(raw string) string {
	raw = strings.ReplaceAll(raw, "\\", "/")
	base := filepath.Base(raw)
	base = strings.TrimSpace(base)
	base = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, base)
	if base == "" || base == "." || base == ".." {
		return fmt.Sprintf("drop-%d.bin", time.Now().Unix())
	}
	return base
}

// UniqueTargetPath returns a non-existing path inside dir derived from name.
func UniqueTargetPath(dir, name string) string {
	candidate := filepath.Join(dir, name)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= 9999; i++ {
		c := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Stat(c); os.IsNotExist(err) {
			return c
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, time.Now().UnixNano(), ext))
}

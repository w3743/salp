//go:build windows

package relayledger

import "os"

// Directory handles cannot be flushed using os.File.Sync on Windows. The
// snapshot file is flushed before replacement; power-loss durability of
// directory metadata is not guaranteed on Windows.
func syncDirectory(_ *os.File) error { return nil }

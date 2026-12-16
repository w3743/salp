//go:build !windows

package relayledger

import "os"

func syncDirectory(d *os.File) error { return d.Sync() }

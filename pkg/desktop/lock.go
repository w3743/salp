package desktop

import (
	"fmt"
	"os"
	"path/filepath"
)

// LockProfile holds a crash-safe OS lock throughout desktop startup and service.
func LockProfile(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "desktop.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("desktop profile already in use or cannot be locked: %w", err)
	}
	return f, nil
}

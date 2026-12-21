package desktop

import (
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
)

const (
	desktopLogFileName = "salp.log"
	desktopLogPrevName = "salp.log.prev"
	maxDesktopLogBytes = 2 * 1024 * 1024 // 2 MiB
)

// RedirectLogToFile routes Go's standard log output to <dataDir>/salp.log so
// background node and auto-update logs never corrupt an interactive TUI screen.
// Existing logs larger than 2 MiB are rotated to salp.log.prev.
func RedirectLogToFile(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return func() {}, err
	}
	logPath := filepath.Join(dataDir, desktopLogFileName)
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > maxDesktopLogBytes {
		prevPath := filepath.Join(dataDir, desktopLogPrevName)
		_ = os.Remove(prevPath)
		_ = os.Rename(logPath, prevPath)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return func() {}, err
	}
	prev := log.Writer()
	log.SetOutput(f)
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			log.SetOutput(prev)
			_ = f.Sync()
			_ = f.Close()
		})
	}
	return cleanup, nil
}

// LogRecoveredPanic records a recovered panic value and stack trace through the
// standard logger (which points at salp.log when RedirectLogToFile is active).
func LogRecoveredPanic(component string, r any) {
	log.Printf("salp panic (%s): %v\n%s", component, r, debug.Stack())
}

package desktop

import (
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
)

const (
	desktopLogFileName   = "salp.log"
	desktopLogPrevName   = "salp.log.prev"
	desktopCrashFileName = "salp-crash.log"
	desktopCrashPrevName = "salp-crash.log.prev"
	maxDesktopLogBytes   = 2 * 1024 * 1024 // 2 MiB
)

func openRotatedLogFile(dataDir, name, prevName string) (*os.File, error) {
	logPath := filepath.Join(dataDir, name)
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > maxDesktopLogBytes {
		prevPath := filepath.Join(dataDir, prevName)
		_ = os.Remove(prevPath)
		_ = os.Rename(logPath, prevPath)
	}
	return os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

// RedirectLogToFile routes Go's standard log output to <dataDir>/salp.log and
// runtime fatal crash dumps to <dataDir>/salp-crash.log so background node,
// auto-update, or runtime fatal output never corrupts an interactive TUI screen.
// Existing logs larger than 2 MiB are rotated to *.prev.
func RedirectLogToFile(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return func() {}, err
	}
	f, err := openRotatedLogFile(dataDir, desktopLogFileName, desktopLogPrevName)
	if err != nil {
		return func() {}, err
	}
	crashFile, crashErr := openRotatedLogFile(dataDir, desktopCrashFileName, desktopCrashPrevName)
	if crashErr == nil {
		if err := debug.SetCrashOutput(crashFile, debug.CrashOptions{}); err != nil {
			_ = crashFile.Close()
			crashFile = nil
		}
	} else {
		crashFile = nil
	}
	prev := log.Writer()
	log.SetOutput(f)
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			log.SetOutput(prev)
			if crashFile != nil {
				_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
				_ = crashFile.Sync()
				_ = crashFile.Close()
			}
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

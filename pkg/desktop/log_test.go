package desktop

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedirectLogToFileAndRestore(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	origWriter := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origWriter)

	cleanup, err := RedirectLogToFile(dir)
	if err != nil {
		t.Fatalf("RedirectLogToFile: %v", err)
	}

	log.Print("hello desktop log")
	cleanup()
	// Calling cleanup again must be safe and idempotent.
	cleanup()

	log.Print("after restore")

	data, err := os.ReadFile(filepath.Join(dir, desktopLogFileName))
	if err != nil {
		t.Fatalf("read salp.log: %v", err)
	}
	if !strings.Contains(string(data), "hello desktop log") {
		t.Fatalf("expected redirected log entry in salp.log, got %q", string(data))
	}
	if strings.Contains(string(data), "after restore") {
		t.Fatalf("expected post-cleanup log not to hit salp.log, got %q", string(data))
	}
	if !strings.Contains(buf.String(), "after restore") {
		t.Fatalf("expected previous writer restored, got %q", buf.String())
	}
}

func TestRedirectLogToFileRotatesOversizedLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, desktopLogFileName)
	prevPath := filepath.Join(dir, desktopLogPrevName)

	oversized := bytes.Repeat([]byte("x"), maxDesktopLogBytes+128)
	if err := os.WriteFile(logPath, oversized, 0o600); err != nil {
		t.Fatalf("seed oversized log: %v", err)
	}

	cleanup, err := RedirectLogToFile(dir)
	if err != nil {
		t.Fatalf("RedirectLogToFile: %v", err)
	}
	log.Print("fresh line")
	cleanup()

	prevData, err := os.ReadFile(prevPath)
	if err != nil {
		t.Fatalf("expected rotated salp.log.prev: %v", err)
	}
	if len(prevData) != len(oversized) {
		t.Fatalf("rotated prev size = %d, want %d", len(prevData), len(oversized))
	}
	curData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read fresh salp.log: %v", err)
	}
	if !strings.Contains(string(curData), "fresh line") {
		t.Fatalf("expected fresh line in new salp.log, got %q", string(curData))
	}
}

func TestLogRecoveredPanicWritesStackToLog(t *testing.T) {
	dir := t.TempDir()
	cleanup, err := RedirectLogToFile(dir)
	if err != nil {
		t.Fatalf("RedirectLogToFile: %v", err)
	}
	defer cleanup()

	func() {
		defer func() {
			if r := recover(); r != nil {
				LogRecoveredPanic("unit-test", r)
			}
		}()
		panic("boom")
	}()
	cleanup()

	data, err := os.ReadFile(filepath.Join(dir, desktopLogFileName))
	if err != nil {
		t.Fatalf("read salp.log: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "salp panic (unit-test): boom") {
		t.Fatalf("expected panic header in salp.log, got %q", text)
	}
	if !strings.Contains(text, "TestLogRecoveredPanicWritesStackToLog") {
		t.Fatalf("expected stack trace in salp.log, got %q", text)
	}
}

func TestRedirectLogToFileCreatesAndCleansCrashLog(t *testing.T) {
	dir := t.TempDir()
	crashPath := filepath.Join(dir, desktopCrashFileName)
	cleanup, err := RedirectLogToFile(dir)
	if err != nil {
		t.Fatalf("RedirectLogToFile: %v", err)
	}
	if _, err := os.Stat(crashPath); err != nil {
		t.Fatalf("expected salp-crash.log to be created: %v", err)
	}
	cleanup()
	// Idempotent cleanup.
	cleanup()
}

func TestRedirectLogToFileRotatesOversizedCrashLog(t *testing.T) {
	dir := t.TempDir()
	crashPath := filepath.Join(dir, desktopCrashFileName)
	prevPath := filepath.Join(dir, desktopCrashPrevName)
	oversized := bytes.Repeat([]byte("c"), maxDesktopLogBytes+64)
	if err := os.WriteFile(crashPath, oversized, 0o600); err != nil {
		t.Fatalf("seed oversized crash log: %v", err)
	}
	cleanup, err := RedirectLogToFile(dir)
	if err != nil {
		t.Fatalf("RedirectLogToFile: %v", err)
	}
	cleanup()
	prevData, err := os.ReadFile(prevPath)
	if err != nil {
		t.Fatalf("expected rotated salp-crash.log.prev: %v", err)
	}
	if len(prevData) != len(oversized) {
		t.Fatalf("rotated crash prev size = %d, want %d", len(prevData), len(oversized))
	}
}

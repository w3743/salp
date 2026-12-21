package tui

import (
	"strings"
	"testing"
)

func TestDriveStatusBarSeparatesLocalAndRemoteReplicas(t *testing.T) {
	app := &App{
		lang:     LangZH,
		driveSel: 0,
		convs:    []Conversation{{ID: "public", Key: "group:public", Name: "Public", Kind: "group"}},
		driveFiles: []DriveFile{{
			FileID:         "f1",
			GroupID:        "public",
			Name:           "backup.tar",
			Size:           3 << 20,
			ChunkHashes:    []string{"c1", "c2", "c3"},
			LocalSaved:     true,
			ConfirmedPeers: []string{"peer-b", "peer-c"},
		}},
	}
	zhLines := renderExplorerDrive(app, &app.convs[0], 100, 12, 20, app.lang.Catalog())
	zhOut := strings.Join(zhLines, "\n")
	if !strings.Contains(zhOut, "本地已存") || !strings.Contains(zhOut, "对端确认 2") {
		t.Fatalf("expected separated ZH replica status, got:\n%s", zhOut)
	}

	app.lang = LangEN
	app.driveFiles[0].LocalSaved = false
	app.driveFiles[0].ConfirmedPeers = nil
	enLines := renderExplorerDrive(app, &app.convs[0], 100, 12, 20, app.lang.Catalog())
	enOut := strings.Join(enLines, "\n")
	if !strings.Contains(enOut, "memory") || !strings.Contains(enOut, "0 remote") {
		t.Fatalf("expected separated EN replica status, got:\n%s", enOut)
	}
}

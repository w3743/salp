package tui

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestAccountModuleRegisteredAndRenders(t *testing.T) {
	reg := NewRegistry()
	RegisterBuiltinModules(reg)
	idx := reg.IndexByID("account")
	if idx < 0 {
		t.Fatal("expected account module to be registered")
	}
	mod := reg.At(idx)
	client, err := NewClient("http://127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(client, &bytes.Buffer{}, LangZH)
	app.account = AccountStatus{
		HasAccount:   true,
		Bound:        true,
		AccountID:    "0123456789abcdef0123456789abcdef",
		DisplayName:  "Alice",
		DevicePeerID: "fedcba9876543210fedcba9876543210",
		DeviceName:   "Laptop",
		DevicePubKey: "test-pubkey",
	}
	app.lastRecoveryCode = "SALP-ACC1-ABCDEF-123456"

	zhOut := strings.Join(mod.Render(app, 90, 24), "\n")
	if !strings.Contains(zhOut, "Alice") || !strings.Contains(zhOut, "SALP-ACC1-ABCDEF-123456") {
		t.Fatalf("unexpected zh render:\n%s", zhOut)
	}

	// Clearing recovery code removes it from screen.
	for _, a := range mod.Actions(app) {
		if a.ID == "account.clearcode" {
			if err := a.Run(context.Background(), app, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	app.lang = LangEN
	enOut := strings.Join(mod.Render(app, 90, 24), "\n")
	if strings.Contains(enOut, "SALP-ACC1-ABCDEF-123456") {
		t.Fatalf("expected recovery code to be cleared:\n%s", enOut)
	}
	if !strings.Contains(enOut, "My Space & Devices") {
		t.Fatalf("unexpected en render:\n%s", enOut)
	}
	for _, jargon := range []string{"DeviceCert", "PubKey", "Ed25519", "base64url"} {
		if strings.Contains(zhOut, jargon) || strings.Contains(enOut, jargon) {
			t.Fatalf("unexpected crypto jargon %q in account UI", jargon)
		}
	}
}

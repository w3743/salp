package updater

import "testing"

func TestParseUpdateVersion(t *testing.T) {
	valid := []struct {
		in   string
		core []string
		pre  []string
	}{
		{"0.0.12", []string{"0", "0", "12"}, nil},
		{"v0.0.12", []string{"0", "0", "12"}, nil},
		{"1.2.3-alpha.1", []string{"1", "2", "3"}, []string{"alpha", "1"}},
		{"v2.0.0-rc-1+build.42", []string{"2", "0", "0"}, []string{"rc-1"}},
		{"0.1.0+001", []string{"0", "1", "0"}, nil},
		{"0.1.0-0a", []string{"0", "1", "0"}, []string{"0a"}},
	}
	for _, tc := range valid {
		got := parseUpdateVersion(tc.in)
		if got == nil {
			t.Fatalf("expected %q to parse", tc.in)
		}
		if len(got.core) != 3 || got.core[0] != tc.core[0] || got.core[1] != tc.core[1] || got.core[2] != tc.core[2] {
			t.Fatalf("%q: core=%v want=%v", tc.in, got.core, tc.core)
		}
		if len(got.pre) != len(tc.pre) {
			t.Fatalf("%q: pre=%v want=%v", tc.in, got.pre, tc.pre)
		}
		for i := range tc.pre {
			if got.pre[i] != tc.pre[i] {
				t.Fatalf("%q: pre=%v want=%v", tc.in, got.pre, tc.pre)
			}
		}
	}

	invalid := []string{
		"",
		"dev",
		"v",
		"01.0.0",
		"0.01.0",
		"0.0.01",
		"1.2",
		"1.2.3.4",
		"1.2.3-",
		"1.2.3-alpha..1",
		"1.2.3-01",
		"1.2.3+",
		"1.2.3+build..1",
		"1.2.3-alpha_1",
		"vv1.2.3",
	}
	for _, in := range invalid {
		if got := parseUpdateVersion(in); got != nil {
			t.Fatalf("expected %q to be rejected, got %+v", in, got)
		}
	}

	if !IsNewerVersion("v0.0.12", "v0.0.11") {
		t.Fatal("expected v0.0.12 > v0.0.11")
	}
	if IsNewerVersion("v0.0.12-alpha.1", "v0.0.12") {
		t.Fatal("expected prerelease < release")
	}
	if IsNewerVersion("dev", "v0.0.11") {
		t.Fatal("expected dev not newer than v0.0.11")
	}
}

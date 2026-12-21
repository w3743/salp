package node

import "testing"

func TestMethodScopeNewRoadmapRoutes(t *testing.T) {
	readonlyGETs := []string{
		"/api/network/nearby",
		"/api/network/path",
		"/api/network/cert",
	}
	for _, p := range readonlyGETs {
		if got := methodScope("GET", p); got != "readonly" {
			t.Errorf("methodScope(GET, %s) = %q, want readonly", p, got)
		}
		if got := methodScope("POST", p); got != "admin" {
			t.Errorf("methodScope(POST, %s) = %q, want admin", p, got)
		}
	}

	adminRoutes := []struct {
		method, path string
	}{
		{"POST", "/api/network/autolisten"},
		{"GET", "/api/pairing/sessions"},
		{"POST", "/api/pairing/approve"},
		{"POST", "/api/pairing/reject"},
		{"POST", "/api/pairing/cancel"},
	}
	for _, tc := range adminRoutes {
		if got := methodScope(tc.method, tc.path); got != "admin" {
			t.Errorf("methodScope(%s, %s) = %q, want admin", tc.method, tc.path, got)
		}
	}
}

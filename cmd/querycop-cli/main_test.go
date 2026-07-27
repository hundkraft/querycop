package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ENTITLEMENTS-4-A3: when the API returns 403 with a stable JSON envelope
// (see pkg/api/handler.go::handleReview), the CLI must:
//   - emit the friendly upgrade message to stderr (not stdout — stdout
//     stays clean for machine-readable consumers)
//   - exit with code 1 (historical behavior for any non-200 from review)
//
// The tests below stand up a tiny httptest.Server emulating the API and
// drive runReview through it.

// TestRunReview_403RendersUpgradeMessage exercises the canonical 403
// path: the CLI is pointed at a server that returns the stable JSON
// envelope, and we assert that stderr carries the upgrade hint while
// stdout stays empty.
func TestRunReview_403RendersUpgradeMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"CI/CD migration gate requires a Pro license","required_feature":"cicd_gate","upgrade_url":"https://querycop.com/pricing"}`))
	}))
	defer srv.Close()

	stdin := strings.NewReader("DELETE FROM users;")
	var stdout, stderr bytes.Buffer
	args := []string{"--url", srv.URL, "-"}

	code := run(args, stdin, &stdout, &stderr)

	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout must stay clean for machine consumers, got %q", stdout.String())
	}
	stderrStr := stderr.String()
	if !strings.Contains(stderrStr, "Pro license") {
		t.Errorf("stderr should carry the upgrade message, got %q", stderrStr)
	}
	if !strings.Contains(stderrStr, "https://querycop.com/pricing") {
		t.Errorf("stderr should carry the upgrade_url, got %q", stderrStr)
	}
}

// TestRunReview_403FallsBackToDefaultMessage covers a defensive path:
// if a future server (or a different deployment) returns 403 without
// the documented JSON envelope, the CLI must still produce a sensible
// message rather than empty stderr.
func TestRunReview_403FallsBackToDefaultMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		// Empty body, no Content-Type. The CLI should still print a
		// hard-coded fallback upgrade hint.
	}))
	defer srv.Close()

	stdin := strings.NewReader("DELETE FROM users;")
	var stdout, stderr bytes.Buffer
	args := []string{"--url", srv.URL, "-"}

	code := run(args, stdin, &stdout, &stderr)

	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout must stay empty even on error, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "Pro license") {
		t.Errorf("stderr fallback should mention Pro license, got %q", stderr.String())
	}
}

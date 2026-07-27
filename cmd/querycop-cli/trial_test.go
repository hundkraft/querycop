package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// LIC-5: trial / license subcommand tests.
// Stub the license server with httptest and override env so writes go
// into a per-test temp dir.

func withTempLicenseFile(t *testing.T) string {
	dir := t.TempDir()
	path := filepath.Join(dir, "license.token")
	t.Setenv("GATEKEEPER_LICENSE_FILE", path)
	return path
}

func TestRun_DispatchesHelp(t *testing.T) {
	var stdout bytes.Buffer
	rc := run([]string{"help"}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Fatalf("help should exit 0, got %d", rc)
	}
	if !strings.Contains(stdout.String(), "Querycop CLI") {
		t.Errorf("help output unexpected: %q", stdout.String())
	}
}

func TestRun_LegacyReviewModePreservedForUnknownFirstArg(t *testing.T) {
	// "foo.sql" is not a known subcommand, so we fall back to the
	// legacy review flow. We intentionally don't stub a server here:
	// the test only confirms that runReview is reached (it'll fail
	// trying to read the file, exit 1).
	var stderr bytes.Buffer
	rc := run([]string{"this-file-does-not-exist.sql"}, nil, &bytes.Buffer{}, &stderr)
	if rc != 1 {
		t.Errorf("expected runReview path to fail with exit 1, got %d", rc)
	}
	if !strings.Contains(stderr.String(), "Error reading file") {
		t.Errorf("expected runReview's file-read error, got %q", stderr.String())
	}
}

func TestTrialStart_RequiresEmail(t *testing.T) {
	var stderr bytes.Buffer
	rc := run([]string{"trial", "start", "--company=AcmeCo"}, nil, &bytes.Buffer{}, &stderr)
	if rc != 2 {
		t.Errorf("expected exit 2 for missing --email, got %d", rc)
	}
	if !strings.Contains(stderr.String(), "--email is required") {
		t.Errorf("error message unexpected: %q", stderr.String())
	}
}

func TestTrialStart_RequiresCompany(t *testing.T) {
	var stderr bytes.Buffer
	rc := run([]string{"trial", "start", "--email=ops@example.com"}, nil, &bytes.Buffer{}, &stderr)
	if rc != 2 {
		t.Errorf("expected exit 2 for missing --company, got %d", rc)
	}
	if !strings.Contains(stderr.String(), "--company is required") {
		t.Errorf("error message unexpected: %q", stderr.String())
	}
}

func TestTrialStart_DryRunDoesNotHitNetwork(t *testing.T) {
	var stdout bytes.Buffer
	rc := run([]string{"trial", "start", "--email=ops@example.com", "--company=AcmeCo", "--dry-run"}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Fatalf("dry-run should exit 0, got %d", rc)
	}
	if !strings.Contains(stdout.String(), "POST ") {
		t.Errorf("dry-run should print the POST target")
	}
	if !strings.Contains(stdout.String(), "ops@example.com") {
		t.Errorf("dry-run should echo email")
	}
	if !strings.Contains(stdout.String(), "AcmeCo") {
		t.Errorf("dry-run should echo company")
	}
}

func TestTrialStart_HappyPathPersistsToken(t *testing.T) {
	licensePath := withTempLicenseFile(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || r.Method != "POST" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var body trialRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.MachineID == "" || len(body.MachineID) != 64 {
			t.Errorf("server expected a sha256 machine_id, got %q", body.MachineID)
		}
		if body.Company != "AcmeCo" {
			t.Errorf("server expected company AcmeCo, got %q", body.Company)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(trialResponse{
			Token:     "header.payload.sig",
			ExpiresAt: time.Now().Add(30 * 24 * time.Hour).Unix(),
			Tier:      "pro",
			LicenseID: "lic-test-001",
			Message:   "Welcome to the Querycop trial!",
		})
	}))
	defer srv.Close()

	var stdout bytes.Buffer
	rc := run([]string{"trial", "start", "--email=ok@example.com", "--company=AcmeCo", "--server=" + srv.URL}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Fatalf("trial start should succeed, got rc=%d, stdout=%s", rc, stdout.String())
	}

	if !strings.Contains(stdout.String(), "Trial activated") {
		t.Errorf("expected confirmation in stdout, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "tier:       pro") {
		t.Errorf("expected Pro tier in stdout, got %q", stdout.String())
	}

	saved, err := os.ReadFile(licensePath)
	if err != nil {
		t.Fatalf("license file not written: %v", err)
	}
	if !strings.HasPrefix(string(saved), "header.payload.sig") {
		t.Errorf("token not persisted correctly, got %q", string(saved))
	}
}

func TestTrialStart_ServerErrorReturnsNonZero(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"this email is on the deny-list"}`))
	}))
	defer srv.Close()

	var stderr bytes.Buffer
	rc := run([]string{"trial", "start", "--email=a@b.c", "--company=AcmeCo", "--server=" + srv.URL}, nil, &bytes.Buffer{}, &stderr)
	if rc == 0 {
		t.Fatal("server 403 should produce non-zero exit")
	}
	if !strings.Contains(stderr.String(), "HTTP 403") {
		t.Errorf("stderr should mention HTTP status, got %q", stderr.String())
	}
}

func TestTrialStart_DefaultsMissingTierToPro(t *testing.T) {
	withTempLicenseFile(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(trialResponse{
			Token:     "header.payload.sig",
			ExpiresAt: time.Now().Add(30 * 24 * time.Hour).Unix(),
			LicenseID: "lic-test-legacy",
		})
	}))
	defer srv.Close()

	var stdout bytes.Buffer
	rc := run([]string{"trial", "start", "--email=ok@example.com", "--company=AcmeCo", "--server=" + srv.URL}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Fatalf("trial start should succeed against legacy response, got rc=%d", rc)
	}
	if !strings.Contains(stdout.String(), "tier:       pro") {
		t.Errorf("missing response tier should default to Pro, got %q", stdout.String())
	}
}

func TestLicenseShow_NoFile(t *testing.T) {
	withTempLicenseFile(t)
	var stdout bytes.Buffer
	rc := run([]string{"license"}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Errorf("expected exit 0 even when no file, got %d", rc)
	}
	if !strings.Contains(stdout.String(), "no license stored") {
		t.Errorf("output unexpected: %q", stdout.String())
	}
}

func TestLicenseShow_PathFlag(t *testing.T) {
	path := withTempLicenseFile(t)
	var stdout bytes.Buffer
	rc := run([]string{"license", "--path"}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Errorf("expected exit 0, got %d", rc)
	}
	if !strings.Contains(strings.TrimSpace(stdout.String()), path) {
		t.Errorf("expected stdout to contain %s, got %q", path, stdout.String())
	}
}

func TestLicenseShow_ExistingFile(t *testing.T) {
	path := withTempLicenseFile(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("aaa.bbb.ccc-very-long-token-to-trigger-the-truncation-at-32-chars\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	rc := run([]string{"license"}, nil, &stdout, &bytes.Buffer{})
	if rc != 0 {
		t.Errorf("expected exit 0, got %d", rc)
	}
	if !strings.Contains(stdout.String(), "License file:") {
		t.Errorf("output unexpected: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Token:") {
		t.Error("expected truncated token in output")
	}
}

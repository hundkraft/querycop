package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLicenseClaim_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		var req struct {
			OrderID string `json:"order_id"`
			Email   string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if req.OrderID != "1001" || req.Email != "buyer@example.com" {
			t.Errorf("request = %+v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "test-token-value",
			"license_id": "lic-123",
			"expires_at": 1780000000,
			"tier":       "pro",
		})
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runLicenseClaim([]string{
		"--order=1001", "--email=buyer@example.com",
		"--server=" + srv.URL, "--no-save",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"Paid license claimed", "pro", "lic-123", "test-token-value"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestLicenseClaim_ServerRejects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no claimable license for that order and email"}`))
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runLicenseClaim([]string{
		"--order=9999", "--email=wrong@example.com",
		"--server=" + srv.URL, "--no-save",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "no claimable license") {
		t.Errorf("stderr = %s", stderr.String())
	}
	if strings.Contains(stdout.String(), "test-token") {
		t.Errorf("token leaked on failure")
	}
}

func TestLicenseClaim_MissingFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runLicenseClaim([]string{"--order=1"}, &stdout, &stderr); code != 2 {
		t.Errorf("missing email: exit=%d, want 2", code)
	}
	if code := runLicenseClaim([]string{"--email=a@b.c"}, &stdout, &stderr); code != 2 {
		t.Errorf("missing order: exit=%d, want 2", code)
	}
}

// TestDefaultClaimEndpoint pins the env contract:
// GATEKEEPER_LICENSE_SERVER_URL's documented meaning is the full TRIAL
// endpoint, so claim must derive its sibling rather than posting a claim
// body at the trial URL.
func TestDefaultClaimEndpoint(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("GATEKEEPER_LICENSE_CLAIM_URL", "")
		t.Setenv("GATEKEEPER_LICENSE_SERVER_URL", "")
		if got := defaultClaimEndpoint(); got != "https://api.querycop.com/v1/license/claim" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("claim url wins", func(t *testing.T) {
		t.Setenv("GATEKEEPER_LICENSE_CLAIM_URL", "http://localhost:9090/v1/license/claim")
		t.Setenv("GATEKEEPER_LICENSE_SERVER_URL", "http://other:9090/v1/license/trial")
		if got := defaultClaimEndpoint(); got != "http://localhost:9090/v1/license/claim" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("derives sibling from trial url", func(t *testing.T) {
		t.Setenv("GATEKEEPER_LICENSE_CLAIM_URL", "")
		t.Setenv("GATEKEEPER_LICENSE_SERVER_URL", "http://localhost:9090/v1/license/trial")
		if got := defaultClaimEndpoint(); got != "http://localhost:9090/v1/license/claim" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("non-trial-shaped server url falls back to default", func(t *testing.T) {
		t.Setenv("GATEKEEPER_LICENSE_CLAIM_URL", "")
		t.Setenv("GATEKEEPER_LICENSE_SERVER_URL", "http://localhost:9090/something-else")
		if got := defaultClaimEndpoint(); got != "https://api.querycop.com/v1/license/claim" {
			t.Errorf("got %q", got)
		}
	})
}

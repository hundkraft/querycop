package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ENTITLEMENTS-5-2: Dashboard locked-feature UI structural guards.
//
// These tests do NOT simulate the DOM — they only assert structural
// markers in the embedded static assets so a future cosmetic refactor
// can't silently delete the locked-tab scaffolding. Visual /
// interaction verification is manual; see PR description's smoke
// checklist.
//
// Goal: future PR can't accidentally regress this. Not: full UI
// coverage.

// fetchAsset GETs a static file via the registered Handler routes
// (mirrors the real serving path: embedded FS through `GET /`).
func fetchAsset(t *testing.T, h *Handler, path string) string {
	t.Helper()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d, want 200", path, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s body: %v", path, err)
	}
	return string(body)
}

// TestDashboard_TabsHaveFeatureAttr — every Pro/Enterprise-gated tab
// in the embedded index.html carries `data-feature="..."`. If a
// future refactor renames the attribute or drops it from a gated tab,
// the dashboard would silently let Community users click into a Pro
// surface. Pin the wiring direction (tab → feature, not the reverse).
//
// Audit Log is intentionally NOT in this list: E4-C's MultiLogger.Query
// memory fallback keeps the in-memory query-history view as a Core
// capability. Only `persistent_audit` (file-backed retention) is Pro,
// and that has no UI surface today. See entitlements-5-2-plan.md.
func TestDashboard_TabsHaveFeatureAttr(t *testing.T) {
	h := newTestHandler()
	html := fetchAsset(t, h, "/index.html")

	gatedTabs := map[string]string{
		"jit":                "JIT Access",
		"prometheus_metrics": "Metrics",
	}
	for feature, label := range gatedTabs {
		marker := `data-feature="` + feature + `"`
		if !strings.Contains(html, marker) {
			t.Errorf("index.html missing %s for %q tab", marker, label)
		}
	}

	// Audit Log tab must NOT be gated (Core in-memory window is
	// part of the Community baseline per E4-C). If a future PR
	// quietly tags it persistent_audit, this catches it.
	if strings.Contains(html, `data-feature="persistent_audit"`) {
		t.Errorf("index.html should NOT gate Audit Log on persistent_audit — " +
			"E4-C MultiLogger.Query memory fallback keeps query history as Core")
	}
}

// TestDashboard_HasApplyProGates — dashboard.js still exposes the
// applyProGates pipeline (querySelectorAll on data-feature + reads
// the /license features array via isFeatureEnabled). Pins the gate
// implementation against a refactor that removes either side.
func TestDashboard_HasApplyProGates(t *testing.T) {
	h := newTestHandler()
	js := fetchAsset(t, h, "/dashboard.js")

	required := []string{
		"applyProGates",         // function name
		"data-feature",          // selector token
		"isFeatureEnabled(",     // gate predicate
		"window.licenseStatus",  // /license response cache
		"refreshLicense",        // fetch entry point
	}
	for _, m := range required {
		if !strings.Contains(js, m) {
			t.Errorf("dashboard.js missing required marker %q — locked-tab gating may have regressed", m)
		}
	}
}

// TestDashboard_HasLockCardRenderer — the lock card body has to
// surface a CTA pointing at the pricing page. If a cosmetic refactor
// drops the upgrade link the dashboard becomes a dead-end for
// Community users staring at a locked tab. The pricing URL is the
// stable token; copy can drift.
func TestDashboard_HasLockCardRenderer(t *testing.T) {
	h := newTestHandler()
	js := fetchAsset(t, h, "/dashboard.js")

	required := []string{
		"renderLockCard",                 // function name
		"querycop.com/pricing",           // CTA destination (stable)
		"Upgrade to Pro",                 // Pro CTA copy
		"Contact sales",                  // Enterprise CTA copy
		`data-locked-feature="`,          // marker used by applyProGates idempotency
	}
	for _, m := range required {
		if !strings.Contains(js, m) {
			t.Errorf("dashboard.js missing lock-card marker %q", m)
		}
	}
}

// TestDashboard_PeriodicLicenseRefresh — the dashboard must keep
// re-fetching /license so a heartbeat downgrade flips the UI without
// a hard reload. We pin the setInterval(refreshLicense) call so a
// future "let's drop the polling, it's wasteful" refactor surfaces
// here as a regression of the heartbeat-downgrade observable contract.
func TestDashboard_PeriodicLicenseRefresh(t *testing.T) {
	h := newTestHandler()
	js := fetchAsset(t, h, "/dashboard.js")

	// We don't pin an exact cadence — the audit doc says 60s but
	// future tuning shouldn't fail this test. We DO pin that the
	// interval exists and refreshes the license.
	if !strings.Contains(js, "setInterval(refreshLicense") {
		t.Errorf("dashboard.js missing setInterval(refreshLicense, ...) — " +
			"heartbeat downgrade would no longer flip the UI without a reload")
	}

	// Fail-closed badge: when /license fetch fails, the user has to
	// see *something* explaining why gated tabs went dark.
	if !strings.Contains(js, "License check failed") {
		t.Errorf("dashboard.js missing fail-closed badge marker — " +
			"license fetch errors would silently lock tabs with no user feedback")
	}
}

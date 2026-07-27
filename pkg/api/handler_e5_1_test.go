package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/license"
)

// ENTITLEMENTS-5-1: /license endpoint reads directly from licenseProvider.
// These tests pin the consolidated single-source-of-truth path that
// replaced the pre-5-1 dual-write (Provider + apiHandler.licenseStatus).
//
// Pre-5-1 the heartbeat downgrade callback wrote BOTH provider.Set AND
// apiHandler.SetLicenseStatus; only the second one was visible to
// /license, while every Layer 2 gate (E4-B/C/D) read the first. A future
// refactor that updated only one side would silently desync the
// dashboard from runtime behavior. Post-5-1 there is exactly one write
// channel — Provider — and /license is just another reader.

// TestHandler_LicenseEndpoint_ProviderDirectRead exercises the post-5-1
// invariant directly: mutate the Provider (not the legacy
// SetLicenseStatus shim) and the /license response must reflect the new
// tier on the very next request. If this regresses, the dashboard would
// freeze on its construction-time tier while every runtime gate flips —
// the WIRING-1-class divergence ENTITLEMENTS-5 was meant to eliminate.
func TestHandler_LicenseEndpoint_ProviderDirectRead(t *testing.T) {
	provider := license.NewAtomicProvider(license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		IsTrial:         true,
		DaysUntilExpiry: 14,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
		Claims:          &license.Claims{Tier: license.TierPro, Company: "AcmeCo", License: "lic-001"},
	})
	h := newTestHandler(WithLicenseProvider(provider))

	// MED-1: company/features は認証後のみ返す。authed request を作る helper。
	authedLicenseReq := func() *http.Request {
		h.adminSessions.Set("license-session", sessionInfo{
			Expiry: time.Now().Unix() + 3600,
			Role:   "admin",
		})
		req := httptest.NewRequest("GET", "/license", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "license-session"})
		return req
	}

	// Baseline: /license reflects Pro.
	req := authedLicenseReq()
	w := httptest.NewRecorder()
	h.handleLicense(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("baseline status = %d, want 200", w.Code)
	}
	var resp1 map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode baseline: %v", err)
	}
	if resp1["tier"] != license.TierPro {
		t.Fatalf("baseline tier = %v, want %s", resp1["tier"], license.TierPro)
	}
	if resp1["company"] != "AcmeCo" {
		t.Fatalf("baseline company = %v, want AcmeCo", resp1["company"])
	}

	// Mutate Provider directly (NOT through SetLicenseStatus shim).
	// This simulates the heartbeat downgrade hot path post-5-1, where
	// bootstrap_license.go calls deps.licenseProvider.Set(fallback)
	// without touching apiHandler at all.
	provider.Set(license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
		Error:           "license revoked: provider-direct test",
	})

	// /license must now return Community.
	req2 := authedLicenseReq()
	w2 := httptest.NewRecorder()
	h.handleLicense(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("post-Set status = %d, want 200", w2.Code)
	}
	var resp2 map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode post-Set: %v", err)
	}
	if resp2["tier"] != license.TierCommunity {
		t.Errorf("post-Set tier = %v, want %s (Provider direct read regression)",
			resp2["tier"], license.TierCommunity)
	}
	if resp2["is_trial"] != false {
		t.Errorf("post-Set is_trial = %v, want false", resp2["is_trial"])
	}
	if _, ok := resp2["company"]; ok {
		t.Errorf("post-Set company should be absent (Claims=nil), got %v", resp2["company"])
	}

	// LicenseStatus() shim must agree.
	got := h.LicenseStatus()
	if got.Tier != license.TierCommunity {
		t.Errorf("LicenseStatus().Tier = %s, want %s", got.Tier, license.TierCommunity)
	}
	if got.Error == "" {
		t.Errorf("LicenseStatus().Error should carry downgrade reason")
	}
}

// TestHandler_LicenseEndpoint_FailClosedCommunity covers the #74-review
// fail-closed default. When neither WithLicenseStatus nor
// WithLicenseProvider is supplied, NewHandler synthesizes a
// Community-tier Provider so every Pro gate evaluates to "feature
// disabled" — and /license reports the same, instead of leaking a
// zero-value Status with Tier="" that the UI would have to special-case.
func TestHandler_LicenseEndpoint_FailClosedCommunity(t *testing.T) {
	h := newTestHandler() // no WithLicenseStatus, no WithLicenseProvider

	req := httptest.NewRequest("GET", "/license", nil)
	w := httptest.NewRecorder()
	h.handleLicense(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["tier"] != license.TierCommunity {
		t.Errorf("tier = %v, want %s (fail-closed default)", resp["tier"], license.TierCommunity)
	}
	if resp["valid"] != true {
		t.Errorf("valid = %v, want true (synthesized Community is valid)", resp["valid"])
	}
	if _, ok := resp["company"]; ok {
		t.Errorf("company should be absent (Claims=nil), got %v", resp["company"])
	}

	// LicenseStatus() shim must also see the synthesized default.
	got := h.LicenseStatus()
	if got.Tier != license.TierCommunity {
		t.Errorf("LicenseStatus().Tier = %s, want %s", got.Tier, license.TierCommunity)
	}
}

// TestHandler_LicenseEndpoint_WithLicenseStatusOnly covers the API-stable
// path: callers that pass only the legacy WithLicenseStatus option (no
// explicit Provider) must still see /license report the seeded tier.
// NewHandler seeds licenseProvider from licenseStatusSeed; if that wiring
// breaks, every WithLicenseStatus-only caller (e.g. older bootstrap code,
// integration tests) would silently downgrade to Community.
func TestHandler_LicenseEndpoint_WithLicenseStatusOnly(t *testing.T) {
	seed := license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		IsTrial:         true,
		DaysUntilExpiry: 7,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
		Claims:          &license.Claims{Tier: license.TierPro, Company: "SeedCo"},
	}
	h := newTestHandler(WithLicenseStatus(seed)) // no WithLicenseProvider

	// MED-1: company/features は認証後のみ。session cookie で authed request を作る。
	h.adminSessions.Set("license-session", sessionInfo{
		Expiry: time.Now().Unix() + 3600,
		Role:   "admin",
	})
	authedLicenseReq := func() *http.Request {
		req := httptest.NewRequest("GET", "/license", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "license-session"})
		return req
	}

	req := authedLicenseReq()
	w := httptest.NewRecorder()
	h.handleLicense(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["tier"] != license.TierPro {
		t.Errorf("tier = %v, want %s (WithLicenseStatus seed lost)", resp["tier"], license.TierPro)
	}
	if resp["is_trial"] != true {
		t.Errorf("is_trial = %v, want true", resp["is_trial"])
	}
	if resp["company"] != "SeedCo" {
		t.Errorf("company = %v, want SeedCo", resp["company"])
	}
	// days_until_expiry crosses JSON as float64.
	if v, _ := resp["days_until_expiry"].(float64); v != 7 {
		t.Errorf("days_until_expiry = %v, want 7", resp["days_until_expiry"])
	}

	// SetLicenseStatus shim must also flow through Provider — i.e.
	// runtime mutation through the legacy entry point still updates
	// the SSOT visible via /license.
	h.SetLicenseStatus(license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
	})

	req2 := authedLicenseReq()
	w2 := httptest.NewRecorder()
	h.handleLicense(w2, req2)
	var resp2 map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode post-shim: %v", err)
	}
	if resp2["tier"] != license.TierCommunity {
		t.Errorf("post-SetLicenseStatus tier = %v, want %s (shim → Provider not wired)",
			resp2["tier"], license.TierCommunity)
	}
}

// TestHandler_LicenseEndpoint_Unauthenticated_MinimalInfo は MED-1 の中核:
// 未認証 /license は tier / trial 系の最小情報のみを返し、企業名・有効機能を
// 漏らさない。dashboard の conversion nudge に必要なフィールドは残す。
func TestHandler_LicenseEndpoint_Unauthenticated_MinimalInfo(t *testing.T) {
	provider := license.NewAtomicProvider(license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		IsTrial:         true,
		DaysUntilExpiry: 9,
		InGracePeriod:   false,
		GraceDaysLeft:   0,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
		Claims:          &license.Claims{Tier: license.TierPro, Company: "SecretCorp"},
	})
	h := newTestHandler(WithLicenseProvider(provider), WithAdminAPIKey("admin-secret"))

	// 認証情報を一切付けないリクエスト。
	req := httptest.NewRequest("GET", "/license", nil)
	w := httptest.NewRecorder()
	h.handleLicense(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// conversion nudge 用フィールドは存在すること。
	if resp["tier"] != license.TierPro {
		t.Errorf("tier = %v, want %s", resp["tier"], license.TierPro)
	}
	if resp["is_trial"] != true {
		t.Errorf("is_trial = %v, want true", resp["is_trial"])
	}
	if v, _ := resp["days_until_expiry"].(float64); v != 9 {
		t.Errorf("days_until_expiry = %v, want 9", resp["days_until_expiry"])
	}
	if _, ok := resp["valid"]; !ok {
		t.Errorf("valid should be present for nudge")
	}
	if _, ok := resp["in_grace_period"]; !ok {
		t.Errorf("in_grace_period should be present for nudge")
	}
	if _, ok := resp["grace_days_left"]; !ok {
		t.Errorf("grace_days_left should be present for nudge")
	}

	// 機微フィールドは漏れていないこと (MED-1)。
	if v, ok := resp["company"]; ok {
		t.Errorf("MED-1 leak: unauthenticated /license returned company = %v", v)
	}
	if v, ok := resp["features"]; ok {
		t.Errorf("MED-1 leak: unauthenticated /license returned features = %v", v)
	}
	if v, ok := resp["all_features"]; ok {
		t.Errorf("MED-1 leak: unauthenticated /license returned all_features = %v", v)
	}
}

// TestHandler_LicenseEndpoint_Authenticated_FullInfo は MED-1 の対の検証:
// API key Bearer / session cookie / どちらの認証経路でも company と features が
// 返ること (= dashboard ログイン後の Pro 機能 grayout が動く)。
func TestHandler_LicenseEndpoint_Authenticated_FullInfo(t *testing.T) {
	provider := license.NewAtomicProvider(license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		IsTrial:         false,
		DaysUntilExpiry: 30,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
		Claims:          &license.Claims{Tier: license.TierPro, Company: "AcmeCo"},
	})
	h := newTestHandler(WithLicenseProvider(provider), WithAdminAPIKey("admin-secret"))

	assertFull := func(t *testing.T, mutate func(*http.Request)) {
		t.Helper()
		req := httptest.NewRequest("GET", "/license", nil)
		mutate(req)
		w := httptest.NewRecorder()
		h.handleLicense(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		var resp map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp["company"] != "AcmeCo" {
			t.Errorf("authenticated /license company = %v, want AcmeCo", resp["company"])
		}
		feats, ok := resp["features"].([]interface{})
		if !ok || len(feats) == 0 {
			t.Errorf("authenticated /license features missing/empty: %v", resp["features"])
		}
		if _, ok := resp["all_features"]; !ok {
			t.Errorf("authenticated /license all_features should be present")
		}
	}

	t.Run("api key bearer", func(t *testing.T) {
		assertFull(t, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer admin-secret")
		})
	})

	t.Run("session cookie", func(t *testing.T) {
		h.adminSessions.Set("sess-full", sessionInfo{
			Expiry: time.Now().Unix() + 3600,
			Role:   "admin",
		})
		assertFull(t, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess-full"})
		})
	})

	// 誤った Bearer は未認証扱い (機微フィールドを漏らさない)。
	t.Run("wrong bearer is unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/license", nil)
		req.Header.Set("Authorization", "Bearer wrong-key")
		w := httptest.NewRecorder()
		h.handleLicense(w, req)
		var resp map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if _, ok := resp["company"]; ok {
			t.Errorf("MED-1 leak: wrong Bearer returned company")
		}
		if _, ok := resp["features"]; ok {
			t.Errorf("MED-1 leak: wrong Bearer returned features")
		}
	})
}

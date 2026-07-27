package api

// ENTITLEMENTS-4-B shared test helpers.
//
// OSS-SPLIT S1 PR4b: proProviderE4B / assert403Envelope は他のタグなし /
// pro テストからも参照されるためここ (タグなし) に残す。実際の gate テスト
// (masking / breakglass / slack の CommunityReturns403 / HeartbeatDowngrade)
// は /masking/* /breakglass/* /slack/interactions route を叩くが、これらは
// registerProRoutes (handler_pro.go) でのみ登録されるため community ビルドでは
// 未登録 → 403 にならない。したがって gate テストは handler_e4b_gates_pro_test.go
// (//go:build pro) へ移設した。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hundkraft/querycop/pkg/license"
)

// proProviderE4B is a fresh AtomicProvider seeded with Pro defaults — used
// where the test needs to mutate the provider mid-test (downgrade flow).
// proProvider in handler_e4a2_test.go returns a static value; we want
// .Set() capability here.
func proProviderE4B() *license.AtomicProvider {
	return license.NewAtomicProvider(license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
	})
}

// assert403Envelope verifies the stable JSON 403 envelope every Pro
// gate handler emits. CLI / dashboard consumers rely on these keys.
func assert403Envelope(t *testing.T, w *httptest.ResponseRecorder, wantFeature string) {
	t.Helper()
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403; body=%q", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type=%q, want application/json", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("403 body must be valid JSON: %v (raw=%q)", err, w.Body.String())
	}
	if body["required_feature"] != wantFeature {
		t.Errorf("required_feature=%q, want %q", body["required_feature"], wantFeature)
	}
	if !strings.HasPrefix(body["upgrade_url"], "https://") {
		t.Errorf("upgrade_url should be https://, got %q", body["upgrade_url"])
	}
	if body["error"] == "" {
		t.Errorf("error should be non-empty, got %q", body["error"])
	}
}

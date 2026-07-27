package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/proxy"
)

// ENTITLEMENTS-4-A3: /api/v1/review (CI/CD migration review) is a Pro
// feature gated by FeatureCICDGate. The gate is per-request (Layer 2)
// so heartbeat downgrades take effect even on a long-running process.
// /api/v1/simulate stays open as the Community evaluation surface.
//
// OSS-SPLIT S1: /api/v1/review の gate テスト (TestHandleReview_*) は
// route が pro ビルドのみ登録されるため handler_e4a3_pro_test.go へ移設。
// simulate は Community surface なのでタグなしのままここに残す。

const reviewSQL = `{"sql":"DELETE FROM users;"}`

// TestHandleSimulate_StaysOpenOnCommunity confirms /api/v1/simulate is
// NOT gated — Community must keep evaluation/preview working per
// docs/entitlements.md §3.1 (basic AI risk scoring is a Core feature).
//
// We assert simply "the route is reachable" by checking that we do not
// hit the cicd_gate 403 envelope. The simulate handler may itself
// return non-200 for invalid bodies — that is acceptable, only 403 +
// "required_feature":"cicd_gate" would indicate the gate had been
// applied to simulate by mistake.
func TestHandleSimulate_StaysOpenOnCommunity(t *testing.T) {
	interceptor := proxy.NewApprovalInterceptor(100 * time.Millisecond)
	h := NewHandler(interceptor, WithLicenseProvider(communityProvider()))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("POST", "/api/v1/simulate", strings.NewReader(reviewSQL))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "cicd_gate") {
		t.Errorf("simulate must NOT use the CI/CD gate (Community evaluation surface); got 403 with cicd_gate body=%q", w.Body.String())
	}
}

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/ratelimit"
)

func TestAuthMiddleware_DashboardNoAuth(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/", "/index.html"} {
		req := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("path %s: expected 200, got %d", path, w.Code)
		}
	}
}

func TestAuthMiddleware_APIRequiresAuth(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// No auth header
	req := httptest.NewRequest("GET", "/requests", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without auth, got %d", w.Code)
	}

	// Wrong token
	req = httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Bearer wrong-key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 with wrong key, got %d", w.Code)
	}

	// Correct token
	req = httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Bearer secret-key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 with correct key, got %d", w.Code)
	}
}

func TestAuthMiddleware_InvalidFormat(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Basic auth instead of Bearer
	req := httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 with Basic auth, got %d", w.Code)
	}
}

// --- QA追加テスト: エッジケース ---

func TestAuthMiddleware_NoHeader(t *testing.T) {
	nextCalled := false
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/requests", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
	if nextCalled {
		t.Error("next handler should not have been called without auth header")
	}
}

func TestAuthMiddleware_ValidToken(t *testing.T) {
	nextCalled := false
	handler := AuthMiddleware("test-secret", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Bearer test-secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !nextCalled {
		t.Error("next handler should have been called with valid token")
	}
}

func TestAuthMiddleware_EmptyBearer(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Bearer ")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 with empty Bearer, got %d", w.Code)
	}
}

func TestAuthMiddleware_BearerWithoutSpace(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// "Bearer" without space should fail
	req := httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Bearersecret-key")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 with 'Bearersecret-key', got %d", w.Code)
	}
}

func TestAuthMiddleware_POST_Endpoints(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// POST /approve without auth
	req := httptest.NewRequest("POST", "/approve?id=123", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for POST /approve without auth, got %d", w.Code)
	}

	// POST /reject without auth
	req = httptest.NewRequest("POST", "/reject?id=123", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for POST /reject without auth, got %d", w.Code)
	}

	// POST /approve with correct auth
	req = httptest.NewRequest("POST", "/approve?id=123", nil)
	req.Header.Set("Authorization", "Bearer secret-key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for POST /approve with auth, got %d", w.Code)
	}
}

func TestAuthMiddleware_DashboardIndexHTML(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// GET /index.html should pass without auth
	req := httptest.NewRequest("GET", "/index.html", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for GET /index.html, got %d", w.Code)
	}
}

func TestAuthMiddleware_TimingAttackResistance(t *testing.T) {
	// subtle.ConstantTimeCompare を使っていることを確認するテスト
	// 正しいトークンの先頭一致だけでは通過しないことを確認
	handler := AuthMiddleware("secret-key-long-value", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 先頭一致のトークン
	req := httptest.NewRequest("GET", "/requests", nil)
	req.Header.Set("Authorization", "Bearer secret-key")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for partial token match, got %d", w.Code)
	}
}

// --- F-12/F-25: CSP header test ---

func TestSecurityHeaders_CSP_NoUnsafeInline(t *testing.T) {
	handler := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "'unsafe-eval'") {
		t.Error("CSP should not contain unsafe-eval")
	}
	// script-src should be 'self' only (no unsafe-inline)
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Error("CSP script-src should not contain unsafe-inline after JS externalization")
	}
	if !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP should contain script-src 'self', got: %s", csp)
	}
}

func TestAuthMiddleware_AuthLoginBypass(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// /auth/login should bypass auth
	req := httptest.NewRequest("POST", "/auth/login", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for /auth/login, got %d", w.Code)
	}
}

func TestAuthMiddleware_DashboardJsBypass(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/dashboard.js", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for /dashboard.js, got %d", w.Code)
	}
}

// --- F-02+F-07: /metrics は認証必須 ---

func TestAuthMiddleware_MetricsRequiresAuth(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// /metrics without auth -> 401
	req := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for /metrics without auth, got %d", w.Code)
	}

	// /metrics with auth -> 200
	req = httptest.NewRequest("GET", "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret-key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for /metrics with auth, got %d", w.Code)
	}
}

func TestAuthMiddleware_HealthzReadyzNoAuth(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/healthz", "/readyz"} {
		req := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("path %s: expected 200 without auth, got %d", path, w.Code)
		}
	}
}

func TestAuthMiddleware_LicenseNoAuth(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/license", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for /license without auth, got %d", w.Code)
	}
}

func TestAuthMiddleware_WsBypassForHandlerAuth(t *testing.T) {
	handler := AuthMiddleware("secret-key", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// /ws should bypass middleware auth (handler does its own token check)
	req := httptest.NewRequest("GET", "/ws", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for /ws (handler-level auth), got %d", w.Code)
	}
}

// --- SecurityHeaders テスト ---

func TestSecurityHeaders(t *testing.T) {
	handler := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	checks := map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
		"X-XSS-Protection":          "0",
	}
	for header, expected := range checks {
		if got := rec.Header().Get(header); got != expected {
			t.Errorf("%s: expected %q, got %q", header, expected, got)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp == "" {
		t.Error("missing Content-Security-Policy header")
	}
}

// --- HTTPRateLimit テスト ---

func TestHTTPRateLimit(t *testing.T) {
	limiter := ratelimit.New(ratelimit.Config{
		RequestsPerSecond: 1,
		BurstSize:         2,
		BlockDuration:     1 * time.Second,
	})
	defer limiter.Stop()

	handler := HTTPRateLimitMiddleware(limiter, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 3回リクエスト: 1-2回目は200、3回目は429
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/requests", nil)
		req.RemoteAddr = "192.168.1.1:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if i < 2 && rec.Code != 200 {
			t.Errorf("request %d: expected 200, got %d", i, rec.Code)
		}
		if i == 2 && rec.Code != 429 {
			t.Errorf("request %d: expected 429, got %d", i, rec.Code)
		}
	}
}

// --- S-05: Masking API の role check 強化 ---

// sessionStub はテスト用の SessionValidator 実装。role を固定して返す。
func sessionStub(authenticated bool, role string) SessionValidator {
	return func(r *http.Request) (bool, string) {
		return authenticated, role
	}
}

func TestAuthMiddleware_MaskingWrite_AdminAllowed(t *testing.T) {
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "admin"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("POST", "/masking/rules", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for admin POST /masking/rules, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestAuthMiddleware_MaskingWrite_APIKeyRoleAllowed(t *testing.T) {
	// role == "" は API key 由来（full admin）
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, ""),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("POST", "/masking/rules", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for API-key session POST /masking/rules, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestAuthMiddleware_MaskingWrite_SeniorDevDenied(t *testing.T) {
	// senior_dev でも masking write は拒否されるべき（S-05 の核）
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "senior_dev"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	for _, method := range []string{"POST", "PUT", "DELETE"} {
		req := httptest.NewRequest(method, "/masking/rules", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s /masking/rules as senior_dev: expected 403, got %d", method, w.Code)
		}
		if !strings.Contains(w.Body.String(), "admin role required") {
			t.Errorf("%s /masking/rules as senior_dev: expected 'admin role required' body, got %s", method, w.Body.String())
		}
	}
}

func TestAuthMiddleware_MaskingWrite_JuniorDevDenied(t *testing.T) {
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "junior_dev"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("POST", "/masking/rules", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for junior_dev POST /masking/rules, got %d", w.Code)
	}
}

// FINDING-3 (SEC 監査 R2): 機微な read (監査ログ・録画 SQL(PII)・JIT 情報・pending SQL) は
// senior_dev 以上に限定される。最小権限 read_only は 403。
func TestAuthMiddleware_SensitiveRead_ReadOnlyDenied(t *testing.T) {
	for _, path := range []string{"/audit", "/sessions/detail?id=x", "/access/active", "/requests", "/explain?id=x"} {
		handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "read_only"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("read_only GET %s: expected 403 (sensitive read gate), got %d", path, w.Code)
		}
	}
}

// senior_dev 以上は機微 read を閲覧できる (over-block していないこと)。
func TestAuthMiddleware_SensitiveRead_SeniorAllowed(t *testing.T) {
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "senior_dev"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest("GET", "/audit", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("senior_dev GET /audit: expected 200, got %d body=%s", w.Code, w.Body.String())
	}
}

// 非機微 read (/policies 等) は read_only でも閲覧可 (over-gate していないことの回帰)。
func TestAuthMiddleware_NonSensitiveRead_ReadOnlyAllowed(t *testing.T) {
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "read_only"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest("GET", "/policies", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("read_only GET /policies: expected 200 (non-sensitive), got %d", w.Code)
	}
}

// A-1: GET /explain は pending request の RiskScore/RiskReason/DBUser (機微) を
// 返すため readSensitivePath に含まれる。read_only / junior_dev は 403。
func TestAuthMiddleware_ExplainRead_LowRoleDenied(t *testing.T) {
	for _, role := range []string{"read_only", "junior_dev"} {
		handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, role),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req := httptest.NewRequest("GET", "/explain?id=abc", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s GET /explain: expected 403 (sensitive read gate), got %d body=%s", role, w.Code, w.Body.String())
		}
	}
}

// A-1: senior_dev 以上は /explain を閲覧できる (over-block していないこと)。
func TestAuthMiddleware_ExplainRead_SeniorAllowed(t *testing.T) {
	for _, role := range []string{"senior_dev", "admin", ""} {
		handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, role),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req := httptest.NewRequest("GET", "/explain?id=abc", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("role %q GET /explain: expected 200, got %d body=%s", role, w.Code, w.Body.String())
		}
	}
}

// A-1: OIDC bearer 経路でも /explain は senior 未満 (read_only 相当) で 403 になる。
func TestAuthMiddleware_ExplainRead_OIDCLowRoleDenied(t *testing.T) {
	// hasAdmin=false, hasSenior=false → read_only 相当
	oidcLow := func(ctx context.Context, token string) (ok, hasAdmin, hasSenior bool, subject string) {
		return true, false, false, "alice"
	}
	h := AuthMiddlewareWithOIDC("apikey-not-matching", oidcLow, nil,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest("GET", "/explain?id=abc", nil)
	req.Header.Set("Authorization", "Bearer some-oidc-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("OIDC read_only GET /explain: expected 403, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestAuthMiddleware_MaskingWrite_ReadOnlyDenied(t *testing.T) {
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "read_only"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("PUT", "/masking/config", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for read_only PUT /masking/config, got %d", w.Code)
	}
}

func TestAuthMiddleware_MaskingRead_SeniorDevAllowed(t *testing.T) {
	// GET /masking/rules は read なので senior_dev も通過
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "senior_dev"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("GET", "/masking/rules", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for senior_dev GET /masking/rules, got %d", w.Code)
	}
}

func TestAuthMiddleware_GeneralWrite_SeniorDevAllowed(t *testing.T) {
	// masking 以外の一般 write は senior_dev 通過（既存挙動維持）
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "senior_dev"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("POST", "/approve?id=abc", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for senior_dev POST /approve, got %d", w.Code)
	}
}

func TestAuthMiddleware_GeneralWrite_JuniorDevDenied(t *testing.T) {
	// junior_dev は一般 write も拒否
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "junior_dev"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	req := httptest.NewRequest("POST", "/approve?id=abc", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for junior_dev POST /approve, got %d", w.Code)
	}
}

func TestAuthMiddleware_Simulate_ReadOnlyAllowed(t *testing.T) {
	// read_only でも simulate/review/logout は通過する（writeBypassPath）
	handler := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "read_only"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

	for _, path := range []string{"/api/v1/simulate", "/api/v1/review", "/auth/logout"} {
		req := httptest.NewRequest("POST", path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("read_only POST %s: expected 200, got %d", path, w.Code)
		}
	}
}

func TestAdminOnlyWritePath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/masking/rules", true},
		{"/masking/config", true},
		// H2: 特権 mutating パスは admin 限定
		{"/policies", true},
		{"/access/request", true},
		{"/access/approve", true},
		{"/access/reject", true},
		{"/access/revoke", true},
		{"/breakglass/activate", true},
		{"/breakglass/deactivate", true},
		// query 承認フロー (/approve /reject) は JIT とは別物 → senior 許容のまま
		{"/approve", false},
		{"/reject", false},
		{"/api/v1/simulate", false},
		{"/api/v1/review", false},
	}
	for _, tt := range tests {
		if got := adminOnlyWritePath(tt.path); got != tt.want {
			t.Errorf("adminOnlyWritePath(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// H2: senior_dev が特権 mutating エンドポイントで 403、admin が許可されることを
// session 経路 (fullAdmin/seniorOrAbove) で検証する回帰テスト。
func TestAuthMiddleware_H2_PrivilegedWrite_SeniorDevDenied(t *testing.T) {
	privilegedPaths := []string{
		"/policies",
		"/access/request",
		"/access/approve",
		"/access/reject",
		"/access/revoke",
		"/breakglass/activate",
		"/breakglass/deactivate",
	}
	methodFor := func(path string) string {
		if path == "/policies" {
			return "PUT"
		}
		return "POST"
	}

	for _, path := range privilegedPaths {
		// senior_dev → 403 admin role required
		hSenior := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "senior_dev"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req := httptest.NewRequest(methodFor(path), path, nil)
		w := httptest.NewRecorder()
		hSenior.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("senior_dev %s %s: expected 403, got %d body=%s", methodFor(path), path, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "admin role required") {
			t.Errorf("senior_dev %s %s: expected 'admin role required', got %s", methodFor(path), path, w.Body.String())
		}

		// admin → 200
		hAdmin := AuthMiddlewareWithOIDC("", nil, sessionStub(true, "admin"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req2 := httptest.NewRequest(methodFor(path), path, nil)
		w2 := httptest.NewRecorder()
		hAdmin.ServeHTTP(w2, req2)
		if w2.Code != http.StatusOK {
			t.Errorf("admin %s %s: expected 200, got %d body=%s", methodFor(path), path, w2.Code, w2.Body.String())
		}

		// API key session (role == "") → 200 (full admin)
		hAPIKey := AuthMiddlewareWithOIDC("", nil, sessionStub(true, ""),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		req3 := httptest.NewRequest(methodFor(path), path, nil)
		w3 := httptest.NewRecorder()
		hAPIKey.ServeHTTP(w3, req3)
		if w3.Code != http.StatusOK {
			t.Errorf("api-key %s %s: expected 200, got %d body=%s", methodFor(path), path, w3.Code, w3.Body.String())
		}
	}
}

// H2: OIDC bearer 経路でも senior_dev (hasSenior, !hasAdmin) が特権 write で
// 403 になることを検証する。
func TestAuthMiddleware_H2_PrivilegedWrite_OIDCSeniorDenied(t *testing.T) {
	// hasAdmin=false, hasSenior=true を返す OIDC validator
	oidcSenior := func(ctx context.Context, token string) (ok, hasAdmin, hasSenior bool, subject string) {
		return true, false, true, "alice"
	}
	h := AuthMiddlewareWithOIDC("apikey-not-matching", oidcSenior, nil,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))

	req := httptest.NewRequest("POST", "/access/approve?id=x", nil)
	req.Header.Set("Authorization", "Bearer some-oidc-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("OIDC senior_dev POST /access/approve: expected 403, got %d body=%s", w.Code, w.Body.String())
	}

	// hasAdmin=true → 200
	oidcAdmin := func(ctx context.Context, token string) (ok, hasAdmin, hasSenior bool, subject string) {
		return true, true, true, "boss"
	}
	hA := AuthMiddlewareWithOIDC("apikey-not-matching", oidcAdmin, nil,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	reqA := httptest.NewRequest("POST", "/access/approve?id=x", nil)
	reqA.Header.Set("Authorization", "Bearer some-oidc-token")
	wA := httptest.NewRecorder()
	hA.ServeHTTP(wA, reqA)
	if wA.Code != http.StatusOK {
		t.Errorf("OIDC admin POST /access/approve: expected 200, got %d body=%s", wA.Code, wA.Body.String())
	}
}

// H5 plumbing: AuthMiddleware が認証 principal を request context に載せ、
// AuthIdentityFrom で取り出せることを検証する。
func TestAuthMiddleware_IdentityPropagation(t *testing.T) {
	tests := []struct {
		name        string
		apiKey      string
		oidc        OIDCValidator
		session     SessionValidator
		authHeader  string
		wantSubject string
		wantMethod  string
	}{
		{
			name:        "api-key",
			apiKey:      "secret-key",
			authHeader:  "Bearer secret-key",
			wantSubject: "api-key",
			wantMethod:  "apikey",
		},
		{
			name:        "session-admin",
			session:     sessionStub(true, "admin"),
			wantSubject: "session:admin",
			wantMethod:  "session",
		},
		{
			name: "oidc-subject",
			oidc: func(ctx context.Context, token string) (ok, hasAdmin, hasSenior bool, subject string) {
				return true, true, true, "alice@example.com"
			},
			authHeader:  "Bearer x",
			wantSubject: "alice@example.com",
			wantMethod:  "oidc",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got AuthIdentity
			var ok bool
			h := AuthMiddlewareWithOIDC(tt.apiKey, tt.oidc, tt.session,
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got, ok = AuthIdentityFrom(r)
					w.WriteHeader(http.StatusOK)
				}))
			req := httptest.NewRequest("GET", "/requests", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", w.Code)
			}
			if !ok {
				t.Fatal("expected AuthIdentity in context")
			}
			if got.Subject != tt.wantSubject {
				t.Errorf("subject: got %q want %q", got.Subject, tt.wantSubject)
			}
			if got.Method != tt.wantMethod {
				t.Errorf("method: got %q want %q", got.Method, tt.wantMethod)
			}
		})
	}
}

func TestHTTPRateLimit_HealthzExempt(t *testing.T) {
	limiter := ratelimit.New(ratelimit.Config{
		RequestsPerSecond: 0.001, // ほぼ全てブロック
		BurstSize:         1,
		BlockDuration:     1 * time.Second,
	})
	defer limiter.Stop()

	handler := HTTPRateLimitMiddleware(limiter, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// /healthzは常に通過
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest("GET", "/healthz", nil)
		req.RemoteAddr = "192.168.1.1:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Errorf("/healthz request %d: expected 200, got %d", i, rec.Code)
		}
	}
}

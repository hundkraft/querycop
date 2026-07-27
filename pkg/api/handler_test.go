package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/audit"
	"github.com/hundkraft/querycop/pkg/auth"
	"github.com/hundkraft/querycop/pkg/license"
	"github.com/hundkraft/querycop/pkg/proxy"
)

// --- Test helpers ---

// newTestHandler は基本的な依存関係を組み立てた Handler を返す。
func newTestHandler(opts ...HandlerOption) *Handler {
	interceptor := proxy.NewApprovalInterceptor(100 * time.Millisecond)
	defaults := []HandlerOption{}
	return NewHandler(interceptor, append(defaults, opts...)...)
}

// newTestHandlerFull は community-safe な依存を有効化した Handler を返す。
//
// OSS-SPLIT S1 PR4b: 以前は breakglass / masking も配線して
// (*Handler, *breakglass.Manager, audit.Logger, *masking.Engine, *auth.PolicyEngine)
// を返していたが、pkg/breakglass / pkg/masking は pro 限定になった。これらを
// 使う handler テスト (handleBreakGlass* / handleMasking*) は
// handler_masking_breakglass_pro_test.go (//go:build pro) へ移設し、そこに専用の
// pro helper (newTestHandlerPro) を置く。タグなし側のテストは community-safe な
// 経路 (approve/reject/auth/audit/policy/simulate 等) だけを叩くのでこの helper で足りる。
func newTestHandlerFull(t *testing.T) (*Handler, audit.Logger, *auth.PolicyEngine) {
	t.Helper()
	interceptor := proxy.NewApprovalInterceptor(100 * time.Millisecond)
	auditLog := audit.NewMemoryLogger(100)
	policyEngine := auth.NewPolicyEngine()

	h := NewHandler(interceptor,
		// proProvider() (handler_e4a2_test.go) で Pro license を与え、
		// 万一 Pro gate を通る経路があっても 403 で落ちないようにする。
		WithLicenseProvider(proProvider()),
		WithAuditLog(auditLog),
		WithPolicyEngine(policyEngine),
		WithAdminAPIKey("secret-key"),
	)
	return h, auditLog, policyEngine
}

// --- /approve and /reject tests ---

func TestHandleApprove_MissingID(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("POST", "/approve", nil)
	w := httptest.NewRecorder()
	h.handleApprove(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
	if !strings.Contains(w.Body.String(), "missing id") {
		t.Errorf("body %q does not contain 'missing id'", w.Body.String())
	}
}

func TestHandleApprove_NonExistentID(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("POST", "/approve?id=nonexistent", nil)
	w := httptest.NewRecorder()
	h.handleApprove(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestHandleApprove_Success(t *testing.T) {
	h := newTestHandler()

	// Pending request を用意する（goroutine で UPDATE を送り、承認待ちにする）
	query := "UPDATE users SET name='x'"
	ready := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		_, _ = h.interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	// pending が立つのを待つ
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending := h.interceptor.ListPending()
		if len(pending) > 0 {
			ready <- pending[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case id := <-ready:
		req := httptest.NewRequest("POST", "/approve?id="+id, nil)
		w := httptest.NewRecorder()
		h.handleApprove(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "approved") {
			t.Errorf("body %q does not contain 'approved'", w.Body.String())
		}
		<-done
	default:
		t.Fatal("pending request not created in time")
	}
}

func TestHandleReject_MissingID(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("POST", "/reject", nil)
	w := httptest.NewRecorder()
	h.handleReject(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleReject_NonExistentID(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("POST", "/reject?id=nonexistent", nil)
	w := httptest.NewRecorder()
	h.handleReject(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

// --- /policies (GET / PUT) ---

func TestHandleGetPolicies(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("GET", "/policies", nil)
	w := httptest.NewRecorder()
	h.handleGetPolicies(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	// JSON 形式で返ること
	var result map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Errorf("body is not valid JSON: %v", err)
	}
}

func TestHandleUpdatePolicies_Success(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	policyJSON := `{"roles":{"dev":{"allowed_actions":["SELECT"]}},"user_roles":{"alice":"dev"}}`
	req := httptest.NewRequest("PUT", "/policies", strings.NewReader(policyJSON))
	w := httptest.NewRecorder()
	h.handleUpdatePolicies(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
}

func TestHandleUpdatePolicies_InvalidJSON(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("PUT", "/policies", strings.NewReader(`{invalid`))
	w := httptest.NewRecorder()
	h.handleUpdatePolicies(w, req)
	if w.Code != http.StatusInternalServerError && w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 or 500", w.Code)
	}
}

func TestHandleUpdatePolicies_BodyTooLarge(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	big := bytes.Repeat([]byte("x"), int(maxRequestBodySize)+1024)
	req := httptest.NewRequest("PUT", "/policies", bytes.NewReader(big))
	w := httptest.NewRecorder()
	h.handleUpdatePolicies(w, req)
	if w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 413 or 400", w.Code)
	}
}

// --- /audit ---

func TestHandleAuditLog_NotEnabled(t *testing.T) {
	// auditLog が nil の場合 503
	h := newTestHandler() // no WithAuditLog
	req := httptest.NewRequest("GET", "/audit", nil)
	w := httptest.NewRecorder()
	h.handleAuditLog(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

func TestHandleAuditLog_Success(t *testing.T) {
	h, auditLog, _ := newTestHandlerFull(t)
	// テスト用エントリ
	auditLog.Log(audit.Entry{
		ID:        "test-entry-1",
		EventType: audit.EventApproved,
		DBUser:    "alice",
		Database:  "test",
		Timestamp: time.Now(),
	})

	req := httptest.NewRequest("GET", "/audit?limit=10", nil)
	w := httptest.NewRecorder()
	h.handleAuditLog(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	// JSON array
	var entries []audit.Entry
	if err := json.Unmarshal(w.Body.Bytes(), &entries); err != nil {
		t.Errorf("body is not JSON array: %v", err)
	}
}

func TestHandleAuditLog_InvalidSince(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("GET", "/audit?since=invalid-date", nil)
	w := httptest.NewRecorder()
	h.handleAuditLog(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleAuditLog_InvalidLimit(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("GET", "/audit?limit=-1", nil)
	w := httptest.NewRecorder()
	h.handleAuditLog(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleAuditLog_Filter(t *testing.T) {
	h, auditLog, _ := newTestHandlerFull(t)
	auditLog.Log(audit.Entry{EventType: audit.EventApproved, DBUser: "alice", Timestamp: time.Now()})
	auditLog.Log(audit.Entry{EventType: audit.EventRejected, DBUser: "bob", Timestamp: time.Now()})

	req := httptest.NewRequest("GET", "/audit?user=alice", nil)
	w := httptest.NewRecorder()
	h.handleAuditLog(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
}

// --- /auth/me and /auth/logout ---

func TestHandleAuthMe_NoCookie(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("GET", "/auth/me", nil)
	w := httptest.NewRecorder()
	h.handleAuthMe(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if !strings.Contains(w.Body.String(), `"authenticated":false`) {
		t.Errorf("body %q does not contain 'authenticated:false'", w.Body.String())
	}
}

func TestHandleAuthMe_InvalidCookie(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("GET", "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "bogus"})
	w := httptest.NewRecorder()
	h.handleAuthMe(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if !strings.Contains(w.Body.String(), `"authenticated":false`) {
		t.Errorf("body %q does not contain 'authenticated:false'", w.Body.String())
	}
}

func TestHandleAuthMe_ValidSession(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	// Setup a valid session
	h.adminSessions.Set("good-token", sessionInfo{
		Expiry: time.Now().Unix() + 3600,
		Role:   "admin",
	})
	req := httptest.NewRequest("GET", "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "good-token"})
	w := httptest.NewRecorder()
	h.handleAuthMe(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if !strings.Contains(w.Body.String(), `"authenticated":true`) {
		t.Errorf("body %q does not contain 'authenticated:true'", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"role":"admin"`) {
		t.Errorf("body %q does not contain 'role:admin'", w.Body.String())
	}
}

func TestHandleAuthMe_ExpiredSession(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	h.adminSessions.Set("expired-token", sessionInfo{
		Expiry: time.Now().Unix() - 3600, // expired
		Role:   "admin",
	})
	req := httptest.NewRequest("GET", "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "expired-token"})
	w := httptest.NewRecorder()
	h.handleAuthMe(w, req)
	if !strings.Contains(w.Body.String(), `"authenticated":false`) {
		t.Errorf("expired session should return authenticated:false, got %q", w.Body.String())
	}
}

func TestHandleAuthLogout_Success(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	h.adminSessions.Set("to-delete", sessionInfo{
		Expiry: time.Now().Unix() + 3600,
		Role:   "admin",
	})
	req := httptest.NewRequest("POST", "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "to-delete"})
	w := httptest.NewRecorder()
	h.handleAuthLogout(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	// session deleted
	if _, ok := h.adminSessions.Get("to-delete"); ok {
		t.Error("session should have been deleted")
	}
	// cookie cleared
	cookies := w.Result().Cookies()
	var sessCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil {
		t.Fatal("session cookie not cleared")
	}
	if sessCookie.MaxAge >= 0 {
		t.Errorf("cookie MaxAge = %d, want negative", sessCookie.MaxAge)
	}
}

func TestHandleAuthLogout_NoCookie(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("POST", "/auth/logout", nil)
	w := httptest.NewRecorder()
	h.handleAuthLogout(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d (logout should succeed even without cookie)", w.Code, http.StatusOK)
	}
}

// --- /auth/login ---

func TestHandleAuthLogin_InvalidJSON(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("POST", "/auth/login", strings.NewReader(`{not json`))
	w := httptest.NewRecorder()
	h.handleAuthLogin(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleAuthLogin_WrongKey(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	body := `{"api_key":"wrong-key"}`
	req := httptest.NewRequest("POST", "/auth/login", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.handleAuthLogin(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func TestHandleAuthLogin_Success(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	body := `{"api_key":"secret-key"}`
	req := httptest.NewRequest("POST", "/auth/login", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.handleAuthLogin(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	// session cookie が設定されていること
	cookies := w.Result().Cookies()
	found := false
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			found = true
			if c.Value == "" {
				t.Error("cookie value is empty")
			}
		}
	}
	if !found {
		t.Error("session cookie not set")
	}
}

func TestHandleAuthLogin_EmptyAPIKey(t *testing.T) {
	// APIキーが設定されていない Handler
	h := newTestHandler() // no WithAdminAPIKey
	body := `{"api_key":"anything"}`
	req := httptest.NewRequest("POST", "/auth/login", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.handleAuthLogin(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

// --- /simulate ---

func TestHandleSimulate_Success(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	body := `{"db_user":"alice","query":"DELETE FROM users WHERE id=1","database":"test"}`
	req := httptest.NewRequest("POST", "/api/v1/simulate", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.handleSimulate(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	var result proxy.DecisionExplanation
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Errorf("body is not DecisionExplanation JSON: %v", err)
	}
}

func TestHandleSimulate_MissingQuery(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	body := `{"db_user":"alice","database":"test"}`
	req := httptest.NewRequest("POST", "/api/v1/simulate", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.handleSimulate(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleSimulate_MissingDBUser(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	body := `{"query":"SELECT 1","database":"test"}`
	req := httptest.NewRequest("POST", "/api/v1/simulate", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.handleSimulate(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleSimulate_InvalidJSON(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	req := httptest.NewRequest("POST", "/api/v1/simulate", strings.NewReader(`{invalid`))
	w := httptest.NewRecorder()
	h.handleSimulate(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// --- /healthz /readyz ---

func TestHandleHealthz(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("GET", "/healthz", nil)
	w := httptest.NewRecorder()
	h.handleHealthz(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Errorf("body %q missing 'status:ok'", w.Body.String())
	}
}

func TestHandleReadyz_NoBackend(t *testing.T) {
	// backendAddr が空の場合は ready を返す
	h := newTestHandler()
	req := httptest.NewRequest("GET", "/readyz", nil)
	w := httptest.NewRecorder()
	h.handleReadyz(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
}

func TestHandleReadyz_BackendUnreachable(t *testing.T) {
	h := NewHandler(proxy.NewApprovalInterceptor(100*time.Millisecond),
		WithBackendAddr("127.0.0.1:1"))
	req := httptest.NewRequest("GET", "/readyz", nil)
	w := httptest.NewRecorder()
	h.handleReadyz(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

// --- /requests (list pending) ---

func TestHandleListRequests_Empty(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("GET", "/requests", nil)
	w := httptest.NewRecorder()
	h.handleListRequests(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", w.Code, http.StatusOK)
	}
	if !strings.Contains(w.Body.String(), "[") {
		t.Errorf("body %q should be a JSON array", w.Body.String())
	}
}

// --- /explain ---

func TestHandleExplain_MissingID(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("GET", "/explain", nil)
	w := httptest.NewRecorder()
	h.handleExplain(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleExplain_NotFound(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest("GET", "/explain?id=nonexistent", nil)
	w := httptest.NewRecorder()
	h.handleExplain(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

// --- RegisterRoutes + Method Not Allowed ---

// TestRegisterRoutes_MethodNotAllowed は Go 1.22+ の mux pattern "METHOD /path" によって
// 誤ったメソッドに対して 405 が返るケースを検証する。
//
// ただし RegisterRoutes には "GET /" という SPA fallback ハンドラがあり、
// 一部のパス（/approve, /auth/login など）は GET で呼ぶと SPA fallback に吸われて
// 405 にならない可能性がある。ここでは mux が 405 を返す代表例として
// POST /policies (PUT 専用) をテストする。
func TestRegisterRoutes_MethodNotAllowed(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// /policies は GET/PUT のみ登録 → POST は mux が 405 を返す
	req := httptest.NewRequest("POST", "/policies", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /policies: status = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}

	// OSS-SPLIT S1 PR4b: /masking/rules (DELETE→405) と
	// /breakglass/activate (PUT→405) は registerProRoutes でのみ登録されるため、
	// その 405 assertion は handler_masking_breakglass_pro_test.go
	// (TestRegisterRoutes_MethodNotAllowed_ProRoutes) へ移設した。community ビルド
	// では未登録 = SPA fallback / 404 になり 405 にはならない (= designed degradation)。
}

// TestRegisterRoutes_GET_PathsHandledBySPA は RegisterRoutes の SPA fallback が
// 登録されたメソッド+パスでない GET リクエストを拾うことを確認する。
// これは SPA fallback の意図的な挙動であり、API から意図しない 405 が返らないことを保証する。
func TestRegisterRoutes_GET_PathsHandledBySPA(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// GET /approve は POST 専用だが SPA fallback が "GET /" で拾うため 200 or 404 (index.html)
	req := httptest.NewRequest("GET", "/approve", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	// 200 (SPA index.html served) or 404 (no index.html embedded) いずれも許容
	if w.Code != http.StatusOK && w.Code != http.StatusNotFound {
		t.Errorf("GET /approve: status = %d, want 200 or 404 (SPA fallback)", w.Code)
	}
}

// TestRegisterRoutes_NotFound は未登録パスで 404 を返す（正確には SPA fallback で /index.html）。
// RegisterRoutes の "GET /" ハンドラが SPA fallback を提供するため、404 ではなく 200 (index.html) が返る。
// この挙動を確認する。
func TestRegisterRoutes_SPAFallback(t *testing.T) {
	h, _, _ := newTestHandlerFull(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/some/unknown/path", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	// SPA fallback: 未知のパスは index.html を返す
	// index.html が embed されていない場合は 404
	if w.Code != http.StatusOK && w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 200 (SPA) or 404", w.Code)
	}
}

// TestHandler_SetLicenseStatus_AffectsLicenseEndpoint は LIC-3.5 の wiring 検証。
// HeartbeatClient の downgrade コールバックが Handler.SetLicenseStatus を呼んだ
// 時、/license endpoint のレスポンスが Pro → Community に切り替わる。
//
// ENTITLEMENTS-5-1: SetLicenseStatus / handleLicense は licenseProvider 経由
// (atomic.Value) に統一された。pre-5-1 の licenseStatusMu RWMutex は撤去済み。
// 本テストは互換 shim 越しの runtime 切り替えが従来通り効くことを確認する。
func TestHandler_SetLicenseStatus_AffectsLicenseEndpoint(t *testing.T) {
	// 初期: Pro tier の trial license。
	initialStatus := license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		IsTrial:         true,
		DaysUntilExpiry: 14,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
		Claims:          &license.Claims{Tier: license.TierPro, Company: "AcmeCo", License: "lic-001"},
	}
	h := newTestHandler(WithLicenseStatus(initialStatus))

	// MED-1: company は認証後のみ返るため、session cookie で authed request を作る。
	h.adminSessions.Set("hb-session", sessionInfo{
		Expiry: time.Now().Unix() + 3600,
		Role:   "admin",
	})
	authedLicenseReq := func() *http.Request {
		req := httptest.NewRequest("GET", "/license", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "hb-session"})
		return req
	}

	// /license で Pro が返る
	req := authedLicenseReq()
	w := httptest.NewRecorder()
	h.handleLicense(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("initial /license status = %d, want 200", w.Code)
	}
	var resp1 map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode initial: %v", err)
	}
	if resp1["tier"] != license.TierPro {
		t.Fatalf("initial tier = %v, want %s", resp1["tier"], license.TierPro)
	}
	if resp1["is_trial"] != true {
		t.Fatalf("initial is_trial = %v, want true", resp1["is_trial"])
	}
	if resp1["company"] != "AcmeCo" {
		t.Fatalf("initial company = %v, want AcmeCo", resp1["company"])
	}

	// HeartbeatClient の downgrade を模擬: Community fallback に差し替え。
	fallback := license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
		Error:           "license revoked: simulated heartbeat downgrade",
	}
	h.SetLicenseStatus(fallback)

	// 同 endpoint が Community を返すこと。
	req2 := authedLicenseReq()
	w2 := httptest.NewRecorder()
	h.handleLicense(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("post-downgrade /license status = %d, want 200", w2.Code)
	}
	var resp2 map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode post-downgrade: %v", err)
	}
	if resp2["tier"] != license.TierCommunity {
		t.Errorf("post-downgrade tier = %v, want %s", resp2["tier"], license.TierCommunity)
	}
	if resp2["is_trial"] != false {
		t.Errorf("post-downgrade is_trial = %v, want false", resp2["is_trial"])
	}
	// company claim が消えるか少なくとも提示されないこと (Claims=nil なので map に入らない)
	if _, ok := resp2["company"]; ok {
		t.Errorf("post-downgrade company should be absent, got %v", resp2["company"])
	}

	// LicenseStatus() getter が同じ値を返すこと
	got := h.LicenseStatus()
	if got.Tier != license.TierCommunity {
		t.Errorf("LicenseStatus().Tier = %s, want %s", got.Tier, license.TierCommunity)
	}
	if got.Error == "" {
		t.Errorf("LicenseStatus().Error should carry downgrade reason")
	}
}

// TestHandler_SetLicenseStatus_ConcurrentSafe は SetLicenseStatus と
// /license endpoint の並行アクセスで race detector が黙ること。-race で検査される。
//
// ENTITLEMENTS-5-1: 並行安全性の根拠は licenseProvider 内部の atomic.Value
// (pre-5-1 は licenseStatusMu RWMutex)。SetLicenseStatus shim は
// Provider.Set に転送されるため、本テストは Provider のロード/ストア競合
// 自体を間接的に検査している。
func TestHandler_SetLicenseStatus_ConcurrentSafe(t *testing.T) {
	h := newTestHandler(WithLicenseStatus(license.Status{Valid: true, Tier: license.TierPro}))

	done := make(chan struct{})
	// writer
	go func() {
		for i := 0; i < 200; i++ {
			tier := license.TierPro
			if i%2 == 0 {
				tier = license.TierCommunity
			}
			h.SetLicenseStatus(license.Status{Valid: true, Tier: tier})
		}
		close(done)
	}()
	// readers
	for i := 0; i < 200; i++ {
		req := httptest.NewRequest("GET", "/license", nil)
		w := httptest.NewRecorder()
		h.handleLicense(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}
	}
	<-done
}

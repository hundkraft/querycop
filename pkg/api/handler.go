package api

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hundkraft/querycop/pkg/audit"
	"github.com/hundkraft/querycop/pkg/auth"
	"github.com/hundkraft/querycop/pkg/license"
	"github.com/hundkraft/querycop/pkg/proxy"
)

const maxRequestBodySize = 1 * 1024 * 1024 // 1MB

//go:embed static
var staticFS embed.FS

// Handler は管理者用APIのハンドラ。
type Handler struct {
	interceptor   *proxy.ApprovalInterceptor
	auditLog      audit.Logger       // nilなら監査ログAPIは無効
	policyEngine  *auth.PolicyEngine // nilならポリシーAPI無効
	wsHub         *Hub               // nilならWebSocket無効
	backendAddr   string             // readyzでバックエンドDB接続を確認する用
	adminAPIKey   string             // WebSocket認証用
	allowedOrigin string             // WebSocket Origin検証用（空ならチェック無効）
	// OSS-SPLIT S1 PR4b: breakGlassToken / slackSigningSecret は string config
	// なので6パッケージへの依存が無く、タグなし handler.go に残す。実際に
	// これらを使う handler (handleBreakGlass* / handleSlackInteraction) は
	// pkg/breakglass / pkg/notify を import するため handler_pro.go へ移設した。
	breakGlassToken    string        // Break-Glass専用トークン（空なら追加認証不要）
	slackSigningSecret string        // Slack interaction signature検証用（空ならSlack interaction無効）
	adminSessions      *sessionStore // R-07/S-09: TTL 付き session token / OIDC state 共用ストア (max-size + reap)
	// metrics / maskingEngine / breakGlass / sessionRecorder は OSS-SPLIT S1
	// PR4b で proFeatures (handler_pro.go) へ移設。これらは pkg/metrics /
	// pkg/masking / pkg/breakglass / pkg/session (pro 限定) を import するため
	// タグなしの Handler 本体には置けない。community ビルドでは proFeatures が
	// 空 struct (handler_community.go) になり該当機能は未配線。
	// OIDC provider (sso.Provider) は proFeatures へ移設 (OSS-SPLIT S1) —
	// handler_pro.go::WithOIDCProvider / OIDCConfigured を参照。
	// allowUnauth は adminAPIKey も OIDC provider も未設定のときに
	// WebSocket などの認証保護された経路を無認証で許可する opt-in フラグ。
	// S-04: 既定は false（無認証アップグレードを拒否する）。
	allowUnauth bool

	// licenseStatusSeed is the construction-only initial Status passed
	// via WithLicenseStatus. NewHandler reads it once when seeding
	// licenseProvider in the fail-closed default path; after that it
	// is never mutated and never read. ENTITLEMENTS-5-1 dropped the
	// previous "live" semantics + RWMutex — licenseProvider is now
	// the single source of truth at runtime.
	licenseStatusSeed license.Status

	// ENTITLEMENTS-4 + ENTITLEMENTS-5-1: SSOT for live license state.
	// All runtime reads — Layer 2 gates in /metrics, /auth/oidc/*,
	// /api/v1/review, /masking/*, /breakglass/*, /access/*,
	// /sessions/*, /slack/interactions, AI quota path — and the
	// Dashboard-facing /license endpoint go through
	// licenseProvider.Current(). Heartbeat downgrade flips the
	// underlying atomic.Value and every subsequent read sees the new
	// state without a separate write.
	licenseProvider *license.AtomicProvider

	// OSS-SPLIT S1: Pro ビルド専用の依存 (jit.Manager / review.Reviewer)
	// はこの struct に集約する。community ビルドでは空 struct
	// (handler_community.go) になり、Pro パッケージへの参照が消える。
	pro proFeatures
}

// HandlerOption はHandlerの設定オプション。
type HandlerOption func(*Handler)

// WithAuditLog は監査ロガーを設定する。
func WithAuditLog(l audit.Logger) HandlerOption {
	return func(h *Handler) {
		h.auditLog = l
	}
}

// WithMetrics / WithMaskingEngine / WithBreakGlass / WithSessionRecorder は
// OSS-SPLIT S1 PR4b で handler_pro.go へ移設 (pkg/metrics / pkg/masking /
// pkg/breakglass / pkg/session は pro 限定)。community ビルドではこれらの
// option setter 自体が存在しない (= community 配線は呼ばない)。

// WithPolicyEngine はポリシーエンジンを設定する。
func WithPolicyEngine(p *auth.PolicyEngine) HandlerOption {
	return func(h *Handler) {
		h.policyEngine = p
	}
}

// WithWebSocketHub はWebSocketハブを設定する。
func WithWebSocketHub(hub *Hub) HandlerOption {
	return func(h *Handler) {
		h.wsHub = hub
	}
}

// WithBackendAddr はバックエンドDBアドレスを設定する（readyzで使用）。
func WithBackendAddr(addr string) HandlerOption {
	return func(h *Handler) {
		h.backendAddr = addr
	}
}

// WithAdminAPIKey はWebSocket認証用のAPIキーを設定する。
func WithAdminAPIKey(key string) HandlerOption {
	return func(h *Handler) {
		h.adminAPIKey = key
	}
}

// WithAllowedOrigin はWebSocket Origin検証用の許可オリジンを設定する。
func WithAllowedOrigin(origin string) HandlerOption {
	return func(h *Handler) {
		h.allowedOrigin = origin
	}
}

// WithSlackSigningSecret はSlack interaction signature検証用のシークレットを設定する。
func WithSlackSigningSecret(secret string) HandlerOption {
	return func(h *Handler) {
		h.slackSigningSecret = secret
	}
}

// WithBreakGlassToken はBreak-Glass有効化に必要な専用トークンを設定する。
// 設定された場合、Break-Glass activateリクエストにこのトークンがないと拒否する。
func WithBreakGlassToken(token string) HandlerOption {
	return func(h *Handler) {
		h.breakGlassToken = token
	}
}

// WithAdminSessionMax は adminSessions の上限を設定する。
// 0 以下なら DefaultSessionMax が使われる。
// 上限到達後は login 連打を ErrSessionStoreFull として拒否する（DoS 耐性）。
func WithAdminSessionMax(max int) HandlerOption {
	return func(h *Handler) {
		h.adminSessions = newSessionStore(time.Minute, max)
	}
}

// WithAllowUnauth は admin API / WebSocket を無認証モードで動かすための opt-in 設定。
// S-04: 既定は false（=何もないなら保護された経路は 403 を返す）。
// true を渡すと、adminAPIKey も oidcProvider も未設定の場合にレガシー挙動（無認証）を許可する。
// main.go 側では env GATEKEEPER_ADMIN_ALLOW_UNAUTH=1 を見てこのオプションを渡す想定。
// 本フィールドは S-01（main.go 側の起動時 fail-closed）と独立して機能する
// （ブランチ／PR の適用順に依存しないようにするため）。
func WithAllowUnauth(allow bool) HandlerOption {
	return func(h *Handler) {
		h.allowUnauth = allow
	}
}

// WithLicenseStatus は起動時 validate された license.Status を Handler に渡す。
//
// ENTITLEMENTS-5-1: this is now a construction-time seed only. NewHandler
// uses it to build a default licenseProvider when WithLicenseProvider was
// not also passed. After NewHandler returns, the value is never read.
//
// For runtime mutations (heartbeat downgrade, etc.) call SetLicenseStatus
// — it forwards to licenseProvider.Set so the /license endpoint and
// every Layer 2 gate see the change atomically.
// LIC-4: Dashboard の /license endpoint と upgrade nudge UI が参照する。
// 未設定 (Status{}) なら Community 扱いで返す。
func WithLicenseStatus(status license.Status) HandlerOption {
	return func(h *Handler) {
		h.licenseStatusSeed = status
	}
}

// WithLicenseProvider は license.AtomicProvider を Handler にセットする。
//
// ENTITLEMENTS-5-1: Provider is now the SSOT for live license state.
// Both runtime gates (Layer 2 across /metrics, /auth/oidc/*, /api/v1/review,
// /masking/*, /breakglass/*, /access/*, /sessions/*, /slack/interactions,
// AI quota path) AND the Dashboard /license endpoint read through
// licenseProvider.Current(). Heartbeat downgrade flips the underlying
// atomic.Value once and every subsequent read sees the new state.
//
// Pass nil-safe: if neither WithLicenseProvider nor WithLicenseStatus is
// supplied, NewHandler seeds a Community-default Provider (#74 review
// fail-closed default).
func WithLicenseProvider(p *license.AtomicProvider) HandlerOption {
	return func(h *Handler) {
		h.licenseProvider = p
	}
}

// SetLicenseStatus は起動後に license.Status を差し替える。
//
// ENTITLEMENTS-5-1: thin shim — forwards to licenseProvider.Set so the
// /license endpoint and every Layer 2 gate observe the change through
// the same Provider snapshot. Kept for API compatibility with
// pre-5-1 callers (heartbeat downgrade tests + any external consumer
// of the Handler struct). NewHandler always seeds licenseProvider, so
// this is safe to call on any constructed Handler.
//
// Heartbeat downgrade in cmd/querycop/bootstrap_license.go now calls
// licenseProvider.Set directly; this method is no longer on its hot path.
func (h *Handler) SetLicenseStatus(status license.Status) {
	if h.licenseProvider == nil {
		// Defensive: should not happen post-NewHandler, which always
		// seeds a Provider. Safety net for anyone constructing Handler
		// by-hand without going through NewHandler.
		h.licenseProvider = license.NewAtomicProvider(status)
		return
	}
	h.licenseProvider.Set(status)
}

// LicenseStatus は現在の license.Status を取得する。テスト / 内部利用想定。
//
// ENTITLEMENTS-5-1: thin shim — reads from licenseProvider.Current().
// Returns a zero-value Status when no Provider was seeded (paths that
// bypass NewHandler entirely).
func (h *Handler) LicenseStatus() license.Status {
	if h.licenseProvider == nil {
		return license.Status{}
	}
	return h.licenseProvider.Current()
}

// NewHandler は新しい Handler を生成する。
// 呼び出し側は Start() でバックグラウンド reaper を起動し、シャットダウン時に Stop() を呼ぶこと。
func NewHandler(interceptor *proxy.ApprovalInterceptor, opts ...HandlerOption) *Handler {
	h := &Handler{interceptor: interceptor}
	for _, opt := range opts {
		opt(h)
	}
	if h.adminSessions == nil {
		// reapInterval=default (1 min), max=default (10000)
		h.adminSessions = newSessionStore(time.Minute, DefaultSessionMax)
	}
	// ENTITLEMENTS-4: fail-closed license Provider default.
	//
	// If WithLicenseProvider was not passed (alternate startup path,
	// future test that forgot to wire one) we seed a Provider backed by
	// Community defaults — so every Pro/Enterprise gate evaluates to
	// "feature disabled" instead of "no license check, fall through".
	// The fallback path of every license-gated handler currently uses
	// `if h.licenseProvider != nil && !feature` defensively; this default
	// ensures the `!= nil` arm is always taken even if a future refactor
	// drops that defensive check.
	//
	// If WithLicenseStatus was given as a snapshot, prefer it (its tier
	// is non-empty); otherwise synthesize a Community status.
	if h.licenseProvider == nil {
		seed := h.licenseStatusSeed
		if seed.Tier == "" {
			seed = license.Status{
				Valid:           true,
				Tier:            license.TierCommunity,
				EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
			}
		}
		h.licenseProvider = license.NewAtomicProvider(seed)
	}
	// reap loop 起動 (expired を定期 GC)。Stop() で停止。
	h.adminSessions.Start()
	return h
}

// Start は Handler のバックグラウンドタスク (session store reaper 等) を起動する。
// NewHandler が既に reap loop を起動しているため、通常は呼び出し不要。
func (h *Handler) Start() {
	if h.adminSessions != nil {
		h.adminSessions.Start()
	}
}

// Stop は Handler のバックグラウンドタスクを停止する。
// 冪等: 複数回呼んでも safe。graceful shutdown 向け。
func (h *Handler) Stop() {
	if h.adminSessions != nil {
		h.adminSessions.Stop()
	}
}

// Close は Stop の互換エイリアス。
func (h *Handler) Close() {
	h.Stop()
}

// RegisterRoutes は HTTP ルートを登録する。
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	// ヘルスチェックエンドポイント（認証不要）
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)

	// SPA フォールバック: ファイルが存在しなければ index.html を返す
	staticContent, _ := fs.Sub(staticFS, "static")
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/" || path == "/index.html" {
			serveIndex(w, staticContent)
			return
		}
		// ファイルが存在するか確認
		f, err := staticContent.(fs.ReadFileFS).ReadFile(path[1:]) // 先頭の/を除去
		if err != nil {
			// ファイルが見つからない → index.htmlを返す（SPA対応）
			serveIndex(w, staticContent)
			return
		}
		// ファイルが見つかった → Content-Type を推定して返す
		if strings.HasSuffix(path, ".js") {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		} else if strings.HasSuffix(path, ".css") {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		}
		w.Write(f)
	})

	// Auth endpoints (認証不要: login は認証前に呼ばれる)
	mux.HandleFunc("POST /auth/login", h.handleAuthLogin)
	mux.HandleFunc("POST /auth/logout", h.handleAuthLogout)
	mux.HandleFunc("GET /auth/me", h.handleAuthMe)
	// OIDC capability detection endpoint (no side effects).
	// ENTITLEMENTS-4 Layer 2: heartbeat downgrade must hide SSO from the
	// dashboard even if the OIDC provider was constructed pre-downgrade —
	// otherwise the dashboard will keep showing the SSO login link
	// after the license has been revoked.
	//
	// OSS-SPLIT S1: この route は意図的にタグなし側に残す。dashboard
	// (dashboard.js) が起動時に fetch して JSON を期待するため、community
	// ビルドでも SPA fallback の HTML ではなく {"available":false} を返す。
	// OIDCConfigured はタグで分岐 (community は常に false)。
	mux.HandleFunc("GET /auth/oidc/available", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		available := h.OIDCConfigured()
		if available && h.licenseProvider != nil &&
			!h.licenseProvider.Current().IsFeatureEnabled(license.FeatureOIDCSSO) {
			available = false
		}
		if available {
			w.Write([]byte(`{"available":true}`))
		} else {
			w.Write([]byte(`{"available":false}`))
		}
	})
	// /auth/oidc/login, /auth/oidc/callback は registerProRoutes
	// (handler_pro.go) で登録 — pkg/sso は pro ビルド限定のため。

	// 既存のAPIエンドポイント
	mux.HandleFunc("GET /requests", h.handleListRequests)
	mux.HandleFunc("POST /approve", h.handleApprove)
	mux.HandleFunc("POST /reject", h.handleReject)
	mux.HandleFunc("GET /explain", h.handleExplain)

	// メトリクスAPI（認証不要）。OSS-SPLIT S1 PR4b: /metrics は
	// registerProRoutes (handler_pro.go) で登録 — pkg/metrics は pro 限定。
	// community ビルドでは未登録 (SPA fallback)。

	// LIC-4: Dashboard の upgrade nudge / Trial countdown 用の license status。
	// 認証不要 — license info そのものは秘匿性低く、未認証ユーザーでも
	// "このインスタンスは Community です。Pro 機能はこちら" を見せる方が
	// conversion に効く。Trial 残日数も同様。
	mux.HandleFunc("GET /license", h.handleLicense)

	// 監査ログAPI
	mux.HandleFunc("GET /audit", h.handleAuditLog)

	// ポリシーAPI
	if h.policyEngine != nil {
		mux.HandleFunc("GET /policies", h.handleGetPolicies)
		mux.HandleFunc("PUT /policies", h.handleUpdatePolicies)
	}

	// WebSocket
	if h.wsHub != nil {
		mux.HandleFunc("GET /ws", func(w http.ResponseWriter, r *http.Request) {
			// Origin検証（allowedOriginが設定されている場合、"*"以外で検証）
			if h.allowedOrigin != "" && h.allowedOrigin != "*" {
				origin := r.Header.Get("Origin")
				if origin != "" && origin != h.allowedOrigin {
					slog.Warn("WebSocket origin rejected",
						slog.String("origin", origin),
						slog.String("allowed", h.allowedOrigin))
					http.Error(w, "Forbidden: origin not allowed", http.StatusForbidden)
					return
				}
			}
			// WebSocket認証: cookie session OR query param token OR OIDC
			// 認証が有効な構成（adminAPIKey or OIDC provider）では必ず認証を要求する
			if h.adminAPIKey != "" || h.OIDCConfigured() {
				authenticated := false
				// 1. Cookie session check (API key login or OIDC callback で発行)
				if ok, _ := h.ValidateSessionCookie(r); ok {
					authenticated = true
				}
				// 2. Query param token (API key 直接)
				if !authenticated && h.adminAPIKey != "" {
					token := r.URL.Query().Get("token")
					if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(h.adminAPIKey)) == 1 {
						authenticated = true
					}
				}
				if !authenticated {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			} else if !h.allowUnauth {
				// S-04: 認証手段が何もなく、かつ無認証モードの opt-in もない場合、
				// WebSocket upgrade 自体を拒否する（fail-closed）。
				// これにより admin API が無認証公開されたとき、WebSocket 経由の
				// イベント購読（承認リクエスト、SQL、ユーザー名など）が漏れない。
				slog.Warn("WebSocket upgrade rejected: no authentication configured",
					slog.String("remote", r.RemoteAddr),
					slog.String("path", r.URL.Path))
				http.Error(w, "Forbidden: WebSocket requires ADMIN_API_KEY or OIDC", http.StatusForbidden)
				return
			}
			h.wsHub.HandleWebSocket(w, r)
		})
	}

	// Policy Simulator (dry-run, side-effect free)
	// OSS-SPLIT S1: /api/v1/simulate は Community の evaluation surface
	// (docs/entitlements.md §3.1) なのでタグなし側に残す。
	// /api/v1/review は Pro 専用 → registerProRoutes へ移設。
	{
		mux.HandleFunc("POST /api/v1/simulate", h.handleSimulate)
	}

	// OSS-SPLIT S1 PR4b: 以下の Pro route は registerProRoutes
	// (handler_pro.go) で登録する。これらの handler は pkg/metrics /
	// pkg/masking / pkg/breakglass / pkg/session / pkg/notify (pro 限定) を
	// import するため、タグなし handler.go には置けない:
	//   - GET /metrics                       (FeaturePrometheusMetrics)
	//   - GET|POST /masking/rules, PUT /masking/config (FeatureMasking)
	//   - POST /breakglass/activate|deactivate, GET /breakglass/status (FeatureBreakGlass)
	//   - GET /sessions, GET /sessions/detail (FeatureSessionRecording)
	//   - POST /slack/interactions           (FeatureSlackApproval; slackSigningSecret 必須)
	// community ビルドでは未登録 = designed degradation (404/405/SPA fallback)。
	// 公式 Pro バイナリでは各 handler 内の Layer 2 license gate が 403/404 を返す。

	// Pro 専用 route (/api/v1/review, /access/*, /auth/oidc/login|callback,
	// /metrics, /masking/*, /breakglass/*, /sessions/*, /slack/interactions)。
	// pro ビルドでは handler_pro.go が登録し、community ビルドでは
	// no-op (handler_community.go) — Pro コードはバイナリに含まれない。
	h.registerProRoutes(mux)
}

// requireFeature is the Layer 2 license check shared by all Pro/
// Enterprise route handlers. Returns true if the request was rejected
// (caller must return immediately). Emits a stable JSON envelope
// identical to the one /api/v1/review uses, so CLI / dashboard
// consumers can parse upgrade hints uniformly.
//
// label is the human-readable feature name surfaced in the error
// message (e.g. "Data masking", "JIT access", "CI/CD migration gate").
// feature is the canonical Feature constant string (e.g.
// license.FeatureMasking) returned in `required_feature` so consumers
// can recognize the gate programmatically.
func (h *Handler) requireFeature(w http.ResponseWriter, feature, label string) bool {
	if h.licenseProvider == nil {
		// Defensive: NewHandler seeds a Community-default Provider
		// when none is supplied (fail-closed default), so this branch
		// should be unreachable in production. Keep it as a safety net
		// for tests that bypass NewHandler.
		return false
	}
	if h.licenseProvider.Current().IsFeatureEnabled(feature) {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":            label + " requires a Pro license",
		"required_feature": feature,
		"upgrade_url":      "https://querycop.com/pricing",
	})
	return true
}

func (h *Handler) handleListRequests(w http.ResponseWriter, r *http.Request) {
	pending := h.interceptor.ListPending()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(pending); err != nil {
		http.Error(w, `{"error":"failed to encode response"}`, http.StatusInternalServerError)
	}
}

func (h *Handler) handleApprove(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, `{"error":"missing id parameter"}`, http.StatusBadRequest)
		return
	}

	if err := h.interceptor.Approve(id); err != nil {
		http.Error(w, `{"error":"request not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"approved"}`))
}

func (h *Handler) handleReject(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, `{"error":"missing id parameter"}`, http.StatusBadRequest)
		return
	}

	if err := h.interceptor.Reject(id); err != nil {
		http.Error(w, `{"error":"request not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"rejected"}`))
}

// handleExplain は pending request の判定理由を返す。
// GET /explain?id=<pending_request_id>
func (h *Handler) handleExplain(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, `{"error":"missing id parameter"}`, http.StatusBadRequest)
		return
	}

	pending := h.interceptor.ListPending()
	for _, req := range pending {
		if req.ID == id {
			if req.Explanation != nil {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(req.Explanation)
				return
			}
			// explanation がない場合は基本情報から構築
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(proxy.DecisionExplanation{
				Decision:         "require_human",
				RiskScore:        req.RiskScore,
				RiskReason:       req.RiskReason,
				RequiresApproval: true,
				DBUser:           req.DBUser,
			})
			return
		}
	}

	http.Error(w, `{"error":"pending request not found"}`, http.StatusNotFound)
}

// handleSimulate はクエリの判定を dry-run で返す。
// POST /api/v1/simulate
// Body: {"db_user": "alice", "query": "DELETE FROM users WHERE id=1", "database": "proddb"}
func (h *Handler) handleSimulate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
	var req struct {
		DBUser   string `json:"db_user"`
		Query    string `json:"query"`
		Database string `json:"database"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	if req.Query == "" {
		http.Error(w, `{"error":"query is required"}`, http.StatusBadRequest)
		return
	}
	if req.DBUser == "" {
		http.Error(w, `{"error":"db_user is required"}`, http.StatusBadRequest)
		return
	}

	result := h.interceptor.Simulate(req.Query, req.DBUser, req.Database)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// handleAuditLog は監査ログの検索APIを処理する。
// GET /audit?since=2024-01-01T00:00:00Z&until=2024-12-31T23:59:59Z&user=xxx&type=approved&limit=50
func (h *Handler) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	if h.auditLog == nil {
		http.Error(w, `{"error":"audit log not enabled"}`, http.StatusServiceUnavailable)
		return
	}

	filter := audit.Filter{}

	if s := r.URL.Query().Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			// フォールバック: 日付のみ
			t, err = time.Parse("2006-01-02", s)
			if err != nil {
				http.Error(w, `{"error":"invalid since parameter"}`, http.StatusBadRequest)
				return
			}
		}
		filter.Since = &t
	}

	if s := r.URL.Query().Get("until"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t, err = time.Parse("2006-01-02", s)
			if err != nil {
				http.Error(w, `{"error":"invalid until parameter"}`, http.StatusBadRequest)
				return
			}
		}
		filter.Until = &t
	}

	filter.DBUser = r.URL.Query().Get("user")
	filter.Database = r.URL.Query().Get("database")

	if et := r.URL.Query().Get("type"); et != "" {
		filter.EventType = audit.EventType(et)
	}

	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n <= 0 {
			http.Error(w, `{"error":"invalid limit parameter"}`, http.StatusBadRequest)
			return
		}
		// SEC 監査 R2 (FINDING-2): 上限を課し、攻撃者制御の巨大 limit による alloc DoS を防ぐ。
		if n > maxAuditQueryLimit {
			n = maxAuditQueryLimit
		}
		filter.Limit = n
	}

	entries, err := h.auditLog.Query(filter)
	if err != nil {
		http.Error(w, `{"error":"failed to query audit log"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(entries); err != nil {
		http.Error(w, `{"error":"failed to encode response"}`, http.StatusInternalServerError)
	}
}

// handleMetrics は OSS-SPLIT S1 PR4b で handler_pro.go へ移設
// (pkg/metrics は pro 限定)。

// handleLicense は現在の license status を JSON で返す。
// LIC-4: Dashboard が起動時に fetch して、Trial カウントダウン /
// Pro 機能の grayout / Upgrade CTA に使う。
//
// MED-1: この endpoint は AuthMiddleware の bypass リスト (middleware.go) に
// あり、認証チェックを通らずに到達する。そのため未認証アクセスでは
// **最小情報のみ** を返す:
//
//	{
//	  "tier": "pro",
//	  "valid": true,
//	  "is_trial": true,
//	  "days_until_expiry": 7,
//	  "in_grace_period": false,
//	  "grace_days_left": 0
//	}
//
// 認証済み (admin session cookie / API key Bearer / OIDC Bearer) のときだけ、
// 企業名と有効機能を追加で返す:
//
//	{
//	  ... (上記に加えて)
//	  "company": "ACME",
//	  "features": ["jit","masking","saml_sso","..."],
//	  "all_features": ["saml_sso","multi_tenant", ...]
//	}
//
// 理由: `company` と `features` / `all_features` は攻撃面ヒント
// (どの会社がどの機能を有効にしているか) になるため、未認証の閲覧者には
// 漏らさない。Dashboard の conversion nudge (badge / Trial countdown /
// Upgrade CTA) は tier / is_trial / days_until_expiry / in_grace_period /
// grace_days_left だけで動くため、未認証でも従来どおり機能する。Pro 機能の
// grayout (`features` を参照) はログイン後にのみ必要で、ログイン済みの
// operator は cookie / Bearer 付きで fetch するため full payload を受け取る。
//
// `all_features` は Pro/Enterprise で提供される全 feature 集合 (= UI が
// "未契約" を grayout で示すため)。`features` がそのインスタンスの
// 実際に有効な機能。
func (h *Handler) handleLicense(w http.ResponseWriter, r *http.Request) {
	// ENTITLEMENTS-5-1: read directly from the live Provider so that
	// heartbeat downgrades flip /license atomically with every Layer 2
	// gate. NewHandler's fail-closed default guarantees licenseProvider
	// is non-nil; the defensive branch covers Handler structs built
	// outside NewHandler (rare, mostly hand-rolled tests).
	var st license.Status
	if h.licenseProvider != nil {
		st = h.licenseProvider.Current()
	}
	tier := st.Tier
	if tier == "" {
		tier = license.TierCommunity
	}
	// 未認証でも返す最小集合 (conversion nudge 用)。
	resp := map[string]interface{}{
		"tier":              tier,
		"valid":             st.Valid,
		"is_trial":          st.IsTrial,
		"days_until_expiry": st.DaysUntilExpiry,
		"in_grace_period":   st.InGracePeriod,
		"grace_days_left":   st.GraceDaysLeft,
	}
	// MED-1: 企業名・機能一覧は認証後のみ。未認証の閲覧者への情報漏洩を防ぐ。
	if h.isLicenseRequestAuthenticated(r) {
		resp["features"] = st.EnabledFeatures
		resp["all_features"] = license.DefaultFeaturesForTier(license.TierEnterprise)
		if st.Claims != nil {
			resp["company"] = st.Claims.Company
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, `{"error":"encode failed"}`, http.StatusInternalServerError)
	}
}

// isLicenseRequestAuthenticated は /license リクエストが認証済みかを判定する。
// /license は AuthMiddleware の bypass リストにあり AuthIdentity が context に
// 載らないため、ここで AuthMiddleware と同じ 3 経路を直接検証する:
//   - admin session cookie (dashboard login)
//   - API key Bearer (constant-time 比較)
//   - OIDC Bearer (pro ビルドのみ; community では常に false)
//
// fail-safe: いずれにも該当しなければ false (= 最小情報のみ返す)。
func (h *Handler) isLicenseRequestAuthenticated(r *http.Request) bool {
	// 1. session cookie (dashboard はこの経路。credentials:'same-origin')。
	if ok, _ := h.ValidateSessionCookie(r); ok {
		return true
	}

	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return false
	}
	token := strings.TrimPrefix(authHeader, "Bearer ")

	// 2. API key match (constant-time, AuthMiddleware と同じ)。
	if h.adminAPIKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(h.adminAPIKey)) == 1 {
		return true
	}

	// 3. OIDC Bearer (community ビルドでは ValidateOIDCBearer が常に ok=false)。
	if ok, _, _, _ := h.ValidateOIDCBearer(r.Context(), token); ok {
		return true
	}

	return false
}

// handleGetPolicies は現在のポリシー設定をJSON返却する。
func (h *Handler) handleGetPolicies(w http.ResponseWriter, r *http.Request) {
	config := h.policyEngine.GetPolicyConfig()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(config); err != nil {
		http.Error(w, `{"error":"failed to encode policies"}`, http.StatusInternalServerError)
	}
}

// handleUpdatePolicies はポリシーをJSON更新（ホットリロード）する。
func (h *Handler) handleUpdatePolicies(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		if err.Error() == "http: request body too large" {
			http.Error(w, `{"error":"request body too large"}`, http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, `{"error":"failed to read request body"}`, http.StatusBadRequest)
		return
	}

	if err := h.policyEngine.LoadPolicyFromJSON(data); err != nil {
		slog.Error("policy update failed", "error", err)
		// FIX-1: validation エラー (unknown role 参照 等) は client error として 400 を返す。
		// JSON parse エラーや validation エラーは client が原因なので 500 にしない。
		errMsg := err.Error()
		if strings.Contains(errMsg, "invalid policy JSON") || strings.Contains(errMsg, "policy validation failed") {
			body, _ := json.Marshal(map[string]string{"error": errMsg})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write(body)
			return
		}
		http.Error(w, `{"error":"request failed"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"policy updated"}`))
}

// --- Masking / Break-Glass API Handlers ---
//
// OSS-SPLIT S1 PR4b: handleGetMaskingRules / handleAddMaskingRule /
// handleUpdateMaskingConfig (pkg/masking) と handleBreakGlassActivate /
// handleBreakGlassDeactivate / handleBreakGlassStatus / validateBreakGlassRequest
// + breakGlassActivateRequest 型 (pkg/breakglass) は handler_pro.go へ移設。
// IsBreakGlassPath は breakGlassToken (string) しか触れず、main.go (タグなし)
// の AuthMiddlewareWithBypass 配線が参照するため、ここ (タグなし) に残す。

// IsBreakGlassPath は middleware の bypass predicate として使う。
// breakGlassToken が設定されているときだけ、/breakglass/activate /breakglass/deactivate を
// AuthMiddleware の標準 auth chain からバイパスし、handler 側の専用トークン検証に委譲する。
// status 系 read-only は通常の admin auth に任せる。
func (h *Handler) IsBreakGlassPath(r *http.Request) bool {
	if h.breakGlassToken == "" {
		return false
	}
	switch r.URL.Path {
	case "/breakglass/activate", "/breakglass/deactivate":
		return true
	}
	return false
}

// serveIndex はindex.htmlを返すヘルパー関数。
func serveIndex(w http.ResponseWriter, fsys fs.FS) {
	data, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(data)
}

// handleHealthz はliveness probeに応答する。
func (h *Handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok"}`))
}

// handleReadyz はreadiness probeに応答する。バックエンドDBへの接続を確認する。
func (h *Handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if h.backendAddr != "" {
		conn, err := net.DialTimeout("tcp", h.backendAddr, 3*time.Second)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"status":"not ready","reason":"backend unreachable"}`))
			return
		}
		conn.Close()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ready"}`))
}

// --- Session Recording / Slack Interactive API Handlers ---
//
// OSS-SPLIT S1 PR4b: handleListSessions / handleGetSession (pkg/session) と
// handleSlackInteraction + abs64 / splitFormBody / decodeURLComponent
// (pkg/notify の VerifySlackSignature / ParseSlackInteraction を使う) は
// handler_pro.go へ移設。community ビルドでは未配線。

// --- Auth Session Endpoints ---

const (
	sessionCookieName = "qg_session"
	sessionTTLSeconds = 8 * 3600 // 8 hours
	// maxAuditQueryLimit は /audit?limit= の上限 (SEC 監査 R2 / FINDING-2)。
	// 攻撃者制御の limit が下層の make([]Entry,0,limit) で巨大 alloc (OOM DoS) に
	// なるのを防ぐ。
	maxAuditQueryLimit = 10000
)

// sessionInfo はセッション情報（expiry + role）。
type sessionInfo struct {
	Expiry int64
	Role   string // "admin", "read_only", etc. 空なら API key 由来（full access）
	// 以下は OIDC login flow の "oidc_state_<state>" エントリでのみ使用する
	// (SSO-H2 nonce / SSO-M2 PKCE verifier)。通常の session エントリでは空。
	Nonce        string
	PKCEVerifier string
}

// handleAuthLogin は API key を受け取り、検証成功なら HttpOnly session cookie を設定する。
// POST /auth/login
// Body: {"api_key": "xxx"} or {"token": "oidc-token"}
func (h *Handler) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
	var body struct {
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	// API key 検証
	if h.adminAPIKey == "" || subtle.ConstantTimeCompare([]byte(body.APIKey), []byte(h.adminAPIKey)) != 1 {
		http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
		return
	}

	// Session token 生成
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	sessionToken := fmt.Sprintf("%x", tokenBytes)
	expiry := time.Now().Unix() + sessionTTLSeconds

	if err := h.adminSessions.Set(sessionToken, sessionInfo{Expiry: expiry, Role: "admin"}); err != nil {
		// 通常は DefaultSessionMax=10000 なので到達しない。到達した場合は DoS の可能性が高い。
		slog.Warn("admin login rejected: session store full",
			slog.Int("size", h.adminSessions.Len()))
		http.Error(w, `{"error":"too many active sessions, please retry later"}`, http.StatusServiceUnavailable)
		return
	}

	// HttpOnly cookie を設定
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   sessionTTLSeconds,
	})

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"logged in"}`))
}

// handleAuthLogout は session cookie を削除する。
func (h *Handler) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err == nil {
		h.adminSessions.Delete(cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"logged out"}`))
}

// handleAuthMe は現在のセッション状態を返す。
func (h *Handler) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"authenticated":false}`))
		return
	}

	info, ok := h.adminSessions.Get(cookie.Value)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"authenticated":false}`))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"authenticated": true,
		"role":          info.Role,
	})
}

// ValidateSessionCookie は session cookie を検証し、(authenticated, role) を返す。
// AuthMiddleware の SessionValidator callback として使用。
func (h *Handler) ValidateSessionCookie(r *http.Request) (bool, string) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false, ""
	}
	info, ok := h.adminSessions.Get(cookie.Value)
	if !ok {
		return false, ""
	}
	return true, info.Role
}

// GetSessionRole は session cookie から role を取得する。見つからなければ空文字列。
func (h *Handler) GetSessionRole(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	info, ok := h.adminSessions.Get(cookie.Value)
	if !ok {
		return ""
	}
	return info.Role
}

// --- OIDC Browser Login ---
//
// handleOIDCLogin / handleOIDCCallback は handler_pro.go へ移設
// (OSS-SPLIT S1: pkg/sso は pro ビルド限定)。

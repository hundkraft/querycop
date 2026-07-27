package api

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"github.com/hundkraft/querycop/pkg/ratelimit"
)

// adminOnlyWritePath はadminロール専用のwrite系 (POST/PUT/DELETE) パスかを判定する。
// senior_dev 以下のロールでは拒否され、API key（role == ""）または admin のみ許可される。
//
// 対象は「特権 mutating」エンドポイント:
//   - /masking/      : PII 保護ポリシーに直結（data masking ルール書き換え）
//   - /policies      : RBAC ポリシー全置換（PUT /policies）。senior_dev に許すと
//     自ロールを admin に昇格できる privilege escalation になる (H2)。
//   - /access/       : JIT request/approve/reject/revoke。承認は任意の DB ロール
//     (admin 含む) の一時資格情報を発行するため、senior_dev には
//     渡せない (H2)。
//   - /breakglass/   : 緊急アクセス。breakGlassToken 未設定時は専用トークン bypass が
//     効かず通常 auth chain を通るため、その fallback 経路を admin に
//     限定する (H2)。token 設定時は IsBreakGlassPath で別途 bypass。
//
// simulate / review / logout 等の副作用なし or 低権限許容パスは writeBypassPath 側。
// query 承認フロー (/approve /reject) は従来どおり senior_dev 以上に許可する
// (JIT の /access/approve とは別物)。
func adminOnlyWritePath(path string) bool {
	switch {
	case strings.HasPrefix(path, "/masking/"):
		return true
	case path == "/policies":
		return true
	case strings.HasPrefix(path, "/access/"):
		return true
	case strings.HasPrefix(path, "/breakglass/"):
		return true
	}
	return false
}

// writeBypassPath は write 制限の対象外とするパス。
// POST であっても副作用のない simulate/review や、logout は senior_dev 以下も許可する。
func writeBypassPath(path string) bool {
	switch path {
	case "/api/v1/simulate", "/api/v1/review", "/auth/logout":
		return true
	}
	return false
}

// readSensitivePath は GET/HEAD でも senior_dev 以上を要求する「機微な読み取り」パスを
// 返す (SEC 監査 R2 / FINDING-3 / A-1)。最小権限 read_only/junior_dev が監査ログ・録画 SQL(PII)・
// JIT 一時資格情報・pending 中の SQL / その explain (RiskScore/RiskReason/DBUser) を無差別に
// 閲覧できないようにする (最小権限原則)。write 側の adminOnlyWritePath と対になる read 側のゲート。
func readSensitivePath(path string) bool {
	switch {
	case strings.HasPrefix(path, "/audit"): // 全 SQL / DB ユーザ / クライアント IP
		return true
	case strings.HasPrefix(path, "/sessions"): // 録画された生 SQL (PII を含みうる)
		return true
	case strings.HasPrefix(path, "/access/"): // JIT 一時ユーザ名・申請内容
		return true
	case strings.HasPrefix(path, "/requests"): // pending 中の SQL
		return true
	case strings.HasPrefix(path, "/explain"): // pending request の RiskScore/RiskReason/DBUser (機微)
		return true
	}
	return false
}

// CORSMiddleware はCORSヘッダーを設定するミドルウェア。
// allowOrigin が空の場合、CORSヘッダーは設定されない（cross-origin 拒否）。
func CORSMiddleware(allowOrigin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allowOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// HTTPRateLimitMiddleware はHTTP APIのレートリミットミドルウェア。
func HTTPRateLimitMiddleware(limiter *ratelimit.Limiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ヘルスチェックはレートリミット免除
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}

		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}

		if !limiter.Allow(host) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":"too many requests"}`))
			return
		}

		next.ServeHTTP(w, r)
	})
}

// SecurityHeadersMiddleware はセキュリティヘッダーを付与するミドルウェア。
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss: https:; img-src 'self' data:;")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-XSS-Protection", "0")
		next.ServeHTTP(w, r)
	})
}

// SessionValidator は session cookie を検証し、role を返す関数型。
// 認証成功なら (true, role) を返す。role が空なら API key 由来（full admin）。
type SessionValidator func(r *http.Request) (bool, string)

// OIDCValidator は Bearer token を OIDC token として検証する関数型。
// 認証成功なら ok=true と role 能力 (hasAdmin / hasSenior)、および token の
// subject (OIDC sub claim) を返す。subject は監査ログ / two-person control の
// 承認者識別 (H5) に使う。subject が取れない実装は "" を返してよい。
//
// OSS-SPLIT S1: middleware から pkg/sso (pro 限定) への直接依存を切るための
// seam。実体は Handler.ValidateOIDCBearer — pro ビルドでは sso.Provider に
// 委譲し (handler_pro.go)、community ビルドでは常に認証失敗を返す
// (handler_community.go)。nil なら OIDC 検証はスキップされ、API key /
// session cookie 認証のみになる（従来の oidcProvider == nil と同じ扱い）。
type OIDCValidator func(ctx context.Context, token string) (ok, hasAdmin, hasSenior bool, subject string)

// AuthIdentity は認証済みリクエストの principal を表す。
// AuthMiddleware が認証成功時に request context へ載せ、ハンドラが
// 監査記録や two-person control (JIT 自己承認拒否, H5) に使う。
type AuthIdentity struct {
	// Subject は principal の安定識別子。
	//   - API key       : "api-key"
	//   - session cookie : "session:<role>" (例 "session:admin")。API key login も
	//                      含むため "session:admin" になる。
	//   - OIDC bearer    : OIDC subject (sub claim)。空なら "oidc"。
	Subject string
	// Role は principal のロール。"" は API key 由来 (full admin) を表す。
	Role string
	// Method は認証方式 ("apikey" / "session" / "oidc")。observability 用。
	Method string
}

type authIdentityCtxKeyType struct{}

var authIdentityCtxKey authIdentityCtxKeyType

// withAuthIdentity は identity を request context に載せた *http.Request を返す。
func withAuthIdentity(r *http.Request, id AuthIdentity) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authIdentityCtxKey, id))
}

// AuthIdentityFrom は request context から認証 principal を取り出す。
// AuthMiddleware を通っていない (= 認証情報が無い) 場合は ok=false。
func AuthIdentityFrom(r *http.Request) (AuthIdentity, bool) {
	id, ok := r.Context().Value(authIdentityCtxKey).(AuthIdentity)
	return id, ok
}

// AuthBypass は追加のバイパス判定コールバック。
// 返り値 true の場合、当該リクエストは AuthMiddleware の apiKey / OIDC / session の
// いずれの検証もスキップして next に渡される。ハンドラ側が独自の認証を行う想定
// （例: break-glass 専用トークンを body で検証する privilege-separated endpoint）。
// nil の場合はこの機構は無効。
type AuthBypass func(r *http.Request) bool

// AuthMiddleware はBearer Token認証ミドルウェア。
func AuthMiddleware(apiKey string, next http.Handler) http.Handler {
	return AuthMiddlewareWithOIDC(apiKey, nil, nil, next)
}

// AuthMiddlewareWithOIDC は API key + OIDC + cookie session のトリプル認証ミドルウェア。
func AuthMiddlewareWithOIDC(apiKey string, oidcValidator OIDCValidator, sessionValidator SessionValidator, next http.Handler) http.Handler {
	return AuthMiddlewareWithBypass(apiKey, oidcValidator, sessionValidator, nil, next)
}

// AuthMiddlewareWithBypass は OIDC 変種に加えて handler-level 認証用の bypass predicate を受け取る。
// bypass が true を返すリクエストは apiKey / OIDC / session をすべてスキップする。
// 受け側ハンドラが自分で認証を行うこと（privilege separation 用）。
func AuthMiddlewareWithBypass(apiKey string, oidcValidator OIDCValidator, sessionValidator SessionValidator, bypass AuthBypass, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Auth bypass paths:
		// - GET / , /index.html: dashboard HTML (auth is done client-side via stored key)
		// - /healthz, /readyz: health probes (no sensitive data)
		// - /ws: WebSocket upgrade cannot carry Bearer header; handler enforces ?token= auth
		// - /slack/interactions: Slack signature verification (handler enforces X-Slack-Signature)
		// All other paths require Bearer token authentication.
		// /auth/login, /auth/logout は認証前に呼ばれるためバイパス
		// /dashboard.js は静的ファイル
		if r.URL.Path == "/" || r.URL.Path == "/index.html" || r.URL.Path == "/dashboard.js" || r.URL.Path == "/ws" || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/license" || r.URL.Path == "/slack/interactions" || strings.HasPrefix(r.URL.Path, "/auth/") {
			next.ServeHTTP(w, r)
			return
		}

		// S-12: handler-level 認証にデリゲートするパス (例: break-glass の専用トークン)
		if bypass != nil && bypass(r) {
			next.ServeHTTP(w, r)
			return
		}

		// 0. Session cookie check (dashboard login)
		if sessionValidator != nil {
			ok, role := sessionValidator(r)
			if ok {
				// role-based gate:
				//   - fullAdmin (role == "" means API key = full admin, or role == "admin")
				//   - senior_dev (senior write に限って許可だが masking は admin 限定)
				//   - junior_dev / read_only は write 全般ブロック（simulate/review/logout 以外）
				fullAdmin := role == "" || role == "admin"
				seniorOrAbove := fullAdmin || role == "senior_dev"
				if r.Method == "POST" || r.Method == "PUT" || r.Method == "DELETE" {
					if !writeBypassPath(r.URL.Path) {
						// admin-only paths: masking など PII 直結のもの
						if adminOnlyWritePath(r.URL.Path) && !fullAdmin {
							http.Error(w, `{"error":"admin role required"}`, http.StatusForbidden)
							return
						}
						// 一般 write: senior_dev 以上
						if !adminOnlyWritePath(r.URL.Path) && !seniorOrAbove {
							http.Error(w, `{"error":"insufficient permissions"}`, http.StatusForbidden)
							return
						}
					}
				}
				// SEC 監査 R2 (FINDING-3): 機微な read (監査ログ・録画 SQL(PII)・JIT 情報・
				// pending SQL) は senior_dev 以上に限定する。write だけでなく read も差別化。
				if (r.Method == "GET" || r.Method == "HEAD") && readSensitivePath(r.URL.Path) && !seniorOrAbove {
					http.Error(w, `{"error":"insufficient permissions to read this resource"}`, http.StatusForbidden)
					return
				}
				r = withAuthIdentity(r, AuthIdentity{
					Subject: "session:" + role,
					Role:    role,
					Method:  "session",
				})
				next.ServeHTTP(w, r)
				return
			}
		}

		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		token := strings.TrimPrefix(authHeader, "Bearer ")

		// 1. API key match
		if apiKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) == 1 {
			r = withAuthIdentity(r, AuthIdentity{
				Subject: "api-key",
				Role:    "", // API key = full admin
				Method:  "apikey",
			})
			next.ServeHTTP(w, r)
			return
		}

		// 2. OIDC token validation
		if oidcValidator != nil {
			if ok, hasAdmin, hasSenior, subject := oidcValidator(context.Background(), token); ok {
				// OIDC 認証成功: role-based gate (API key と揃える)
				if r.Method == "POST" || r.Method == "PUT" || r.Method == "DELETE" {
					if !writeBypassPath(r.URL.Path) {
						if adminOnlyWritePath(r.URL.Path) && !hasAdmin {
							http.Error(w, `{"error":"admin role required"}`, http.StatusForbidden)
							return
						}
						if !adminOnlyWritePath(r.URL.Path) && !hasAdmin && !hasSenior {
							http.Error(w, `{"error":"insufficient permissions"}`, http.StatusForbidden)
							return
						}
					}
				}
				// SEC 監査 R2 (FINDING-3): 機微な read は senior_dev 以上に限定する (OIDC)。
				if (r.Method == "GET" || r.Method == "HEAD") && readSensitivePath(r.URL.Path) && !hasAdmin && !hasSenior {
					http.Error(w, `{"error":"insufficient permissions to read this resource"}`, http.StatusForbidden)
					return
				}
				// OIDC role 表現: 最高権限を記録 (gate と同じ優先度)。
				// SEC 監査 R2 (OBS-1): 既定を read_only にする。旧実装は hasSenior でない
				// OIDC ユーザ (read_only/junior 相当) も "senior_dev" と誤ラベルしていた
				// (authz 判定には未使用だが監査ラベルが不正確だった)。
				oidcRole := "read_only"
				if hasSenior {
					oidcRole = "senior_dev"
				}
				if hasAdmin {
					oidcRole = "admin"
				}
				if subject == "" {
					subject = "oidc"
				}
				r = withAuthIdentity(r, AuthIdentity{
					Subject: subject,
					Role:    oidcRole,
					Method:  "oidc",
				})
				next.ServeHTTP(w, r)
				return
			}
			// OIDC validation failed: fall through to unauthorized
		}

		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	})
}

//go:build !pro

package api

import (
	"context"
	"net/http"
)

// proFeatures は community ビルドでは空。Pro ビルド側の定義
// (handler_pro.go) と対になる — Handler struct 本体はタグなしのまま、
// Pro 専用依存 (jit/review/sso) への参照だけをビルドタグで切り替える。
type proFeatures struct{}

// registerProRoutes は community ビルドでは何も登録しない。
// Pro 専用 route (/api/v1/review, /access/*, /auth/oidc/login,
// /auth/oidc/callback) は未登録 = designed degradation（404/405、GET は
// SPA fallback）。公式 Pro バイナリでは license gate が 403 +
// required_feature を返す（handler_pro.go）。
func (h *Handler) registerProRoutes(mux *http.ServeMux) {}

// OIDCConfigured は community ビルドでは常に false。
// pkg/sso (OIDC provider) はバイナリに含まれないため、/auth/oidc/available
// は常に {"available":false} を返し、WebSocket / AuthMiddleware の認証要件
// 判定は API key の有無のみで決まる（従来の oidcProvider == nil と同じ）。
func (h *Handler) OIDCConfigured() bool { return false }

// ValidateOIDCBearer は community ビルドでは常に認証失敗を返す。
// API key / session cookie 認証 (middleware.go) の挙動は不変。
func (h *Handler) ValidateOIDCBearer(ctx context.Context, token string) (ok, hasAdmin, hasSenior bool, subject string) {
	return false, false, false, ""
}

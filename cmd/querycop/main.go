package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hundkraft/querycop/pkg/api"
	"github.com/hundkraft/querycop/pkg/auth"
	"github.com/hundkraft/querycop/pkg/guard"
	"github.com/hundkraft/querycop/pkg/license"
	"github.com/hundkraft/querycop/pkg/proxy"
	"github.com/hundkraft/querycop/pkg/ratelimit"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	cli := parseFlags()
	if cli == nil {
		// --version
		return
	}
	cfg := buildConfig(*cli)

	logSetup(cfg.LogFormat)

	licenseStatus := validateLicense(cfg)

	deps := &dependencies{
		// ENTITLEMENTS-4: Provider is the runtime gate channel for
		// Pro/Enterprise features. Seeded with the boot-time Status;
		// updated by the heartbeat downgrade callback (see
		// startHeartbeat in bootstrap_license.go) so revocations
		// propagate to managers built in run().
		licenseProvider: license.NewAtomicProvider(licenseStatus),
	}
	defer deps.Close()

	run(cfg, licenseStatus, deps)
}

// parseFlags は CLI flag を parse し、cliFlags を返す。
// --version が指定されていれば version を出力して nil を返す（main で即 return する想定）。
func parseFlags() *cliFlags {
	showVersion := flag.Bool("version", false, "print version and exit")
	listenPort := flag.Int("listen-port", getEnvInt("GATEKEEPER_LISTEN_PORT", 5432),
		"port to listen on (env: GATEKEEPER_LISTEN_PORT)")
	backendHost := flag.String("backend-host", getEnv("GATEKEEPER_BACKEND_HOST", "localhost"),
		"backend PostgreSQL host (env: GATEKEEPER_BACKEND_HOST)")
	backendPort := flag.Int("backend-port", getEnvInt("GATEKEEPER_BACKEND_PORT", 5433),
		"backend PostgreSQL port (env: GATEKEEPER_BACKEND_PORT)")
	apiPort := flag.Int("api-port", getEnvInt("GATEKEEPER_API_PORT", 8080),
		"admin API port (env: GATEKEEPER_API_PORT)")
	approvalTimeout := flag.Int("approval-timeout", getEnvInt("GATEKEEPER_APPROVAL_TIMEOUT", 30),
		"approval timeout in seconds (env: GATEKEEPER_APPROVAL_TIMEOUT)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("Querycop %s (commit: %s, built: %s)\n", version, commit, date)
		return nil
	}

	return &cliFlags{
		listenPort:      *listenPort,
		backendHost:     *backendHost,
		backendPort:     *backendPort,
		apiPort:         *apiPort,
		approvalTimeout: *approvalTimeout,
	}
}

// run は main の主ロジック。bootstrap が提供するビルダー関数で各依存を構築し、
// proxy + admin API を起動し、SIGINT/SIGTERM を待って graceful shutdown する。
//
// LIC-2: licenseTier (string) ではなく licenseStatus (license.Status) を受け取り、
// 各 build 関数 / hot path で IsFeatureEnabled で個別 feature を gate する。
func run(cfg *runtimeConfig, licenseStatus license.Status, deps *dependencies) {
	licenseTier := licenseStatus.Tier
	analyzer := buildAnalyzer(cfg, deps, deps.licenseProvider)
	policyEngine := buildPolicy(cfg, licenseStatus)
	auditLogger := buildAuditLogger(cfg, deps, deps.licenseProvider)
	stateStore := buildStateStore(cfg, deps, licenseStatus)
	wsHub := api.NewHub()

	// OSS-SPLIT S1 PR4b: notify / webhook / masking / breakglass / session /
	// metrics は pro 限定パッケージになったため、それらの構築と proxy/api への
	// 配線を buildSecurityFeatures seam に寄せる。community ビルドでは空 opt /
	// nil が返り、proxy・api 側の nil ガードがそのまま機能無効経路になる。
	sec := buildSecurityFeatures(cfg, deps, wsHub, stateStore, deps.licenseProvider)

	// ENT-S3: audit/session retention enforcement. The first prune runs
	// synchronously HERE — before the proxy accepts traffic — so a large
	// first-time backlog prune never stalls live queries. Subsequent
	// passes run on a 24h ticker (stopped via deps.Close()).
	startRetention(cfg, deps, deps.licenseProvider)

	// 通知 URL
	if cfg.ExternalURL == "" {
		slog.Warn("GATEKEEPER_EXTERNAL_URL not set. Slack/webhook notification URLs will default to http://localhost:8080. Set this to your actual admin API URL for production.")
	}

	// Interceptor
	// S-08: pending map 上限で DoS/OOM を防ぐ。
	pendingMax := getEnvInt("GATEKEEPER_PENDING_MAX", proxy.DefaultPendingMax)

	// R-10: Pub/Sub resolve channel prefix は cluster KeyPrefix と同じ値を使う。
	//
	// OSS-SPLIT S1 PR4b: notify/webhook/session/masking/metrics/breakglass の
	// proxy option は sec.ProxyOpts (buildSecurityFeatures seam) にまとめて
	// 末尾 append する。これらは互いに独立なフィールド代入のみなので、適用順を
	// 末尾に寄せても挙動は同一。community では空 slice (= 全て nil)。
	interceptorOpts := []proxy.InterceptorOption{
		proxy.WithExternalURL(cfg.ExternalURL),
		proxy.WithAnalyzer(analyzer),
		proxy.WithPolicy(policyEngine),
		proxy.WithAuditLog(auditLogger),
		proxy.WithEventCallback(func(eventType string, data interface{}) {
			wsHub.Broadcast(api.Event{Type: eventType, Data: data})
		}),
		proxy.WithDataGuard(guard.Config{
			MaxResponseBytes:  mbToBytes(cfg.MaxResponseMB),
			MaxBytesPerWindow: mbToBytes(cfg.MaxWindowMB),
			MaxRowEstimate:    100000,
			WindowDuration:    60 * time.Second,
		}),
		proxy.WithStateStore(stateStore),
		proxy.WithPendingMax(pendingMax),
		proxy.WithClusterChannelPrefix(cfg.RedisKeyPrefix),
		// ENTITLEMENTS-4-B: pass the live Provider to the proxy hot path
		// so heartbeat downgrades stop break-glass bypass and masking
		// on in-flight connections (not just at the API boundary).
		proxy.WithLicenseProvider(deps.licenseProvider),
	}
	interceptorOpts = append(interceptorOpts, sec.ProxyOpts...)
	interceptor := proxy.NewApprovalInterceptor(
		time.Duration(cfg.ApprovalTimeout)*time.Second,
		interceptorOpts...,
	)
	slog.Info("pending approval queue limit",
		slog.Int("max", pendingMax))
	slog.Info("data guard enabled",
		slog.Int("max_response_mb", cfg.MaxResponseMB),
		slog.Int("max_window_mb", cfg.MaxWindowMB))

	// プロキシのレートリミット
	var rateLimiter *ratelimit.Limiter
	if cfg.ProxyRateLimit > 0 {
		rateLimiter = ratelimit.New(ratelimit.Config{
			RequestsPerSecond: float64(cfg.ProxyRateLimit),
			BurstSize:         cfg.ProxyRateBurst,
			BlockDuration:     time.Duration(cfg.ProxyRateBlockSec) * time.Second,
		})
		defer rateLimiter.Stop()
		slog.Info("rate limiting enabled",
			slog.Int("req_per_sec", cfg.ProxyRateLimit),
			slog.Int("burst", cfg.ProxyRateBurst),
			slog.Int("block_seconds", cfg.ProxyRateBlockSec))
	}

	validateDBType(cfg, licenseStatus)
	proxyTLSConfig := buildProxyTLSConfig(cfg)
	backendAddr := formatAddr(cfg.BackendHost, cfg.BackendPort)
	// CDB-1 P1 review fix: pass backendAddr so buildBackendTLSConfig can
	// run ValidateForBackend at startup (catches CA file unreadable, PEM
	// invalid, verify-full + IP literal at config time, not on first dial).
	backendTLSConfig := buildBackendTLSConfig(cfg, backendAddr)
	// CDB-3: backend IAM token authenticator. Enforces the
	// "BackendTokenCmd implies require/verify-* TLS" safety guard at
	// startup so a misconfigured deployment fails loud, not on the
	// first connection.
	backendAuth := buildBackendAuthenticator(cfg, backendTLSConfig)
	// CDB-4: backend pooler topology hint. Validates the env value
	// at startup (fail-fast on typos) and emits a single INFO log line
	// describing the pooler's session-mode constraints.
	backendPooler := buildBackendPooler(cfg)

	proxyCfg := proxy.Config{
		ListenAddr:    formatAddr(cfg.ListenAddr, cfg.ListenPort),
		BackendAddr:   backendAddr,
		Interceptor:   interceptor,
		Metrics:       sec.Metrics, // OSS-SPLIT PR4b: community では nil (メトリクス無効)
		RateLimiter:   rateLimiter,
		DBType:        cfg.DBType,
		TLSConfig:     proxyTLSConfig,
		BackendTLS:    backendTLSConfig,
		BackendAuth:   backendAuth,
		BackendPooler: backendPooler,
	}
	p := proxy.New(proxyCfg)

	// JIT / Reviewer — OSS-SPLIT S1: Pro 専用配線は buildProFeatures
	// (pro_features.go, //go:build pro) に分離。community ビルドでは
	// no-op stub (pro_features_stub.go) が選ばれ、pkg/jit / pkg/review
	// はバイナリに含まれない。
	proAPIOpts, jitEnabled, stopProFeatures := buildProFeatures(cfg, deps, analyzer, policyEngine)
	defer stopProFeatures()

	logArgs := []any{
		"tier", licenseTier,
		"masking", sec.MaskingEnabled,
		"jit", jitEnabled,
		"features", licenseStatus.EnabledFeatures,
	}
	if licenseStatus.IsTrial {
		logArgs = append(logArgs, "trial", true, "days_until_expiry", licenseStatus.DaysUntilExpiry)
	}
	slog.Info("feature status", logArgs...)

	if cfg.CORSOrigin == "" {
		slog.Info("CORS not configured (GATEKEEPER_CORS_ORIGIN not set). Cross-origin requests will be rejected.")
	}

	sessionMax := getEnvInt("GATEKEEPER_SESSION_MAX", api.DefaultSessionMax)

	// S-04: WebSocket 等の保護経路を無認証モードで通すための opt-in。
	// S-01 と同じ env var を独立に参照することで、ブランチ/PR の適用順に依存しない。
	allowUnauth := getEnv("GATEKEEPER_ADMIN_ALLOW_UNAUTH", "") == "1"

	apiOpts := []api.HandlerOption{
		api.WithAuditLog(auditLogger),
		api.WithPolicyEngine(policyEngine),
		api.WithWebSocketHub(wsHub),
		api.WithBackendAddr(proxyCfg.BackendAddr),
		api.WithAdminAPIKey(cfg.AdminAPIKey),
		api.WithAllowedOrigin(cfg.CORSOrigin),
		api.WithBreakGlassToken(cfg.BreakGlassToken),
		api.WithSlackSigningSecret(cfg.SlackSigningSecret),
		api.WithAdminSessionMax(sessionMax),
		api.WithAllowUnauth(allowUnauth),
		// WIRING-1: 起動時に validate された license.Status を Handler に渡す。
		// 無いと /license が常に Community のゼロ値を返し、Pro/Trial の
		// dashboard nudge UI が「未契約」表示で固まる (LIC-4 の wiring 漏れ)。
		api.WithLicenseStatus(licenseStatus),
		api.WithLicenseProvider(deps.licenseProvider),
	}
	// OSS-SPLIT S1 PR4b: metrics / masking / breakglass / session の api option
	// は sec.APIOpts (buildSecurityFeatures seam) 経由。community では空 slice
	// (= 該当フィールドは nil、route は registerProRoutes が未登録)。
	apiOpts = append(apiOpts, sec.APIOpts...)
	// OIDC SSO (Enterprise) — OSS-SPLIT S1: provider 構築は buildOIDCOptions
	// seam (bootstrap_pro.go / bootstrap_community.go)。main.go から
	// sso.Provider 型への参照を消すため。
	apiOpts = append(apiOpts, buildOIDCOptions(cfg, licenseStatus)...)
	// Pro 専用 option (WithJITManager / WithReviewer)。option の適用順は
	// 互いに独立なフィールド代入のみなので末尾 append で挙動同一。
	apiOpts = append(apiOpts, proAPIOpts...)
	apiHandler := api.NewHandler(interceptor, apiOpts...)
	apiHandler.Start() // session reaper 開始
	defer apiHandler.Stop()
	slog.Info("admin session store limit",
		slog.Int("max", sessionMax))

	// LIC-3.5: license heartbeat client を起動する。
	// GATEKEEPER_LICENSE_HEARTBEAT_URL が未設定なら no-op (既存挙動互換)。
	// ENTITLEMENTS-5-1: downgradeFn は revoke / offline-grace 超過時に呼ばれ、
	// deps.licenseProvider.Set(Community fallback) で /license endpoint と
	// 全ての Layer 2 gate (E4-B/C/D) を atomic に Pro→Community へ切り替える。
	startHeartbeat(cfg, licenseStatus, deps)

	mux := http.NewServeMux()
	apiHandler.RegisterRoutes(mux)

	// pprof
	if cfg.AdminAPIKey != "" || cfg.EnablePprof {
		mux.HandleFunc("GET /debug/pprof/", pprof.Index)
		mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
		slog.Info("pprof endpoints enabled")
	} else {
		slog.Info("pprof endpoints disabled (set ADMIN_API_KEY or GATEKEEPER_ENABLE_PPROF to enable)")
	}

	// HTTP レートリミット
	httpRateLimiter := ratelimit.New(ratelimit.Config{
		RequestsPerSecond: float64(cfg.HTTPRateLimit),
		BurstSize:         cfg.HTTPRateBurst,
		BlockDuration:     60 * time.Second,
	})
	defer httpRateLimiter.Stop()

	// ミドルウェアチェーン
	var handler http.Handler = mux
	handler = api.SecurityHeadersMiddleware(handler)
	handler = api.HTTPRateLimitMiddleware(httpRateLimiter, handler)
	handler = api.CORSMiddleware(cfg.CORSOrigin, handler)
	// S-01: fail-closed by default when no authentication is configured.
	// Opt-in via GATEKEEPER_ADMIN_ALLOW_UNAUTH=1 for legacy behavior (strongly discouraged in production).
	// OSS-SPLIT S1: OIDC の有無は Handler 経由で判定 (OIDCConfigured)。
	// Bearer token の OIDC 検証も Handler の seam (ValidateOIDCBearer) に
	// 委譲する — community ビルドでは常に false = API key / session のみ。
	if cfg.AdminAPIKey != "" || apiHandler.OIDCConfigured() {
		// S-12: breakGlassToken が設定されていれば、/breakglass/activate と
		// /breakglass/deactivate は AuthMiddleware の admin 認証を bypass して、
		// handler 側の専用トークン検証に委譲する（privilege separation）。
		handler = api.AuthMiddlewareWithBypass(
			cfg.AdminAPIKey,
			apiHandler.ValidateOIDCBearer,
			apiHandler.ValidateSessionCookie,
			apiHandler.IsBreakGlassPath,
			handler,
		)
		slog.Info("admin API authentication enabled")
	} else {
		allowUnauth := getEnv("GATEKEEPER_ADMIN_ALLOW_UNAUTH", "") == "1"
		if !allowUnauth {
			slog.Error("SECURITY: admin API authentication is not configured. " +
				"Set ADMIN_API_KEY or configure OIDC (GATEKEEPER_OIDC_ISSUER). " +
				"To explicitly opt-in to legacy unauthenticated mode (NOT RECOMMENDED for production), " +
				"set GATEKEEPER_ADMIN_ALLOW_UNAUTH=1. See docs/configuration.md for details.")
			os.Exit(1)
		}
		// Unauthenticated mode explicitly opted-in. Refuse to listen on externally-reachable addresses
		// to limit blast radius. 0.0.0.0 / :: / empty address are rejected.
		// Users who really need to expose the API without auth can bind to 127.0.0.1 and proxy in front.
		if isExternallyReachable(cfg.ListenAddr) {
			slog.Error("SECURITY: GATEKEEPER_ADMIN_ALLOW_UNAUTH=1 is set but GATEKEEPER_LISTEN_ADDR resolves to an externally-reachable address. "+
				"Refusing to start to prevent the admin API from being exposed publicly without authentication. "+
				"Either bind GATEKEEPER_LISTEN_ADDR to a loopback address (e.g. 127.0.0.1) or configure ADMIN_API_KEY/OIDC.",
				slog.String("listen_addr", cfg.ListenAddr))
			os.Exit(1)
		}
		slog.Warn("SECURITY WARNING: GATEKEEPER_ADMIN_ALLOW_UNAUTH=1 is set. " +
			"All management endpoints (approve, reject, breakglass, policies) are unauthenticated. " +
			"This mode is intended for local development only. Do NOT use in production.")
	}
	slog.Info("HTTP rate limiting enabled",
		slog.Int("req_per_sec", cfg.HTTPRateLimit),
		slog.Int("burst", cfg.HTTPRateBurst))

	// S-10: TLS 必須モードの enforcement + 非 loopback 警告。
	tlsConfigured := cfg.APITLSCert != "" && cfg.APITLSKey != ""
	requireTLS := getEnv("GATEKEEPER_ADMIN_REQUIRE_TLS", "") == "true"
	// GATEKEEPER_ADMIN_REQUIRE_TLS=true で TLS 未設定は fail-closed 起動拒否。
	if requireTLS && !tlsConfigured {
		slog.Error("GATEKEEPER_ADMIN_REQUIRE_TLS=true but TLS cert/key not provided (GATEKEEPER_TLS_CERT / GATEKEEPER_TLS_KEY). Refusing to start admin API over plaintext HTTP.")
		os.Exit(1)
	}
	// TLS 未設定 + 非 loopback listen は CRITICAL warning。
	// 平文 HTTP を外部に曝す運用は admin credential を MITM で漏洩させうる。
	if !tlsConfigured && !isLoopbackListenAddr(cfg.ListenAddr) {
		slog.Error("CRITICAL SECURITY WARNING: admin API is listening on non-loopback without TLS",
			slog.String("listen_addr", cfg.ListenAddr),
			slog.String("fix", "set GATEKEEPER_TLS_CERT + GATEKEEPER_TLS_KEY, or set GATEKEEPER_LISTEN_ADDR=127.0.0.1, or front the API with TLS-terminating reverse proxy"))
	}

	apiServer := &http.Server{
		Addr:    formatAddr(cfg.ListenAddr, cfg.APIPort),
		Handler: handler,
		// ReadHeaderTimeout は Slowloris (ヘッダをゆっくり送り接続を占有) の
		// defense-in-depth。ReadTimeout がリクエスト全体を bound しているので実質
		// 緩和済みだが、ヘッダ読み取りに独立した締め切りを明示しておく。
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if cfg.APITLSCert != "" && cfg.APITLSKey != "" {
			slog.Info("admin API listening", slog.String("addr", apiServer.Addr), slog.String("proto", "HTTPS"))
			if err := apiServer.ListenAndServeTLS(cfg.APITLSCert, cfg.APITLSKey); err != nil && err != http.ErrServerClosed {
				slog.Error("API server failed", slog.String("error", err.Error()))
				os.Exit(1)
			}
		} else {
			slog.Info("admin API listening", slog.String("addr", apiServer.Addr), slog.String("proto", "HTTP"))
			if err := apiServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("API server failed", slog.String("error", err.Error()))
				os.Exit(1)
			}
		}
	}()

	// Graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		slog.Info("received signal, shutting down", slog.String("signal", sig.String()))
		cancel()
	}()

	go func() {
		if err := p.Start(); err != nil {
			slog.Info("proxy stopped", slog.String("error", err.Error()))
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	apiServer.Shutdown(shutdownCtx)
	p.Stop()
	apiHandler.Stop() // session reaper を停止
	stopProFeatures() // jit manager 等の Pro コンポーネント停止（冪等）
	// notifier goroutine の graceful drain (R-04)
	interceptor.Stop()
	// OSS-SPLIT S1 PR4b: webhook dispatcher の drain 等は sec.Stop() に集約。
	// community では no-op。
	sec.Stop()
	// deps.Close() (defer in main) が auditLogger / stateStore / sessionFileStore / usageTracker を閉じる
	slog.Info("shutdown complete")
}

// isLoopbackListenAddr は admin listen address がループバック相当か判定する。
// "127.0.0.1", "::1", "localhost", 空文字（全 loopback の便宜）を loopback とみなす。
// 0.0.0.0 や外部 IP は全て非 loopback 扱い。
func isLoopbackListenAddr(addr string) bool {
	switch addr {
	case "", "127.0.0.1", "localhost", "::1", "[::1]":
		return true
	}
	return false
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

// isExternallyReachable は listen アドレスが loopback 以外の IP（外部からアクセス可能）であるか判定する。
// 受け入れる入力例: "127.0.0.1" / "0.0.0.0" / "::1" / "" / "localhost" / "192.168.1.10" など。
// true を返すケース: 空文字 / 0.0.0.0 / :: / ワイルドカード / loopback でない具体的な IP/ホスト名。
// false を返すケース: 127.0.0.0/8 の loopback IP、::1、"localhost"。
// S-01: GATEKEEPER_ADMIN_ALLOW_UNAUTH=1 時の暴露防止に使用する。
func isExternallyReachable(addr string) bool {
	if addr == "" {
		// 空 = すべてのインターフェースで listen される（Go net パッケージ仕様）。外部公開扱い。
		return true
	}
	// localhost は DNS 解決前でも loopback として扱う
	if strings.EqualFold(addr, "localhost") {
		return false
	}
	// ワイルドカード判定（0.0.0.0 / :: / [::] など）
	if addr == "0.0.0.0" || addr == "::" || addr == "[::]" {
		return true
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		// ホスト名で loopback 判定できない場合は安全側（外部扱い）に倒す
		return true
	}
	if ip.IsLoopback() {
		return false
	}
	if ip.IsUnspecified() {
		// 0.0.0.0 / :: は「全インターフェース」 => 外部公開扱い
		return true
	}
	return true
}

// resolveClusterKeyPrefix は Redis の key prefix を環境変数から解決する (R-10)。
// 優先順位:
//  1. GATEKEEPER_CLUSTER_KEY_PREFIX (新規、推奨)
//  2. GATEKEEPER_REDIS_KEY_PREFIX (既存互換、Deprecated)
//  3. デフォルト "querycop" (旧称 "queryguard" からリネーム)
//
// 既存デプロイの移行時は GATEKEEPER_CLUSTER_KEY_PREFIX=queryguard を明示すれば
// 旧 key 空間を維持できる。
func resolveClusterKeyPrefix() string {
	if v := getEnv("GATEKEEPER_CLUSTER_KEY_PREFIX", ""); v != "" {
		return v
	}
	if v := getEnv("GATEKEEPER_REDIS_KEY_PREFIX", ""); v != "" {
		return v
	}
	return "querycop"
}

// mbToBytes は MB 数をバイト数へ変換する。overflow しないようクランプする。
//
// F-2: GATEKEEPER_MAX_RESPONSE_MB / _WINDOW_MB に非現実的な巨大値（兆単位）を
// 設定すると int64(mb) * 1024 * 1024 が int64 overflow で負値になり、DataGuard の
// `MaxResponseBytes > 0` ガードが「上限なし」と解釈して fail-open（無制限流出）する。
// 負値化の代わりに MaxInt64 にクランプして上限を効かせ続ける。
func mbToBytes(mb int) int64 {
	if mb <= 0 {
		// DataGuard 上は「上限なし」。getEnvInt が <=0 を弾くため通常到達しない。
		return 0
	}
	const maxMB = math.MaxInt64 / (1024 * 1024)
	if int64(mb) > maxMB {
		return math.MaxInt64
	}
	return int64(mb) * 1024 * 1024
}

// getEnvInt は環境変数から整数を読む。未設定・不正値・非正値（<=0）の場合は
// warn を出して fallback を返す（parseDurationEnv と同じ厳格さに揃える）。
//
// 旧実装は fmt.Sscanf(v, "%d", &n) を使っており、"100x"→100 / "0xFF"→0 /
// 負値 を無警告で受理していた。getEnvInt の全呼び出し元は port / buffer size /
// TTL / rate limit など「正の整数」を期待しているため、strconv.Atoi で全体一致を
// 強制し、<=0 は設定ミスとして fallback に倒す（fail-safe）。
func getEnvInt(key string, fallback int) int {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		slog.Warn("invalid int env var, using default",
			slog.String("key", key),
			slog.String("value", v),
			slog.Int("default", fallback))
		return fallback
	}
	return n
}

// parseAndSetRoles は "junior_dev:user1,user2;senior_dev:admin_user" 形式をパースする。
func parseAndSetRoles(engine *auth.PolicyEngine, rolesStr string) {
	for _, roleEntry := range strings.Split(rolesStr, ";") {
		parts := strings.SplitN(roleEntry, ":", 2)
		if len(parts) != 2 {
			continue
		}
		role := auth.Role(strings.TrimSpace(parts[0]))
		users := strings.Split(parts[1], ",")
		for _, user := range users {
			user = strings.TrimSpace(user)
			if user != "" {
				engine.SetUserRole(user, role)
				slog.Info("role assigned",
					slog.String("role", string(role)),
					slog.String("user", user))
			}
		}
	}
}

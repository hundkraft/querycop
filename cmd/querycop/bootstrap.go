package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/hundkraft/querycop/pkg/ai"
	"github.com/hundkraft/querycop/pkg/audit"
	"github.com/hundkraft/querycop/pkg/auth"
	"github.com/hundkraft/querycop/pkg/billing"
	"github.com/hundkraft/querycop/pkg/cluster"
	"github.com/hundkraft/querycop/pkg/license"
	"github.com/hundkraft/querycop/pkg/proxy"
)

// runtimeConfig はフラグおよび環境変数から解決された、
// startup 時に一度だけ決定される設定値をまとめた構造体。
// side-effect を持たない（I/O や DB 接続は行わない）。
type runtimeConfig struct {
	// CLI フラグ由来
	ListenPort      int
	BackendHost     string
	BackendPort     int
	APIPort         int
	ApprovalTimeout int

	// 基本
	LogFormat   string
	ListenAddr  string
	DBType      string
	ExternalURL string
	CORSOrigin  string
	AdminAPIKey string

	// License
	LicenseKey       string
	LicensePublicKey string

	// AI
	AIProvider     string
	AIAPIKey       string
	AIEndpoint     string
	AIModel        string
	AISystemPrompt string // ENT-S1: custom system prompt (Pro: FeatureCustomAIPrompt)

	// Billing
	BillingProvider string
	StripeAPIKey    string
	StripeMeterID   string
	BillingCustomer string
	BillingBufSize  int

	// Policy / RBAC
	PolicyFile string
	Roles      string

	// Audit
	AuditFile string
	// ENT-S3: Enterprise retention-window override (raw string so unset
	// is distinguishable from an explicit "0" = never prune). Gated by
	// FeatureAuditRetentionControls; non-Enterprise tiers fall back to
	// the license limit (Pro 30 days).
	AuditRetentionDaysRaw string

	// Notify
	SlackMode       string
	SlackWebhookURL string

	// Cluster
	ClusterMode    string
	RedisAddr      string
	RedisPassword  string
	RedisDB        int
	RedisKeyPrefix string

	// Break-Glass
	BreakGlassMaxTTL int
	BreakGlassToken  string

	// Data guard
	MaxResponseMB int
	MaxWindowMB   int

	// Webhook
	WebhookFile string

	// Session
	SessionMax  int
	SessionFile string

	// Masking
	MaskingFile string

	// Rate limit
	ProxyRateLimit    int
	ProxyRateBurst    int
	ProxyRateBlockSec int
	HTTPRateLimit     int
	HTTPRateBurst     int

	// TLS (proxy ↔ client, and admin API ↔ browser)
	ProxyTLSCert string
	ProxyTLSKey  string
	APITLSCert   string
	APITLSKey    string

	// CDB-1 + CDB-2: proxy ↔ backend TLS. Mode is libpq-compatible:
	// disable | prefer | require | verify-ca | verify-full. Empty mode
	// means "use the DBType-specific default" (prefer for PG, disable
	// for MySQL).
	BackendTLSMode       string
	BackendTLSCAFile     string
	BackendTLSServerName string

	// CDB-3: shell command that mints a backend password (typically
	// `aws rds generate-db-auth-token` or `gcloud sql generate-login-token`).
	// When set, the proxy substitutes the command's stdout into the
	// backend auth exchange (PG PasswordMessage / MySQL Handshake
	// Response auth-data) and requires the connection to use
	// require/verify-ca/verify-full backend TLS so the token never
	// traverses a plaintext channel.
	BackendTokenCmd string

	// CDB-4: backend pooler topology hint. One of "", "none",
	// "pgbouncer-txn", "pgbouncer-session", "vitess" (see
	// proxy.ParsePoolerMode). Empty / "none" preserves pre-CDB-4
	// behavior; the other values emit a single INFO log line at
	// startup describing the pooler's session-mode constraints.
	BackendPooler string

	// OIDC
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCRedirectURI  string
	OIDCRoleClaim    string
	OIDCRoleMap      string

	// JIT
	JITMaxTTL     int
	JITPGDSN      string
	JITRoleRO     string
	JITRoleJunior string
	JITRoleSenior string
	JITRoleAdmin  string

	// Slack
	SlackSigningSecret string

	// Misc
	EnablePprof bool
}

// buildConfig は flag.Parse() 後に呼び出され、環境変数 / CLI から全ての設定を読み込み
// runtimeConfig を返す。I/O は行わず、純粋に値を詰めるだけ。
func buildConfig(cli cliFlags) *runtimeConfig {
	return &runtimeConfig{
		ListenPort:      cli.listenPort,
		BackendHost:     cli.backendHost,
		BackendPort:     cli.backendPort,
		APIPort:         cli.apiPort,
		ApprovalTimeout: cli.approvalTimeout,

		LogFormat:   getEnv("GATEKEEPER_LOG_FORMAT", "text"),
		ListenAddr:  getEnv("GATEKEEPER_LISTEN_ADDR", "127.0.0.1"),
		DBType:      getEnv("GATEKEEPER_DB_TYPE", "postgresql"),
		ExternalURL: getEnv("GATEKEEPER_EXTERNAL_URL", ""),
		CORSOrigin:  getEnv("GATEKEEPER_CORS_ORIGIN", ""),
		AdminAPIKey: getEnv("ADMIN_API_KEY", ""),

		// WIRING-1: license token の優先順位:
		//   1) QUERYGUARD_LICENSE_KEY (env、最優先)
		//   2) GATEKEEPER_LICENSE_FILE が指す path
		//   3) <UserConfigDir>/querycop/license.token
		//      (querycop-cli trial start のデフォルト保存先)
		// public key も同様、同梱の embedded key への fallback を bootstrap_license.go で実装。
		LicenseKey:       resolveLicenseKey(),
		LicensePublicKey: resolveLicensePublicKey(),

		AIProvider:     getEnv("AI_PROVIDER", "openai"),
		AIAPIKey:       getEnv("AI_API_KEY", ""),
		AIEndpoint:     getEnv("AI_ENDPOINT", ""),
		AIModel:        getEnv("AI_MODEL", ""),
		AISystemPrompt: getEnv("AI_SYSTEM_PROMPT", ""),

		BillingProvider: getEnv("GATEKEEPER_BILLING_PROVIDER", "none"),
		StripeAPIKey:    getEnv("GATEKEEPER_STRIPE_API_KEY", ""),
		StripeMeterID:   getEnv("GATEKEEPER_STRIPE_METER_ID", ""),
		BillingCustomer: getEnv("GATEKEEPER_BILLING_CUSTOMER_ID", "default"),
		BillingBufSize:  getEnvInt("GATEKEEPER_BILLING_BUFFER_SIZE", 1000),

		PolicyFile: getEnv("GATEKEEPER_POLICY_FILE", ""),
		Roles:      getEnv("GATEKEEPER_ROLES", ""),

		AuditFile:             getEnv("GATEKEEPER_AUDIT_FILE", ""),
		AuditRetentionDaysRaw: getEnv("GATEKEEPER_AUDIT_RETENTION_DAYS", ""),

		SlackMode:       getEnv("GATEKEEPER_SLACK_MODE", "webhook"),
		SlackWebhookURL: getEnv("GATEKEEPER_SLACK_WEBHOOK_URL", ""),

		ClusterMode:   getEnv("GATEKEEPER_CLUSTER_MODE", "memory"),
		RedisAddr:     getEnv("GATEKEEPER_REDIS_ADDR", ""),
		RedisPassword: getEnv("GATEKEEPER_REDIS_PASSWORD", ""),
		RedisDB:       getEnvInt("GATEKEEPER_REDIS_DB", 0),
		// R-10: KeyPrefix の優先順位:
		//   1) GATEKEEPER_CLUSTER_KEY_PREFIX (新規、推奨)
		//   2) GATEKEEPER_REDIS_KEY_PREFIX (既存互換、Deprecated)
		//   3) デフォルト "querycop"
		// 既存デプロイは GATEKEEPER_CLUSTER_KEY_PREFIX=queryguard で継続可能。
		RedisKeyPrefix: resolveClusterKeyPrefix(),

		BreakGlassMaxTTL: getEnvInt("GATEKEEPER_BREAKGLASS_MAX_TTL", 3600),
		BreakGlassToken:  getEnv("GATEKEEPER_BREAKGLASS_TOKEN", ""),

		MaxResponseMB: getEnvInt("GATEKEEPER_MAX_RESPONSE_MB", 100),
		MaxWindowMB:   getEnvInt("GATEKEEPER_MAX_WINDOW_MB", 500),

		WebhookFile: getEnv("GATEKEEPER_WEBHOOK_FILE", ""),

		SessionMax:  getEnvInt("GATEKEEPER_SESSION_MAX", 1000),
		SessionFile: getEnv("GATEKEEPER_SESSION_FILE", ""),

		MaskingFile: getEnv("GATEKEEPER_MASKING_FILE", ""),

		ProxyRateLimit:    getEnvInt("GATEKEEPER_RATE_LIMIT", 100),
		ProxyRateBurst:    getEnvInt("GATEKEEPER_RATE_BURST", 200),
		ProxyRateBlockSec: getEnvInt("GATEKEEPER_RATE_BLOCK_SECONDS", 60),
		HTTPRateLimit:     getEnvInt("GATEKEEPER_HTTP_RATE_LIMIT", 10),
		HTTPRateBurst:     getEnvInt("GATEKEEPER_HTTP_RATE_BURST", 30),

		ProxyTLSCert: getEnv("GATEKEEPER_PROXY_TLS_CERT", ""),
		ProxyTLSKey:  getEnv("GATEKEEPER_PROXY_TLS_KEY", ""),
		APITLSCert:   getEnv("GATEKEEPER_TLS_CERT", ""),
		APITLSKey:    getEnv("GATEKEEPER_TLS_KEY", ""),

		// CDB-1 + CDB-2: proxy ↔ backend TLS. Empty mode →
		// buildBackendTLSConfig applies DBType-specific default
		// (prefer for PG, disable for MySQL).
		BackendTLSMode:       getEnv("GATEKEEPER_BACKEND_TLS_MODE", ""),
		BackendTLSCAFile:     getEnv("GATEKEEPER_BACKEND_TLS_CA_FILE", ""),
		BackendTLSServerName: getEnv("GATEKEEPER_BACKEND_TLS_SERVER_NAME", ""),

		// CDB-3: backend IAM token mint command. Empty means "no token
		// injection" (client password is forwarded unchanged, as
		// pre-CDB-3). When set, buildBackendAuthenticator enforces that
		// BackendTLSMode is one of require / verify-ca / verify-full.
		BackendTokenCmd: getEnv("GATEKEEPER_BACKEND_TOKEN_CMD", ""),

		// CDB-4: backend pooler topology hint. Empty preserves
		// pre-CDB-4 behavior; buildBackendPooler validates the value
		// and emits a startup log line when non-empty.
		BackendPooler: getEnv("GATEKEEPER_BACKEND_POOLER", ""),

		OIDCIssuer:       getEnv("GATEKEEPER_OIDC_ISSUER", ""),
		OIDCClientID:     getEnv("GATEKEEPER_OIDC_CLIENT_ID", ""),
		OIDCClientSecret: getEnv("GATEKEEPER_OIDC_CLIENT_SECRET", ""),
		OIDCRedirectURI:  getEnv("GATEKEEPER_OIDC_REDIRECT_URI", ""),
		OIDCRoleClaim:    getEnv("GATEKEEPER_OIDC_ROLE_CLAIM", "groups"),
		OIDCRoleMap:      getEnv("GATEKEEPER_OIDC_ROLE_MAP", ""),

		JITMaxTTL:     getEnvInt("GATEKEEPER_JIT_MAX_TTL", 28800),
		JITPGDSN:      getEnv("GATEKEEPER_JIT_PG_DSN", ""),
		JITRoleRO:     getEnv("GATEKEEPER_JIT_PG_ROLE_READ_ONLY", "qg_read_only"),
		JITRoleJunior: getEnv("GATEKEEPER_JIT_PG_ROLE_JUNIOR_DEV", "qg_junior_dev"),
		JITRoleSenior: getEnv("GATEKEEPER_JIT_PG_ROLE_SENIOR_DEV", "qg_senior_dev"),
		JITRoleAdmin:  getEnv("GATEKEEPER_JIT_PG_ROLE_ADMIN", "qg_admin"),

		SlackSigningSecret: getEnv("GATEKEEPER_SLACK_SIGNING_SECRET", ""),

		EnablePprof: getEnv("GATEKEEPER_ENABLE_PPROF", "") != "",
	}
}

// cliFlags は flag package の値の保存先。main() で flag.Parse の結果を詰める。
type cliFlags struct {
	listenPort      int
	backendHost     string
	backendPort     int
	apiPort         int
	approvalTimeout int
}

// logSetup は log handler を設定する。
func logSetup(format string) {
	var logHandler slog.Handler
	if format == "json" {
		logHandler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	} else {
		logHandler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	slog.SetDefault(slog.New(logHandler))
}

// validateLicense は license key を validator で検証し、Status をそのまま返す。
// 未設定や検証失敗時は Community tier の有効 Status を返す（起動は止めない）。
//
// LIC-2: tier だけではなく Status を返すことで呼び出し側が IsFeatureEnabled
// で個別 feature を gate できる。LIC-1 で導入した EnabledFeatures / IsTrial /
// DaysUntilExpiry を一貫して下流に伝搬させる。
func validateLicense(cfg *runtimeConfig) license.Status {
	communityFallback := license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
	}
	if cfg.LicenseKey == "" {
		slog.Info("no license key set, running as Community edition")
		return communityFallback
	}
	if cfg.LicensePublicKey == "" {
		return communityFallback
	}
	validator, err := license.NewValidator(cfg.LicensePublicKey)
	if err != nil {
		slog.Error("invalid license public key", "error", err)
		return communityFallback
	}
	status := validator.Validate(cfg.LicenseKey)
	if !status.Valid {
		slog.Warn("license validation failed, running as Community", "error", status.Error)
		return communityFallback
	}
	if status.InGracePeriod {
		slog.Warn("license expired - grace period active",
			"tier", status.Tier,
			"days_left", status.GraceDaysLeft,
			"company", status.Claims.Company,
		)
	} else if status.IsTrial {
		slog.Info("license validated (trial)",
			"tier", status.Tier,
			"days_until_expiry", status.DaysUntilExpiry,
			"company", status.Claims.Company,
			"features", status.EnabledFeatures,
		)
	} else {
		slog.Info("license validated",
			"tier", status.Tier,
			"company", status.Claims.Company,
			"max_instances", status.Claims.MaxInstances,
			"features", status.EnabledFeatures,
		)
	}
	return status
}

// customPromptResolver returns the per-call system-prompt resolver for
// ENT-S1. It captures the operator's custom prompt once but re-checks
// the live license on every call: when FeatureCustomAIPrompt is enabled
// it returns the custom prompt, otherwise the default const. The runtime
// re-check is what makes a heartbeat license downgrade revert to the
// default prompt without a restart (mirrors QuotaTracker's per-call
// provider read). A nil provider (library embedder without a license)
// disables the gate's "enabled" branch and always returns the default —
// the safe, non-leaking direction.
func customPromptResolver(custom string, lp license.Provider) func() string {
	return func() string {
		if lp != nil && lp.Current().IsFeatureEnabled(license.FeatureCustomAIPrompt) {
			return custom
		}
		return ai.SystemPrompt
	}
}

// customModelResolver returns the per-call model-override resolver for
// ENT-S2 (FeatureAdvancedAIProvider). It captures the operator's
// AI_MODEL once but re-checks the live license on every call: when the
// feature is enabled it returns the custom model, otherwise "" (which
// makes the AI client fall back to its provider-default model). The
// runtime re-check is what reverts to the default model on a heartbeat
// downgrade without a restart (mirrors customPromptResolver /
// QuotaTracker). A nil provider returns "" — the default, non-leaking
// direction.
func customModelResolver(custom string, lp license.Provider) func() string {
	return func() string {
		if lp != nil && lp.Current().IsFeatureEnabled(license.FeatureAdvancedAIProvider) {
			return custom
		}
		return ""
	}
}

// buildAnalyzer は AI analyzer を構築する（billing wrap 含む）。
// nil を返すことがある（AI 無効の場合）。usage tracker の stop は deps.Close() で呼ばれる。
//
// ENTITLEMENTS-4-D: TrackedAnalyzer is now wrapped unconditionally
// (tracker may be nil when billing is disabled). The wrapper carries
// the per-day quota tracker and the static rule-based fallback so
// FeatureAIRequestsPerDay is enforced even on hosts without billing.
// The license Provider is read on every call so heartbeat downgrades
// take effect immediately.
func buildAnalyzer(cfg *runtimeConfig, deps *dependencies, lp license.Provider) ai.Analyzer {
	if cfg.AIProvider != "ollama" && cfg.AIAPIKey == "" {
		slog.Info("AI risk analyzer disabled (AI_API_KEY not set)")
		return nil
	}
	opts := []ai.Option{}
	if cfg.AIEndpoint != "" {
		opts = append(opts, ai.WithEndpoint(cfg.AIEndpoint))
	}

	// ENT-S2: custom AI model (FeatureAdvancedAIProvider, Pro+).
	// Two-layer gate, same shape as ENT-S1: the resolver is wired only
	// when AI_MODEL is set, logs at startup whether it's honored, and
	// re-checks the live license on every call so a heartbeat downgrade
	// reverts to the provider default model without a restart.
	if cfg.AIModel != "" {
		if lp != nil && lp.Current().IsFeatureEnabled(license.FeatureAdvancedAIProvider) {
			slog.Info("custom AI model enabled (FeatureAdvancedAIProvider)", slog.String("model", cfg.AIModel))
		} else {
			slog.Info("AI_MODEL is set but custom model selection is a Pro feature; "+
				"using the provider default model (set a Pro/Enterprise license to enable)",
				slog.String("ignored_model", cfg.AIModel))
		}
		opts = append(opts, ai.WithModelFn(customModelResolver(cfg.AIModel, lp)))
	}

	// ENT-S1: custom AI system prompt (FeatureCustomAIPrompt, Pro+).
	// Two-layer gate:
	//   Layer 1 (build-time): only wire the resolver when AI_SYSTEM_PROMPT
	//     is set. If it's set but the live license lacks the feature at
	//     startup, log an INFO so the operator knows it's being ignored.
	//   Layer 2 (runtime): the resolver re-checks lp.Current() on every
	//     AnalyzeSQL call (same as QuotaTracker), so a heartbeat downgrade
	//     immediately reverts to the default prompt without a restart.
	if cfg.AISystemPrompt != "" {
		if lp != nil && lp.Current().IsFeatureEnabled(license.FeatureCustomAIPrompt) {
			slog.Info("custom AI system prompt enabled (FeatureCustomAIPrompt)")
		} else {
			slog.Info("AI_SYSTEM_PROMPT is set but custom AI prompt is a Pro feature; " +
				"using the default prompt (set a Pro/Enterprise license to enable)")
		}
		opts = append(opts, ai.WithSystemPrompt(customPromptResolver(cfg.AISystemPrompt, lp)))
	}

	inner, err := ai.NewAnalyzer(ai.Provider(cfg.AIProvider), cfg.AIAPIKey, opts...)
	if err != nil {
		slog.Error("failed to create AI analyzer", slog.String("error", err.Error()))
		os.Exit(1)
	}
	slog.Info("AI risk analyzer enabled", slog.String("provider", cfg.AIProvider))

	// Billing tracker — optional. nil when billing is disabled, in
	// which case TrackedAnalyzer skips the Record() call.
	var usageTracker *billing.Tracker
	if cfg.BillingProvider != "none" {
		usageTracker = billing.NewTracker(10000)
		var bp billing.BillingProvider
		switch cfg.BillingProvider {
		case "stripe":
			if cfg.StripeAPIKey == "" || cfg.StripeMeterID == "" {
				slog.Error("GATEKEEPER_BILLING_PROVIDER=stripe requires GATEKEEPER_STRIPE_API_KEY and GATEKEEPER_STRIPE_METER_ID")
				os.Exit(1)
			}
			bp = billing.NewStripeMeterProvider(cfg.StripeAPIKey, cfg.StripeMeterID)
		case "log":
			bp = &billing.LogBillingProvider{}
		default:
			slog.Error("unknown billing provider", slog.String("provider", cfg.BillingProvider))
			os.Exit(1)
		}
		usageTracker.EnableBilling(bp, cfg.BillingCustomer, cfg.BillingBufSize)
		deps.usageTracker = usageTracker
		slog.Info("billing enabled",
			slog.String("provider", cfg.BillingProvider),
			slog.String("customer", cfg.BillingCustomer))
	}

	// ENTITLEMENTS-4-D: always wrap with TrackedAnalyzer so the quota
	// + static fallback hooks are available even when billing is off.
	//
	// ENT-S2: the billing model label must reflect the GATED model, not
	// the raw AI_MODEL. If a Community deploy sets AI_MODEL but the gate
	// ignores it, the label would otherwise misreport a custom model the
	// requests never use. customModelResolver returns custom-or-"" at the
	// current license state; "" matches the provider-default the client
	// falls back to.
	modelLabel := customModelResolver(cfg.AIModel, lp)()
	tracked := ai.NewTrackedAnalyzer(inner, usageTracker, cfg.AIProvider, modelLabel, cfg.BillingCustomer)
	if lp != nil {
		tracked.SetQuotaTracker(ai.NewQuotaTracker(lp))
		tracked.SetStaticFallback(ai.NewStaticAnalyzer())
		slog.Info("AI quota gate wired (FeatureAIRequestsPerDay)")
	}
	return tracked
}

// buildPolicy はポリシーエンジンを構築する。
// ENTITLEMENTS-4: GitOps policy file (GATEKEEPER_POLICY_FILE) は Pro 機能。
// Community では env を ignore して env-based RBAC にフォールバック (graceful)。
func buildPolicy(cfg *runtimeConfig, lic license.Status) *auth.PolicyEngine {
	engine := auth.NewPolicyEngine()
	if cfg.PolicyFile != "" {
		if !lic.IsFeatureEnabled(license.FeatureGitOpsPolicy) {
			slog.Warn("GATEKEEPER_POLICY_FILE ignored: requires a Pro license (FeatureGitOpsPolicy). "+
				"Falling back to env-based RBAC. See https://querycop.com/pricing",
				slog.String("file", cfg.PolicyFile))
		} else {
			if err := engine.LoadPolicyFromFile(cfg.PolicyFile); err != nil {
				slog.Error("failed to load policy file", slog.String("error", err.Error()))
				os.Exit(1)
			}
			slog.Info("policy loaded", slog.String("file", cfg.PolicyFile))
			return engine
		}
	}
	if cfg.Roles != "" {
		parseAndSetRoles(engine, cfg.Roles)
		slog.Info("RBAC policy engine enabled with custom roles")
	} else {
		slog.Info("RBAC policy engine enabled (default: all users as junior_dev)")
	}
	return engine
}

// buildAuditLogger は audit logger を構築する。deps で Close() を defer する。
// S-07: GATEKEEPER_AUDIT_HMAC_KEY が設定されている場合、JSONL に HMAC-SHA256 chain を付与する。
//
// ENTITLEMENTS-4-C: when GATEKEEPER_AUDIT_FILE is configured, the
// resulting FileLogger receives the license Provider via
// SetLicenseProvider. On heartbeat downgrade (FeaturePersistentAudit
// disabled), Log silently no-ops on the file logger; the in-memory
// MemoryLogger continues so the proxy keeps a Community-grade audit
// trail. This mirrors §3.1 (in-memory audit is Core, persistent is Pro).
func buildAuditLogger(cfg *runtimeConfig, deps *dependencies, lp license.Provider) audit.Logger {
	memLogger := audit.NewMemoryLogger(10000)
	var logger audit.Logger = memLogger

	if cfg.AuditFile != "" {
		// OSS-SPLIT S1: FileLogger (persistent audit, Pro) の構築はタグで
		// 分岐 — pro は MultiLogger(memory, file) を返し (bootstrap_pro.go)、
		// community は warn を出して in-memory のまま (bootstrap_community.go)。
		logger = buildPersistentAuditLogger(cfg, deps, lp, memLogger)
	}
	deps.auditLog = logger
	return logger
}

// effectiveAuditRetentionDays resolves the retention window in days for
// the current license state (ENT-S3). Returned source is a short label
// for startup logging.
//
// Resolution order:
//  1. nil provider → 0 (unlimited; library embedders never prune).
//  2. GATEKEEPER_AUDIT_RETENTION_DAYS set AND the live license has
//     FeatureAuditRetentionControls (Enterprise) → the env value
//     (0 = never prune; the Enterprise opt-out).
//  3. Otherwise → the license limit (Status.GetAuditRetentionDays():
//     Pro 30, Enterprise default 0 = unlimited, Community 0 — though
//     Community has no persistent audit file to prune anyway).
//
// Invalid env values (non-integer, negative) fall through to the
// license limit — fail-safe toward NOT extending nor shrinking the
// window on operator typo. The runner re-resolves on every run, so a
// heartbeat downgrade (Enterprise → Pro) drops the override and
// reinstates the Pro 30-day cap without a restart.
func effectiveAuditRetentionDays(envRaw string, lp license.Provider) (int, string) {
	if lp == nil {
		return 0, "no-license-provider"
	}
	st := lp.Current()
	if envRaw != "" && st.IsFeatureEnabled(license.FeatureAuditRetentionControls) {
		if n, err := strconv.Atoi(envRaw); err == nil && n >= 0 {
			return n, "env-enterprise"
		}
		return st.GetAuditRetentionDays(), "license-limit (invalid env value)"
	}
	return st.GetAuditRetentionDays(), "license-limit"
}

// runRetentionOnce executes one retention pass over the audit file and
// the session store, honoring the CURRENT license state. Self-auditing:
// the audit prune records its own in-file retention_prune event (and
// chain re-anchor, see pkg/audit/retention.go); the session prune is
// recorded via a retention_prune entry in the audit log because the
// session store has no audit trail of its own.
func runRetentionOnce(cfg *runtimeConfig, deps *dependencies, lp license.Provider) {
	days, source := effectiveAuditRetentionDays(cfg.AuditRetentionDaysRaw, lp)
	if days <= 0 {
		return // unlimited — the opt-in-shaped default never deletes
	}
	cutoff := time.Now().AddDate(0, 0, -days)

	if deps.auditFileLogger != nil {
		res, err := deps.auditFileLogger.Prune(cutoff)
		if err != nil {
			slog.Error("audit retention prune failed (file untouched)",
				slog.String("error", err.Error()))
		} else if res.Pruned > 0 {
			slog.Info("audit retention prune completed",
				slog.Int("pruned", res.Pruned),
				slog.Int("kept", res.Kept),
				slog.Int("unparseable_kept", res.Unparseable),
				slog.Int("retention_days", days),
				slog.String("source", source))
		}
	}

	if deps.sessionFileStore != nil {
		// OSS-SPLIT S1 PR4b: sessionFileStore は sessionPruner interface
		// (untagged) で参照する。具象 *session.FileStore は pro ビルド限定
		// のため、Prune は (pruned, kept int, err error) で受ける。
		pruned, _, err := deps.sessionFileStore.Prune(cutoff)
		if err != nil {
			slog.Error("session retention prune failed (file untouched)",
				slog.String("error", err.Error()))
		} else if pruned > 0 {
			slog.Info("session retention prune completed",
				slog.Int("pruned", pruned),
				slog.Int("retention_days", days))
			if deps.auditLog != nil {
				// Self-auditing guarantee: the deletion already happened,
				// so a failed audit write must NOT be silent — it would
				// mean session evidence vanished with no durable record.
				// Surface it loudly with the full prune context so the
				// operator can reconstruct the event from the runtime log.
				if err := deps.auditLog.Log(audit.Entry{
					ID:         fmt.Sprintf("retention-session-%d", time.Now().UnixNano()),
					Timestamp:  time.Now(),
					EventType:  audit.EventRetentionPrune,
					Approver:   "system",
					Decision:   "allow",
					Query:      fmt.Sprintf("retention prune: dropped %d persisted sessions older than %s", pruned, cutoff.UTC().Format(time.RFC3339)),
					RiskReason: "session retention enforcement (ENT-S3)",
				}); err != nil {
					slog.Error("session retention prune occurred but the retention_prune self-audit event failed to persist",
						slog.String("error", err.Error()),
						slog.Int("pruned", pruned),
						slog.String("cutoff", cutoff.UTC().Format(time.RFC3339)),
						slog.Int("retention_days", days))
				}
			}
		}
	}
}

// startRetention wires the ENT-S3 retention enforcement. The FIRST pass
// runs synchronously — main.go calls this before the proxy starts
// accepting traffic, so the largest prune (a years-old backlog on
// upgrade) never stalls live queries. Subsequent passes run on a 24h
// ticker against a retention-bounded file. Returns immediately when
// there is nothing to prune (no file surfaces wired).
func startRetention(cfg *runtimeConfig, deps *dependencies, lp license.Provider) {
	if deps.auditFileLogger == nil && deps.sessionFileStore == nil {
		return
	}

	days, source := effectiveAuditRetentionDays(cfg.AuditRetentionDaysRaw, lp)
	if cfg.AuditRetentionDaysRaw != "" && source != "env-enterprise" {
		slog.Info("GATEKEEPER_AUDIT_RETENTION_DAYS is set but audit retention controls is an Enterprise feature; "+
			"using the license-limit retention window instead",
			slog.Int("effective_days", days))
	}
	if days > 0 {
		slog.Info("audit retention enforcement active",
			slog.Int("retention_days", days),
			slog.String("source", source))
	} else {
		slog.Info("audit retention: unlimited (no prune scheduled this run; re-evaluated daily)")
	}

	// First pass synchronous (pre-traffic).
	runRetentionOnce(cfg, deps, lp)

	stop := make(chan struct{})
	done := make(chan struct{})
	deps.retentionStop = stop
	deps.retentionDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				runRetentionOnce(cfg, deps, lp)
			case <-stop:
				return
			}
		}
	}()
}

// buildNotifier / buildWebhookDispatcher / buildSessionRecorder /
// buildMaskingEngine / buildBreakGlass は OSS-SPLIT S1 PR4b で
// security_features_pro.go (//go:build pro) へ移設した。これらは
// notify / webhook / session / masking / breakglass パッケージ (pro 限定) を
// 直接構築するため、タグなしの bootstrap.go には置けない。run() からの配線は
// buildSecurityFeatures seam (security_features_pro.go /
// security_features_community.go) 経由。

// buildStateStore は cluster StateStore を構築する。
// ENTITLEMENTS-4: Redis HA は Enterprise 機能。Community / Pro で redis モードを
// 指定すると fail-fast (静かに in-memory に落とすと multi-node deployment で
// split-brain になり、各 node が単独だと誤認するため loud failure が安全)。
func buildStateStore(cfg *runtimeConfig, deps *dependencies, lic license.Status) cluster.StateStore {
	switch cfg.ClusterMode {
	case "redis":
		if !lic.IsFeatureEnabled(license.FeatureRedisHA) {
			slog.Error("GATEKEEPER_CLUSTER_MODE=redis requires an Enterprise license (FeatureRedisHA). " +
				"Multi-node Redis clustering on Community would split-brain. " +
				"Use the in-memory cluster (default, single-node) or upgrade to Enterprise. " +
				"See https://querycop.com/pricing")
			os.Exit(1)
		}
		if cfg.RedisAddr == "" {
			slog.Error("GATEKEEPER_CLUSTER_MODE=redis requires GATEKEEPER_REDIS_ADDR")
			os.Exit(1)
		}
		// OSS-SPLIT S1: RedisStore の構築はタグで分岐 — pro は
		// cluster.NewRedisStore (bootstrap_pro.go)、community は loud
		// failure (bootstrap_community.go。静かに in-memory へ落とすと
		// multi-node で split-brain するため)。
		store := newRedisStateStore(cfg)
		deps.stateStore = store
		slog.Info("cluster mode: redis", slog.String("addr", cfg.RedisAddr))
		return store
	default:
		slog.Info("cluster mode: memory (single-node only)")
		return cluster.NewMemoryStore()
	}
}

// buildOIDCProvider (OIDC SSO, Enterprise) は bootstrap_pro.go へ移設
// (OSS-SPLIT S1: pkg/sso は pro ビルド限定)。main.go からの配線は
// buildOIDCOptions seam (bootstrap_pro.go / bootstrap_community.go) 経由。

// buildProxyTLSConfig は proxy (DB 接続層) の TLS 設定を構築する。
func buildProxyTLSConfig(cfg *runtimeConfig) *tls.Config {
	if cfg.ProxyTLSCert == "" || cfg.ProxyTLSKey == "" {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.ProxyTLSCert, cfg.ProxyTLSKey)
	if err != nil {
		slog.Error("failed to load proxy TLS certificate", slog.String("error", err.Error()))
		os.Exit(1)
	}
	slog.Info("proxy TLS enabled", slog.String("cert", cfg.ProxyTLSCert))
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
}

// buildBackendTLSConfig は proxy ↔ backend TLS 設定を構築する。CDB-1 で
// PostgreSQL backend に、CDB-2 で MySQL backend に対応した。
//
// 既定値 (DBType 別):
//   - PostgreSQL: GATEKEEPER_BACKEND_TLS_MODE が空 → "prefer" (libpq 既定
//     と一致、managed DB に自動 upgrade しつつ既存 plaintext backend も
//     fallback で壊さない)
//   - MySQL: 空 → "disable"。MySQL の CLIENT_SSL handshake は PG の
//     SSLRequest 'N' fallback とは構造が違い、prefer を default にすると
//     既存 plaintext deployment の挙動が見えづらくなる。managed MySQL
//     (PlanetScale / RDS MySQL / Aurora MySQL) を使う operator は
//     cookbook で `require` / `verify-full` を明示的に有効化する。
//
// 操作者が明示的に GATEKEEPER_BACKEND_TLS_MODE=disable を設定すれば
// 常に pre-CDB-1 と同じ plaintext-only 挙動になる。
//
// CDB-1 P1 review fix: backendAddr を引数で受け取り、ValidateForBackend で
// CA file 読み込み / PEM パース / verify-full + IP literal 検証まで startup
// で走らせる。Validate() のみだと bad CA path でも起動が通り、最初の DB
// connection で初めて落ちる挙動になっていた。
func buildBackendTLSConfig(cfg *runtimeConfig, backendAddr string) *proxy.BackendTLSConfig {
	mode := cfg.BackendTLSMode
	if mode == "" {
		// Empty mode → DBType-specific default. PostgreSQL gets libpq
		// parity (prefer). MySQL gets disable because the CLIENT_SSL
		// handshake doesn't permit the same clean "negotiate then fall
		// back to plaintext" contract — operators flip it on per the
		// cookbook for managed MySQL providers.
		if cfg.DBType == "mysql" {
			mode = string(proxy.BackendTLSDisable)
		} else {
			mode = string(proxy.BackendTLSPrefer)
		}
	}

	bc := &proxy.BackendTLSConfig{
		Mode:       proxy.BackendTLSMode(mode),
		CAFile:     cfg.BackendTLSCAFile,
		ServerName: cfg.BackendTLSServerName,
	}
	// ValidateForBackend runs both the address-independent checks (mode
	// name, CAFile-required-when-verify) AND the backend-address-dependent
	// checks (CA file readable, PEM blocks valid, IP-literal rejection in
	// verify-full). The full check is what gives operators true fail-fast:
	// a typo in GATEKEEPER_BACKEND_TLS_CA_FILE aborts startup, not the
	// first connection.
	if err := bc.ValidateForBackend(backendAddr); err != nil {
		slog.Error("invalid backend TLS configuration",
			slog.String("error", err.Error()),
			slog.String("hint", "review GATEKEEPER_BACKEND_TLS_MODE / GATEKEEPER_BACKEND_TLS_CA_FILE / GATEKEEPER_BACKEND_TLS_SERVER_NAME"))
		os.Exit(1)
	}

	switch bc.Mode {
	case proxy.BackendTLSDisable:
		slog.Info("backend TLS disabled (GATEKEEPER_BACKEND_TLS_MODE=disable)")
	case proxy.BackendTLSPrefer:
		slog.Info("backend TLS mode: prefer (will attempt TLS, fall back to plaintext on 'N')",
			slog.String("server_name", bc.ServerName))
	default:
		slog.Info("backend TLS mode: "+string(bc.Mode),
			slog.String("ca_file", bc.CAFile),
			slog.String("server_name", bc.ServerName))
	}
	return bc
}

// buildBackendAuthenticator は CDB-3 の token-mint コマンド (`aws rds
// generate-db-auth-token` 等) を Authenticator にラップする。
//
// TLS safety guard (CDB-3 review item): GATEKEEPER_BACKEND_TOKEN_CMD が
// 設定されている場合、backend TLS mode は require / verify-ca / verify-full
// に限定する。`prefer` だと backend が 'N' を返した時 plaintext fallback
// に降りて token が cleartext で送信される可能性があり、token を流す
// channel としては弱い。`disable` は論外。
//
// 空 cmd → nil を返す = pre-CDB-3 挙動 (client password そのまま forward)。
func buildBackendAuthenticator(cfg *runtimeConfig, tlsCfg *proxy.BackendTLSConfig) proxy.Authenticator {
	if cfg.BackendTokenCmd == "" {
		return nil
	}

	// TLS safety guard. We need the backend channel to be encrypted AND
	// authenticated so the IAM token (effectively a short-lived shared
	// secret) doesn't traverse a plaintext or unauthenticated socket.
	if tlsCfg == nil || tlsCfg.Mode == proxy.BackendTLSDisable {
		slog.Error("GATEKEEPER_BACKEND_TOKEN_CMD requires backend TLS to be enabled. "+
			"Set GATEKEEPER_BACKEND_TLS_MODE to require, verify-ca, or verify-full",
			slog.String("current_mode", string(modeOrEmpty(tlsCfg))))
		os.Exit(1)
	}
	switch tlsCfg.Mode {
	case proxy.BackendTLSRequire, proxy.BackendTLSVerifyCA, proxy.BackendTLSVerifyFull:
		// OK — encrypted, and (for verify-*) the backend identity is
		// authenticated against a CA we trust.
	default:
		// prefer is the dangerous one: a misconfigured backend that
		// replies 'N' to SSLRequest sends us back to plaintext and we'd
		// leak the token. Fail loud rather than silently degrade.
		slog.Error("GATEKEEPER_BACKEND_TOKEN_CMD requires backend TLS mode to be require / verify-ca / verify-full "+
			"(current mode admits plaintext fallback which would leak the token)",
			slog.String("current_mode", string(tlsCfg.Mode)))
		os.Exit(1)
	}

	slog.Info("backend token command wired",
		slog.String("mode", string(tlsCfg.Mode)),
		slog.String("note", "token will be minted per connection via the configured shell command"))
	return proxy.NewCommandAuthenticator(cfg.BackendTokenCmd, 10*time.Second)
}

// modeOrEmpty is a tiny helper for the BackendTokenCmd safety log: when
// tlsCfg is nil we report "" instead of crashing on a nil dereference.
func modeOrEmpty(tlsCfg *proxy.BackendTLSConfig) proxy.BackendTLSMode {
	if tlsCfg == nil {
		return ""
	}
	return tlsCfg.Mode
}

// buildBackendPooler resolves GATEKEEPER_BACKEND_POOLER into a typed
// proxy.PoolerMode and emits a single startup log line describing the
// topology when the value is non-empty.
//
// CDB-4 is observability + startup-log only — the returned mode does
// not change the proxy's wire behavior. Operators rely on the log line
// to confirm the deployment is wired up the way the cookbook expects.
// Unknown values fail-fast (D-CDB4-c) so a typo in the env doesn't
// silently fall back to PoolerNone.
func buildBackendPooler(cfg *runtimeConfig) proxy.PoolerMode {
	mode, err := proxy.ParsePoolerMode(cfg.BackendPooler)
	if err != nil {
		slog.Error("invalid backend pooler configuration",
			slog.String("error", err.Error()),
			slog.String("hint", "set GATEKEEPER_BACKEND_POOLER to one of: none, pgbouncer-txn, pgbouncer-session, vitess"))
		os.Exit(1)
	}
	switch mode {
	case proxy.PoolerNone:
		// Silent default: most Querycop deployments are not behind a
		// pooler, so a startup log line here would be noise.
	case proxy.PoolerPgBouncerTxn:
		slog.Info("backend pooler: pgbouncer-txn — session GUCs, LISTEN/NOTIFY, advisory locks, temp tables across COMMIT, and SQL-level PREPARE/EXECUTE will not persist across statements through this pooler. See docs/cloud-db/neon.md and docs/cloud-db/supabase.md for the per-provider details.")
	case proxy.PoolerPgBouncerSession:
		slog.Info("backend pooler: pgbouncer-session — connection density via pooler with session semantics preserved. See docs/cloud-db/supabase.md for the per-provider details.")
	case proxy.PoolerVitess:
		slog.Info("backend pooler: vitess — Vitess proxy in front of MySQL shards (PlanetScale and similar). See docs/cloud-db/planetscale.md for the Vitess-specific routing-key and feature caveats.")
	}
	return mode
}

// validateDBType はサポート外の DB type で即終了する。
// ENTITLEMENTS-4: MySQL は Pro 機能。Community で `mysql` 指定なら fail-fast。
// 静かに postgresql に切り替えると操作者が混乱するため、loud failure が安全。
//
// OSS-SPLIT S1 PR3: license gate に加えて build gate を入れる。MySQL の
// wire-protocol コードは community ビルド (proxy_community.go) に物理的に
// 存在しないため、proxy.MySQLSupported() が false のときは license と無関係に
// 起動を拒否する。これが無いと「community バイナリに Pro license token を
// 入れると claims に mysql feature が乗り、license gate を通過 → 実際に
// 接続が来た時に初めて handleMySQLHandshake stub が fail-closed」という、
// 起動時に検知できない遅延失敗になる。build gate を先に置いて、誤った
// バイナリ選択を起動時の明示メッセージで弾く。
func validateDBType(cfg *runtimeConfig, lic license.Status) {
	if cfg.DBType != "postgresql" && cfg.DBType != "mysql" {
		slog.Error("unsupported database type",
			slog.String("type", cfg.DBType),
			slog.String("supported", "postgresql, mysql"))
		os.Exit(1)
	}
	// Build gate (license と独立). community バイナリには MySQL コードが
	// 無いので、license が何を主張していても mysql は受理できない。
	if cfg.DBType == "mysql" && !proxy.MySQLSupported() {
		slog.Error("GATEKEEPER_DB_TYPE=mysql is not available in this build: " +
			"MySQL support is not compiled into the Community binary. " +
			"Use postgresql (Community-supported) or install the official Pro/Enterprise release. " +
			"See https://querycop.com/pricing")
		os.Exit(1)
	}
	// License gate (pro バイナリ + community license 等の従来挙動を維持).
	if cfg.DBType == "mysql" && !lic.IsFeatureEnabled(license.FeatureMySQL) {
		slog.Error("GATEKEEPER_DB_TYPE=mysql requires a Pro license (FeatureMySQL). " +
			"Use postgresql (Community-supported) or upgrade to Pro. See https://querycop.com/pricing")
		os.Exit(1)
	}
	slog.Info("database type configured", slog.String("type", cfg.DBType))
}

// auditPruner は retention runner が必要とする *audit.FileLogger の最小
// サブセット。OSS-SPLIT S1: 具象型 FileLogger は pro ビルド限定のため、
// タグなしの deps / runRetentionOnce からは interface で参照する。
type auditPruner interface {
	Prune(cutoff time.Time) (audit.PruneResult, error)
}

// sessionPruner は retention runner が必要とする session.FileStore の最小
// サブセット。OSS-SPLIT S1 PR4b: 具象型 *session.FileStore と戻り値
// session.PruneResult は pro ビルド限定 (pkg/session に //go:build pro) の
// ため、タグなしの deps / runRetentionOnce / Close からは interface で
// 参照する。session.PruneResult をそのまま返すと session 型に依存して
// しまうので、runRetentionOnce が実際に読む (Pruned, Kept) を int で返す。
// pro 側 (security_features_pro.go の buildSessionRecorder) が
// *session.FileStore を薄い adapter で包んで deps にセットする。
type sessionPruner interface {
	Prune(cutoff time.Time) (pruned, kept int, err error)
	Close() error
}

// dependencies は main() が shutdown 時に Close/Stop する必要のあるリソース参照を集約する。
type dependencies struct {
	auditLog         audit.Logger             // Close()
	stateStore       cluster.StateStore       // Close()
	sessionFileStore sessionPruner            // Close() — OSS-SPLIT S1 PR4b: interface (具象 *session.FileStore は pro 限定)
	usageTracker     *billing.Tracker         // Stop()
	heartbeat        *license.HeartbeatClient // Stop() — LIC-3.5 wiring

	// ENT-S3: file logger (Prune を持つ最小 interface) for retention
	// pruning (nil when GATEKEEPER_AUDIT_FILE is unset or community
	// build) + the retention runner's stop / done channels (nil when
	// retention never started). Close() signals stop and waits on done
	// before closing the pruned files.
	auditFileLogger auditPruner
	retentionStop   chan struct{}
	retentionDone   chan struct{}

	// ENTITLEMENTS-4: license Provider for runtime gating. Pro-gated
	// managers in E4-B/C/D consume this; the heartbeat downgrade
	// callback writes to it. No Close() — pure in-memory atomic value.
	licenseProvider *license.AtomicProvider
}

// Close は defer で一括呼び出しするための便宜メソッド。
// nil チェックつきで安全。
func (d *dependencies) Close() {
	if d.heartbeat != nil {
		// 先に止めることで shutdown 中に downgrade コールバックが API handler を
		// 触ろうとして race にならないようにする。
		d.heartbeat.Stop()
	}
	if d.retentionStop != nil {
		// ENT-S3: stop the retention runner BEFORE closing the audit /
		// session files it prunes, and WAIT for the goroutine to exit so
		// an in-flight runRetentionOnce never races a closed logger (a
		// prune whose self-audit event can't persist would be a silent
		// deletion of compliance evidence).
		close(d.retentionStop)
		if d.retentionDone != nil {
			<-d.retentionDone
		}
		d.retentionStop = nil
	}
	if d.auditLog != nil {
		d.auditLog.Close()
	}
	if d.stateStore != nil {
		d.stateStore.Close()
	}
	if d.sessionFileStore != nil {
		d.sessionFileStore.Close()
	}
	if d.usageTracker != nil {
		d.usageTracker.Stop()
	}
}

// formatAddr は "ip:port" を返す。
func formatAddr(host string, port int) string {
	return fmt.Sprintf("%s:%d", host, port)
}

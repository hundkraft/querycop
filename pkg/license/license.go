package license

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	TierCommunity  = "community"
	TierPro        = "pro"
	TierEnterprise = "enterprise"

	GracePeriodDays = 7
)

// Canonical feature constants. The string value is what gets embedded in the
// JWT `features` array of newly issued tokens. ENTITLEMENTS-2 introduced the
// canonical-vs-legacy split: legacy strings (issued by older license servers)
// are normalized via featureAliases at validation time, so existing tokens
// keep working unchanged.
//
// docs/entitlements.md §3 (Feature Matrix) and §6 (mapping) are the source of
// truth; tests TestDefaultFeaturesForTier_* enforce 1:1 alignment.
const (
	// Pro features (13)
	FeatureSlackApproval       = "slack_approval"
	FeatureWebhookIntegrations = "webhook_integrations"
	FeaturePersistentAudit     = "persistent_audit"
	FeatureSessionRecording    = "session_recording" // (was FeatureSessionPlayback)
	FeatureMasking             = "masking"
	FeatureJIT                 = "jit"
	FeatureBreakGlass          = "break_glass"
	FeatureMySQL               = "mysql"
	FeatureCustomAIPrompt      = "custom_ai_prompt" // (was FeatureAIPolicyGen)
	FeatureAdvancedAIProvider  = "advanced_ai_provider"
	FeaturePrometheusMetrics   = "prometheus_metrics"
	FeatureCICDGate            = "cicd_gate"
	FeatureGitOpsPolicy        = "gitops_policy"

	// Enterprise features (12) — Pro features are inherited.
	FeatureOIDCSSO                = "oidc_sso" // (was FeatureSAML)
	FeatureRedisHA                = "redis_ha"
	FeatureSIEMExport             = "siem_export"
	FeatureAdvancedRBAC           = "advanced_rbac"
	FeatureOfflineLicense         = "offline_license"
	FeatureAuditRetentionControls = "audit_retention_controls"
	FeatureComplianceDocs         = "compliance_docs" // (was FeatureCompliancePDF)
	FeatureCompliancePolicyPacks  = "compliance_policy_packs"
	FeatureAIComplianceReview     = "ai_compliance_review"
	FeatureManagedAIControls      = "managed_ai_controls"
	FeatureMultiTenant            = "multi_tenant"
	FeaturePluginSDK              = "plugin_sdk"
)

// Deprecated Go-level aliases. These are kept so any in-tree code referencing
// the old constant keeps compiling. Both old and new string values are also
// accepted at validation time via featureAliases.
const (
	// Deprecated: use FeatureOIDCSSO instead.
	FeatureSAML = FeatureOIDCSSO

	// Deprecated: use FeatureSessionRecording instead.
	FeatureSessionPlayback = FeatureSessionRecording

	// Deprecated: use FeatureCustomAIPrompt instead.
	FeatureAIPolicyGen = FeatureCustomAIPrompt

	// Deprecated: use FeatureComplianceDocs instead.
	FeatureCompliancePDF = FeatureComplianceDocs
)

// featureAliases maps legacy feature strings (issued by previous license
// servers) to their canonical replacements. Tokens issued before
// ENTITLEMENTS-2 carried the left-side strings; new tokens carry the right.
//
// canonicalFeature() normalizes any feature string to its current form.
var featureAliases = map[string]string{
	"saml_sso":         FeatureOIDCSSO,
	"session_playback": FeatureSessionRecording,
	"ai_policy_gen":    FeatureCustomAIPrompt,
	"compliance_pdf":   FeatureComplianceDocs,
}

// canonicalFeature returns the current canonical name for f.
//
//   - Trims surrounding whitespace.
//   - Returns "" for empty / whitespace-only input. Callers MUST drop the
//     result rather than putting it into the EnabledFeatures set.
//   - Maps legacy feature strings via featureAliases.
//   - Unknown strings pass through unchanged (forward compat: a future
//     license server may issue a feature this code doesn't know yet).
func canonicalFeature(f string) string {
	f = strings.TrimSpace(f)
	if f == "" {
		return ""
	}
	if c, ok := featureAliases[f]; ok {
		return c
	}
	return f
}

// Limits captures numeric caps per license tier. Introduced in ENTITLEMENTS-2.
//
// docs/entitlements.md §4 (Limit Matrix) is the source of truth.
//
// Zero values mean "unlimited" (per docs §5 Q4). Code paths that consume
// Limits MUST treat 0 as unlimited, never as "unset / fall back to legacy".
type Limits struct {
	MaxInstances       int `json:"max_instances,omitempty"`
	DevSeats           int `json:"dev_seats,omitempty"`
	AuditRetentionDays int `json:"audit_retention_days,omitempty"`
	AIRequestsPerDay   int `json:"ai_requests_per_day,omitempty"`
	MaxPolicyRules     int `json:"max_policy_rules,omitempty"`
}

// Default Limits per tier. Source of truth: docs/entitlements.md §4.
// Tests TestDefaultLimitsForTier_MatchesDoc enforce 1:1 alignment.
var (
	CommunityDefaultLimits = Limits{
		MaxInstances:       1,
		DevSeats:           1,
		AuditRetentionDays: 0, // n/a (in-memory only)
		AIRequestsPerDay:   100,
		MaxPolicyRules:     20,
	}

	ProDefaultLimits = Limits{
		MaxInstances:       5,
		DevSeats:           10,
		AuditRetentionDays: 30,
		AIRequestsPerDay:   5000,
		MaxPolicyRules:     0, // unlimited
	}

	EnterpriseDefaultLimits = Limits{
		MaxInstances:       0, // unlimited
		DevSeats:           0, // unlimited
		AuditRetentionDays: 0, // configurable per contract; default unlimited
		AIRequestsPerDay:   0, // unlimited
		MaxPolicyRules:     0, // unlimited
	}
)

// DefaultLimitsForTier returns the default Limits associated with the named
// tier. Used both by callers issuing licenses and by Status nil-safe accessors.
func DefaultLimitsForTier(tier string) Limits {
	switch tier {
	case TierEnterprise:
		return EnterpriseDefaultLimits
	case TierPro:
		return ProDefaultLimits
	default:
		return CommunityDefaultLimits
	}
}

// Claims はライセンストークンのペイロード。
// LIC-1 で Features / MachineID / IssuedAt / LicenseID / IsTrial を追加。
// ENTITLEMENTS-2 で Limits を追加 (legacy MaxInstances との後方互換あり)。
type Claims struct {
	// Identity
	Tier    string `json:"tier"`
	Company string `json:"company"`
	License string `json:"license_id,omitempty"` // LIC-1: 一意 ID。CRL / heartbeat で参照

	// Time
	Exp int64 `json:"exp"`
	Iat int64 `json:"iat,omitempty"` // LIC-1: 発行日時。trial 開始日の判定に使う

	// Capacity (legacy flat field).
	//
	// Note: prefer Claims.Limits.MaxInstances (or Claims.GetMaxInstances())
	// for new code. Tokens issued before ENTITLEMENTS-2 only carried this
	// field; it is retained permanently so those tokens keep validating.
	// Not marked `Deprecated:` because struct-literal callers (e.g. license
	// server emitting both old and new shape for backward compat) need to
	// reference it without staticcheck SA1019 noise.
	MaxInstances int `json:"max_instances"`

	// LIC-1: Features は明示的に有効化された feature 名のリスト。
	// 空 (nil) の場合は tier ベースの default が適用される (DefaultFeaturesForTier 参照)。
	// 明示列挙されている場合はそれが authoritative。
	Features []string `json:"features,omitempty"`

	// LIC-1: MachineID が空でない場合、起動マシンの fingerprint と
	// 一致しないと license は invalid 扱いになる (=横展開抑止)。
	MachineID string `json:"machine_id,omitempty"`

	// LIC-1: IsTrial=true の license は別カウンタで扱い、UI 上 "Trial" 表示を出す。
	IsTrial bool `json:"trial,omitempty"`

	// ENTITLEMENTS-2: Limits supersedes the legacy MaxInstances. When
	// Limits != nil, all numeric caps come from Limits — including 0 values
	// which mean "unlimited" (docs §5 Q4). When Limits == nil (legacy token),
	// GetXxx() falls back to MaxInstances etc.
	Limits *Limits `json:"limits,omitempty"`
}

// GetMaxInstances returns the authoritative max-instances cap.
//
// When Limits != nil the value is authoritative — including 0 which means
// "unlimited" (Enterprise default). Only when Limits == nil do we fall back
// to the legacy flat MaxInstances field.
func (c *Claims) GetMaxInstances() int {
	if c.Limits != nil {
		return c.Limits.MaxInstances
	}
	return c.MaxInstances
}

// GetDevSeats returns the dev-seats cap. Legacy tokens (no Limits) had no
// dev-seat concept, so we return 0 (unlimited) for them — preserving prior
// behavior where dev seats were not tracked.
func (c *Claims) GetDevSeats() int {
	if c.Limits != nil {
		return c.Limits.DevSeats
	}
	return 0
}

// GetAuditRetentionDays. See GetDevSeats for legacy behavior rationale.
func (c *Claims) GetAuditRetentionDays() int {
	if c.Limits != nil {
		return c.Limits.AuditRetentionDays
	}
	return 0
}

// GetAIRequestsPerDay. See GetDevSeats for legacy behavior rationale.
func (c *Claims) GetAIRequestsPerDay() int {
	if c.Limits != nil {
		return c.Limits.AIRequestsPerDay
	}
	return 0
}

// GetMaxPolicyRules. See GetDevSeats for legacy behavior rationale.
func (c *Claims) GetMaxPolicyRules() int {
	if c.Limits != nil {
		return c.Limits.MaxPolicyRules
	}
	return 0
}

// Status はライセンスの検証結果。
type Status struct {
	Valid         bool
	Claims        *Claims
	Tier          string
	InGracePeriod bool
	GraceDaysLeft int
	Error         string

	// LIC-1: Trial license かどうか。Dashboard / API で表示するため status に伝搬。
	IsTrial bool
	// LIC-1: 残日数 (Trial / 通常両方)。負なら expired。
	DaysUntilExpiry int
	// LIC-1: 有効化されている feature 一覧 (tier default + license override をマージ済み)。
	EnabledFeatures []string
}

// GetMaxInstances returns the max-instances cap.
//
// Precedence (most → least authoritative):
//  1. Invalid license (Status.Valid == false): force Community defaults
//     regardless of parsed Claims. This covers machine-mismatch and
//     expired-beyond-grace cases where Validate() returns Valid=false but
//     Claims is still populated with the (no-longer-trusted) Pro/Enterprise
//     values. Without this guard, a failed validation could still surface
//     higher-tier caps.
//  2. Valid license with Claims == nil: tier-default fallback (defensive
//     for manually constructed Status values).
//  3. Valid license with Claims != nil: authoritative Claims values.
//
// Callers MUST prefer this Status-level accessor over reaching into Claims
// directly.
func (s Status) GetMaxInstances() int {
	if !s.Valid {
		return DefaultLimitsForTier(TierCommunity).MaxInstances
	}
	if s.Claims == nil {
		return DefaultLimitsForTier(s.Tier).MaxInstances
	}
	return s.Claims.GetMaxInstances()
}

// GetDevSeats. See GetMaxInstances.
func (s Status) GetDevSeats() int {
	if !s.Valid {
		return DefaultLimitsForTier(TierCommunity).DevSeats
	}
	if s.Claims == nil {
		return DefaultLimitsForTier(s.Tier).DevSeats
	}
	return s.Claims.GetDevSeats()
}

// GetAuditRetentionDays. See GetMaxInstances.
func (s Status) GetAuditRetentionDays() int {
	if !s.Valid {
		return DefaultLimitsForTier(TierCommunity).AuditRetentionDays
	}
	if s.Claims == nil {
		return DefaultLimitsForTier(s.Tier).AuditRetentionDays
	}
	return s.Claims.GetAuditRetentionDays()
}

// GetAIRequestsPerDay. See GetMaxInstances.
func (s Status) GetAIRequestsPerDay() int {
	if !s.Valid {
		return DefaultLimitsForTier(TierCommunity).AIRequestsPerDay
	}
	if s.Claims == nil {
		return DefaultLimitsForTier(s.Tier).AIRequestsPerDay
	}
	return s.Claims.GetAIRequestsPerDay()
}

// GetMaxPolicyRules. See GetMaxInstances.
func (s Status) GetMaxPolicyRules() int {
	if !s.Valid {
		return DefaultLimitsForTier(TierCommunity).MaxPolicyRules
	}
	if s.Claims == nil {
		return DefaultLimitsForTier(s.Tier).MaxPolicyRules
	}
	return s.Claims.GetMaxPolicyRules()
}

// Validator はライセンストークンを検証する。
type Validator struct {
	publicKey ed25519.PublicKey
}

// NewValidator は公開鍵からValidatorを生成する。
// publicKeyBase64はbase64エンコードされたEd25519公開鍵。
func NewValidator(publicKeyBase64 string) (*Validator, error) {
	keyBytes, err := base64.StdEncoding.DecodeString(publicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("invalid public key encoding: %w", err)
	}
	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: got %d, want %d", len(keyBytes), ed25519.PublicKeySize)
	}
	return &Validator{publicKey: ed25519.PublicKey(keyBytes)}, nil
}

// Validate はライセンストークンを検証し、Statusを返す。
func (v *Validator) Validate(token string) Status {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return Status{Valid: false, Tier: TierCommunity, Error: "invalid token format"}
	}

	// ヘッダ検証（簡易）
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Status{Valid: false, Tier: TierCommunity, Error: "invalid header encoding"}
	}
	var header struct {
		Alg string `json:"alg"`
	}
	json.Unmarshal(headerJSON, &header)
	if header.Alg != "EdDSA" {
		return Status{Valid: false, Tier: TierCommunity, Error: fmt.Sprintf("unsupported algorithm: %s", header.Alg)}
	}

	// 署名検証
	signingInput := []byte(parts[0] + "." + parts[1])
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Status{Valid: false, Tier: TierCommunity, Error: "invalid signature encoding"}
	}
	if !ed25519.Verify(v.publicKey, signingInput, sigBytes) {
		return Status{Valid: false, Tier: TierCommunity, Error: "invalid signature"}
	}

	// ペイロードのパース
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Status{Valid: false, Tier: TierCommunity, Error: "invalid payload encoding"}
	}
	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return Status{Valid: false, Tier: TierCommunity, Error: "invalid claims"}
	}

	// LIC-1: MachineID binding (license が machine_id を含む場合は当機と一致するか)
	if claims.MachineID != "" {
		if got := MachineFingerprint(); got != claims.MachineID {
			return Status{
				Valid:  false,
				Claims: &claims,
				Tier:   TierCommunity,
				Error:  fmt.Sprintf("license bound to different machine (got fingerprint %s)", short(got)),
			}
		}
	}

	// 有効期限チェック
	now := time.Now().Unix()
	if claims.Exp > 0 && now > claims.Exp {
		daysPastExpiry := int((now - claims.Exp) / 86400)
		if daysPastExpiry <= GracePeriodDays {
			return Status{
				Valid:           true,
				Claims:          &claims,
				Tier:            claims.Tier,
				InGracePeriod:   true,
				GraceDaysLeft:   GracePeriodDays - daysPastExpiry,
				IsTrial:         claims.IsTrial,
				DaysUntilExpiry: -daysPastExpiry,
				EnabledFeatures: ResolveFeatures(claims.Tier, claims.Features),
			}
		}
		// 猶予期間超過: Communityにフォールバック
		return Status{
			Valid:  false,
			Claims: &claims,
			Tier:   TierCommunity,
			Error:  "license expired beyond grace period",
		}
	}

	daysUntilExpiry := 0
	if claims.Exp > 0 {
		daysUntilExpiry = int((claims.Exp - now) / 86400)
	}

	return Status{
		Valid:           true,
		Claims:          &claims,
		Tier:            claims.Tier,
		IsTrial:         claims.IsTrial,
		DaysUntilExpiry: daysUntilExpiry,
		EnabledFeatures: ResolveFeatures(claims.Tier, claims.Features),
	}
}

// short returns a short prefix of a string, suitable for log/error messages.
func short(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "..."
}

// DefaultFeaturesForTier は tier に対応する組み込み (license で個別指定が無い場合の)
// feature 集合を返す。
//
// docs/entitlements.md §3.1 (Runtime Features) is the source of truth.
// Tests TestDefaultFeaturesForTier_* enforce 1:1 alignment.
//
// Community は runtime feature を持たない (Core capability は always-on で
// feature flag にしない)。Enterprise は Pro features を完全継承する。
func DefaultFeaturesForTier(tier string) []string {
	switch tier {
	case TierEnterprise:
		return []string{
			// Pro 13 (Enterprise inherits Pro)
			FeatureSlackApproval, FeatureWebhookIntegrations, FeaturePersistentAudit,
			FeatureSessionRecording, FeatureMasking, FeatureJIT, FeatureBreakGlass,
			FeatureMySQL, FeatureCustomAIPrompt, FeatureAdvancedAIProvider,
			FeaturePrometheusMetrics, FeatureCICDGate, FeatureGitOpsPolicy,
			// Enterprise-only 12
			FeatureOIDCSSO, FeatureRedisHA, FeatureSIEMExport, FeatureAdvancedRBAC,
			FeatureOfflineLicense, FeatureAuditRetentionControls, FeatureComplianceDocs,
			FeatureCompliancePolicyPacks, FeatureAIComplianceReview, FeatureManagedAIControls,
			FeatureMultiTenant, FeaturePluginSDK,
		}
	case TierPro:
		return []string{
			FeatureSlackApproval, FeatureWebhookIntegrations, FeaturePersistentAudit,
			FeatureSessionRecording, FeatureMasking, FeatureJIT, FeatureBreakGlass,
			FeatureMySQL, FeatureCustomAIPrompt, FeatureAdvancedAIProvider,
			FeaturePrometheusMetrics, FeatureCICDGate, FeatureGitOpsPolicy,
		}
	default:
		return []string{} // Community: no runtime features
	}
}

// ResolveFeatures は tier の default と license に明示された Features を
// マージし、canonical 化したうえで重複なしのソート済みリストを返す。
//
// "explicit override で機能を *減らす*" には対応しない (license は加算的)。
// 空文字 / whitespace-only な entry は drop する (license server バグや
// 手動発行 token に紛れ込む invalid value の防御)。legacy feature string
// は canonical 化 (featureAliases 経由) されてから set に積まれる。
func ResolveFeatures(tier string, explicit []string) []string {
	set := make(map[string]struct{})
	for _, f := range DefaultFeaturesForTier(tier) {
		set[f] = struct{}{}
	}
	for _, raw := range explicit {
		if f := canonicalFeature(raw); f != "" {
			set[f] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// IsFeatureEnabled は Status.EnabledFeatures に feature が含まれるかを返す。
// nil status (license validator が無設定) の場合は false (=Community fallback)。
//
// 引数 feature と stored EnabledFeatures の両方を canonicalFeature() で
// 正規化してから比較する。Validate() 経由なら ResolveFeatures が stored 側を
// 既に canonical 化しているが、API handler やテストが Status を直接組み立てる
// ケース (例: EnabledFeatures に legacy string をそのまま入れる) でも
// FeatureOIDCSSO のような canonical 名で引けるようにするため。
func (s Status) IsFeatureEnabled(feature string) bool {
	if !s.Valid {
		return false
	}
	target := canonicalFeature(feature)
	if target == "" {
		return false
	}
	for _, f := range s.EnabledFeatures {
		if canonicalFeature(f) == target {
			return true
		}
	}
	return false
}

// MachineFingerprint は当ホストの安定した識別子を SHA-256 で導出して返す。
// 入力は (1) hostname, (2) MAC アドレス全件のソート済み連結, (3) GOOS/GOARCH。
// オフラインで安定、トライアルや per-machine license のバインディングに使う。
//
// 完璧な spoofing 耐性は無い (root を取れば MAC も hostname も書き換え可能) が、
// 海賊版の cas­ual な横展開を抑止するには十分。
func MachineFingerprint() string {
	h := sha256.New()

	if hn, err := os.Hostname(); err == nil {
		h.Write([]byte(hn))
		h.Write([]byte{'|'})
	}

	if ifaces, err := net.Interfaces(); err == nil {
		macs := make([]string, 0, len(ifaces))
		for _, ifc := range ifaces {
			if (ifc.Flags&net.FlagLoopback) != 0 || len(ifc.HardwareAddr) == 0 {
				continue
			}
			macs = append(macs, ifc.HardwareAddr.String())
		}
		sort.Strings(macs)
		for _, m := range macs {
			h.Write([]byte(m))
			h.Write([]byte{'|'})
		}
	}

	h.Write([]byte(runtime.GOOS))
	h.Write([]byte{'|'})
	h.Write([]byte(runtime.GOARCH))

	return hex.EncodeToString(h.Sum(nil))
}

// IsTierAtLeast は指定ティアが必要レベル以上かを判定する。
func IsTierAtLeast(current, required string) bool {
	levels := map[string]int{
		TierCommunity:  0,
		TierPro:        1,
		TierEnterprise: 2,
	}
	return levels[current] >= levels[required]
}

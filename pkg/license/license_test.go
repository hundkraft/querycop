package license

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestValidLicense(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	claims := Claims{
		Tier: TierPro, Exp: time.Now().Add(24 * time.Hour).Unix(),
		Company: "TestCorp", MaxInstances: 3,
	}
	token, _ := SignToken(claims, priv)
	v, _ := NewValidator(pub)
	status := v.Validate(token)
	if !status.Valid {
		t.Fatalf("expected valid, got error: %s", status.Error)
	}
	if status.Tier != TierPro {
		t.Errorf("expected tier pro, got %s", status.Tier)
	}
	if status.InGracePeriod {
		t.Error("should not be in grace period")
	}
}

func TestExpiredInGracePeriod(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	claims := Claims{
		Tier: TierPro, Exp: time.Now().Add(-3 * 24 * time.Hour).Unix(), // 3日前に期限切れ
		Company: "TestCorp", MaxInstances: 3,
	}
	token, _ := SignToken(claims, priv)
	v, _ := NewValidator(pub)
	status := v.Validate(token)
	if !status.Valid {
		t.Fatalf("expected valid (grace period), got error: %s", status.Error)
	}
	if !status.InGracePeriod {
		t.Error("should be in grace period")
	}
	if status.GraceDaysLeft < 1 {
		t.Error("should have days left")
	}
}

func TestExpiredBeyondGracePeriod(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	claims := Claims{
		Tier: TierEnterprise, Exp: time.Now().Add(-30 * 24 * time.Hour).Unix(), // 30日前
		Company: "TestCorp", MaxInstances: 10,
	}
	token, _ := SignToken(claims, priv)
	v, _ := NewValidator(pub)
	status := v.Validate(token)
	if status.Valid {
		t.Fatal("should not be valid")
	}
	if status.Tier != TierCommunity {
		t.Errorf("should fallback to community, got %s", status.Tier)
	}
}

func TestTamperedToken(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	claims := Claims{Tier: TierPro, Exp: time.Now().Add(24 * time.Hour).Unix()}
	token, _ := SignToken(claims, priv)
	// 改ざん: ペイロード部分 (parts[1]) の中央バイトをフリップする。
	// 署名部の末尾文字を差し替える方式は flaky だった:
	// Ed25519 署名 (64 byte = 512 bit) を base64url する末尾 1 文字は
	// 実質下位 2 bit しかデコード結果に影響せず、元と置換文字で下位 2 bit が
	// 一致すると no-op になる（1/64 の確率）。payload を書き換えれば
	// signing input が変わるため Verify は決定的に失敗する。
	parts := bytes.SplitN([]byte(token), []byte("."), 3)
	if len(parts) != 3 || len(parts[1]) < 2 {
		t.Fatalf("unexpected token structure")
	}
	mid := len(parts[1]) / 2
	orig := parts[1][mid]
	// 確実に base64url 文字集合内で異なる文字に変更する
	flipped := byte('A')
	if orig == flipped {
		flipped = 'B'
	}
	parts[1][mid] = flipped
	tampered := string(bytes.Join(parts, []byte(".")))

	v, _ := NewValidator(pub)
	status := v.Validate(tampered)
	if status.Valid {
		t.Fatal("tampered token should not be valid")
	}
	if status.Tier != TierCommunity {
		t.Errorf("should fallback to community")
	}
}

func TestInvalidFormat(t *testing.T) {
	pub, _, _ := GenerateKeyPair()
	v, _ := NewValidator(pub)
	status := v.Validate("not-a-token")
	if status.Valid {
		t.Fatal("should not be valid")
	}
}

func TestIsTierAtLeast(t *testing.T) {
	if !IsTierAtLeast(TierEnterprise, TierPro) {
		t.Error("enterprise >= pro")
	}
	if !IsTierAtLeast(TierPro, TierPro) {
		t.Error("pro >= pro")
	}
	if IsTierAtLeast(TierCommunity, TierPro) {
		t.Error("community < pro")
	}
	if !IsTierAtLeast(TierCommunity, TierCommunity) {
		t.Error("community >= community")
	}
}

func TestNoExpiration(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	claims := Claims{Tier: TierEnterprise, Exp: 0, Company: "Lifetime"}
	token, _ := SignToken(claims, priv)
	v, _ := NewValidator(pub)
	status := v.Validate(token)
	if !status.Valid {
		t.Fatalf("no-exp token should be valid: %s", status.Error)
	}
}

// LIC-1: feature flags / machine binding / trial / iat の regression tests.

func TestResolveFeatures_TierDefaults(t *testing.T) {
	pro := ResolveFeatures(TierPro, nil)
	if len(pro) == 0 {
		t.Fatal("Pro should ship with default features")
	}
	enterprise := ResolveFeatures(TierEnterprise, nil)
	if len(enterprise) <= len(pro) {
		t.Fatalf("Enterprise (%d features) should be at least as big as Pro (%d)", len(enterprise), len(pro))
	}
	community := ResolveFeatures(TierCommunity, nil)
	if len(community) != 0 {
		t.Errorf("Community defaults should be empty, got %v", community)
	}
}

func TestResolveFeatures_ExplicitOverrideAddsOnly(t *testing.T) {
	got := ResolveFeatures(TierCommunity, []string{FeatureMasking, FeatureMasking, FeaturePluginSDK})
	if len(got) != 2 {
		t.Fatalf("expected dedup'd 2 features, got %v", got)
	}
}

func TestStatus_IsFeatureEnabled(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	v, _ := NewValidator(pub)

	// Pro tier with explicit add-on. Uses canonical Feature constants
	// (FeatureOIDCSSO / FeatureComplianceDocs); legacy-alias compatibility
	// has its own coverage in TestFeatureAliases_LegacyTokenCompat.
	tok, _ := SignToken(Claims{
		Tier:     TierPro,
		Exp:      time.Now().Add(30 * 24 * time.Hour).Unix(),
		Features: []string{FeatureOIDCSSO},
		Company:  "ACME",
	}, priv)
	st := v.Validate(tok)
	if !st.Valid {
		t.Fatalf("expected valid: %s", st.Error)
	}
	if !st.IsFeatureEnabled(FeatureMasking) {
		t.Error("Pro default feature 'masking' should be enabled")
	}
	if !st.IsFeatureEnabled(FeatureOIDCSSO) {
		t.Error("explicitly added 'oidc_sso' should be enabled")
	}
	if st.IsFeatureEnabled(FeatureComplianceDocs) {
		t.Error("Enterprise-only 'compliance_docs' must NOT leak into Pro")
	}
}

func TestValidate_TrialFlagSurfacedInStatus(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v, _ := NewValidator(pub)
	tok, _ := SignToken(Claims{
		Tier:    TierPro,
		Exp:     time.Now().Add(7 * 24 * time.Hour).Unix(),
		IsTrial: true,
		Iat:     time.Now().Unix(),
	}, priv)
	st := v.Validate(tok)
	if !st.Valid {
		t.Fatalf("expected valid: %s", st.Error)
	}
	if !st.IsTrial {
		t.Error("trial flag should propagate from claims into Status")
	}
	if st.DaysUntilExpiry < 6 || st.DaysUntilExpiry > 8 {
		t.Errorf("DaysUntilExpiry %d, want roughly 7", st.DaysUntilExpiry)
	}
}

func TestValidate_MachineFingerprintBinding(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v, _ := NewValidator(pub)

	// 1) license without machine binding - any host accepted
	tokAny, _ := SignToken(Claims{
		Tier: TierPro,
		Exp:  time.Now().Add(time.Hour).Unix(),
	}, priv)
	if !v.Validate(tokAny).Valid {
		t.Fatal("unbound license should validate everywhere")
	}

	// 2) license bound to a *different* machine fingerprint - rejected
	tokBound, _ := SignToken(Claims{
		Tier:      TierPro,
		Exp:       time.Now().Add(time.Hour).Unix(),
		MachineID: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}, priv)
	st := v.Validate(tokBound)
	if st.Valid {
		t.Fatal("license bound to a different machine must be rejected")
	}
	if !strings.Contains(st.Error, "machine") {
		t.Errorf("error should mention machine binding, got %q", st.Error)
	}

	// 3) license bound to *this* machine - accepted
	tokSelf, _ := SignToken(Claims{
		Tier:      TierPro,
		Exp:       time.Now().Add(time.Hour).Unix(),
		MachineID: MachineFingerprint(),
	}, priv)
	if !v.Validate(tokSelf).Valid {
		t.Fatal("license bound to self should validate")
	}
}

func TestMachineFingerprint_Stable(t *testing.T) {
	a := MachineFingerprint()
	b := MachineFingerprint()
	if a != b {
		t.Fatalf("fingerprint not stable: %s != %s", a, b)
	}
	if len(a) != 64 {
		t.Errorf("expected hex SHA-256 (64 chars), got len %d", len(a))
	}
}

// ENTITLEMENTS-2: Limits, accessors, alias normalization, and doc-vs-code
// alignment. docs/entitlements.md §3, §4, §5 Q4 are the source of truth;
// the tests below enforce 1:1 alignment so doc/code drift fails CI.

func TestClaimsGetMaxInstances_LegacyFallback(t *testing.T) {
	c := &Claims{Limits: nil, MaxInstances: 3}
	if got := c.GetMaxInstances(); got != 3 {
		t.Errorf("legacy fallback: got %d, want 3", got)
	}
}

// TestClaimsGetMaxInstances_ZeroIsUnlimited は ENTITLEMENTS-1 PR #71 review
// の P1 #1 (Limits != nil なら 0 も authoritative) の回帰防止。
// ここが緩むと Enterprise の unlimited license が legacy MaxInstances にフォールバックして
// 意図せず cap される。
func TestClaimsGetMaxInstances_ZeroIsUnlimited(t *testing.T) {
	c := &Claims{
		Limits:       &Limits{MaxInstances: 0},
		MaxInstances: 1, // legacy (must be ignored when Limits != nil)
	}
	if got := c.GetMaxInstances(); got != 0 {
		t.Errorf("Limits != nil: 0 (= unlimited) must be authoritative, got %d. "+
			"legacy MaxInstances=1 must NOT be returned", got)
	}
}

// TestStatusAccessors_NilClaimsSafe は ENTITLEMENTS-1 PR #71 review の
// P1 #2 (Status accessor が Claims=nil で panic しない) の回帰防止。
func TestStatusAccessors_NilClaimsSafe(t *testing.T) {
	s := Status{Tier: TierCommunity, Claims: nil}

	// All five accessors must return Community defaults without panic.
	if got := s.GetMaxInstances(); got != 1 {
		t.Errorf("Community fallback MaxInstances: got %d, want 1", got)
	}
	if got := s.GetDevSeats(); got != 1 {
		t.Errorf("Community fallback DevSeats: got %d, want 1", got)
	}
	if got := s.GetAuditRetentionDays(); got != 0 {
		t.Errorf("Community fallback AuditRetentionDays: got %d, want 0", got)
	}
	if got := s.GetAIRequestsPerDay(); got != 100 {
		t.Errorf("Community fallback AIRequestsPerDay: got %d, want 100", got)
	}
	if got := s.GetMaxPolicyRules(); got != 20 {
		t.Errorf("Community fallback MaxPolicyRules: got %d, want 20", got)
	}
}

// TestStatusAccessors_InvalidLicenseFallsToCommunity は ENTITLEMENTS-2 review
// の P1 #2 回帰防止。invalid Status (Valid=false) は Claims が parsed Pro/
// Enterprise を保持していても Community limits に落とさなければならない
// (machine-mismatch / expired-beyond-grace ケース)。
func TestStatusAccessors_InvalidLicenseFallsToCommunity(t *testing.T) {
	proLimits := ProDefaultLimits // copy to avoid mutating package var via pointer
	s := Status{
		Valid:  false, // ← critical: license failed validation
		Claims: &Claims{Limits: &proLimits},
		Tier:   TierCommunity, // post-validate fallback Tier
	}
	if got := s.GetMaxInstances(); got != 1 {
		t.Errorf("invalid status with Pro Claims: GetMaxInstances=%d, want 1 (Community)", got)
	}
	if got := s.GetDevSeats(); got != 1 {
		t.Errorf("invalid status with Pro Claims: GetDevSeats=%d, want 1 (Community)", got)
	}
	if got := s.GetAIRequestsPerDay(); got != 100 {
		t.Errorf("invalid status with Pro Claims: GetAIRequestsPerDay=%d, want 100 (Community)", got)
	}
	if got := s.GetMaxPolicyRules(); got != 20 {
		t.Errorf("invalid status with Pro Claims: GetMaxPolicyRules=%d, want 20 (Community)", got)
	}
}

// TestIsFeatureEnabled_CanonicalizesStoredSide は ENTITLEMENTS-2 review の
// P2 #3 回帰防止。Validate() を経由せず Status を直接組み立てた場合
// (テストや API handler の代替実装) でも、stored EnabledFeatures に legacy
// string が入っていれば canonical 名で引けなければならない。
func TestIsFeatureEnabled_CanonicalizesStoredSide(t *testing.T) {
	s := Status{
		Valid:           true,
		Tier:            TierEnterprise,
		EnabledFeatures: []string{"saml_sso"}, // legacy string stored directly (skips ResolveFeatures)
	}
	if !s.IsFeatureEnabled(FeatureOIDCSSO) {
		t.Error("legacy stored 'saml_sso' must match canonical FeatureOIDCSSO via canonicalFeature()")
	}
	if !s.IsFeatureEnabled("oidc_sso") {
		t.Error("legacy stored 'saml_sso' must match canonical 'oidc_sso' string")
	}
}

func TestFeatureAliases_LegacyTokenCompat(t *testing.T) {
	s := Status{
		Valid: true,
		Tier:  TierEnterprise,
		EnabledFeatures: ResolveFeatures(TierEnterprise, []string{
			"saml_sso", "session_playback", "ai_policy_gen", "compliance_pdf",
		}),
	}
	// canonical 名で引ける
	if !s.IsFeatureEnabled(FeatureOIDCSSO) {
		t.Error("legacy 'saml_sso' must resolve to FeatureOIDCSSO")
	}
	if !s.IsFeatureEnabled(FeatureSessionRecording) {
		t.Error("legacy 'session_playback' must resolve to FeatureSessionRecording")
	}
	if !s.IsFeatureEnabled(FeatureCustomAIPrompt) {
		t.Error("legacy 'ai_policy_gen' must resolve to FeatureCustomAIPrompt")
	}
	if !s.IsFeatureEnabled(FeatureComplianceDocs) {
		t.Error("legacy 'compliance_pdf' must resolve to FeatureComplianceDocs")
	}
	// Go alias 経由 (FeatureSAML = FeatureOIDCSSO). Intentional deprecated-alias
	// reference: this test exists specifically to verify the alias resolves.
	if !s.IsFeatureEnabled(FeatureSAML) { //nolint:staticcheck // intentional: testing deprecated Go alias resolves to canonical
		t.Error("Go alias FeatureSAML must resolve via canonical")
	}
	// 旧 string をそのまま渡しても引ける (IsFeatureEnabled 内で canonicalize)
	if !s.IsFeatureEnabled("saml_sso") {
		t.Error("legacy string 'saml_sso' must resolve via featureAliases")
	}
}

func TestDefaultFeaturesForTier_CommunityIsEmpty(t *testing.T) {
	if got := DefaultFeaturesForTier(TierCommunity); len(got) != 0 {
		t.Errorf("Community must have no runtime features (Core is always-on), got %v", got)
	}
}

func TestDefaultFeaturesForTier_ProMatchesDoc(t *testing.T) {
	pro := DefaultFeaturesForTier(TierPro)
	if len(pro) != 13 {
		t.Errorf("Pro feature count: got %d, want 13 (docs/entitlements.md §3.1)", len(pro))
	}
	for _, want := range []string{
		FeatureSlackApproval, FeatureWebhookIntegrations, FeaturePersistentAudit,
		FeatureSessionRecording, FeatureMasking, FeatureJIT, FeatureBreakGlass,
		FeatureMySQL, FeatureCustomAIPrompt, FeatureAdvancedAIProvider,
		FeaturePrometheusMetrics, FeatureCICDGate, FeatureGitOpsPolicy,
	} {
		if !slices.Contains(pro, want) {
			t.Errorf("Pro must contain %q (docs/entitlements.md §3.1)", want)
		}
	}
}

func TestDefaultFeaturesForTier_EnterpriseMatchesDoc(t *testing.T) {
	ent := DefaultFeaturesForTier(TierEnterprise)
	if len(ent) != 25 {
		t.Errorf("Enterprise feature count: got %d, want 25 (Pro 13 + Enterprise-only 12)", len(ent))
	}
	// Enterprise inherits all Pro features.
	for _, f := range DefaultFeaturesForTier(TierPro) {
		if !slices.Contains(ent, f) {
			t.Errorf("Enterprise must inherit Pro feature %q", f)
		}
	}
	// Enterprise-only features.
	for _, want := range []string{
		FeatureOIDCSSO, FeatureRedisHA, FeatureSIEMExport, FeatureAdvancedRBAC,
		FeatureOfflineLicense, FeatureAuditRetentionControls, FeatureComplianceDocs,
		FeatureCompliancePolicyPacks, FeatureAIComplianceReview, FeatureManagedAIControls,
		FeatureMultiTenant, FeaturePluginSDK,
	} {
		if !slices.Contains(ent, want) {
			t.Errorf("Enterprise must contain %q (docs/entitlements.md §3.1)", want)
		}
	}
}

func TestCanonicalFeature(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"saml_sso", "oidc_sso"},
		{"session_playback", "session_recording"},
		{"ai_policy_gen", "custom_ai_prompt"},
		{"compliance_pdf", "compliance_docs"},
		{"oidc_sso", "oidc_sso"},                             // already canonical
		{"unknown_future_feature", "unknown_future_feature"}, // forward compat
		{"", ""},                    // empty → drop
		{"   ", ""},                 // whitespace-only → drop
		{"\t\n", ""},                // tab/newline → drop
		{" masking ", "masking"},    // surrounding spaces trimmed
		{" saml_sso  ", "oidc_sso"}, // trim + alias
	}
	for _, tt := range tests {
		if got := canonicalFeature(tt.in); got != tt.want {
			t.Errorf("canonicalFeature(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestResolveFeatures_DropsEmptyAndWhitespace(t *testing.T) {
	got := ResolveFeatures(TierPro, []string{
		"", "   ", "\t", "\n",
		" masking ",      // valid だが trim 必要
		"explicit_extra", // unknown だが forward compat で保持
	})
	for _, bad := range []string{"", "   ", " masking ", "\t", "\n"} {
		if slices.Contains(got, bad) {
			t.Errorf("got contains invalid entry %q: %v", bad, got)
		}
	}
	if !slices.Contains(got, "masking") {
		t.Errorf("trimmed 'masking' must be present, got %v", got)
	}
	if !slices.Contains(got, "explicit_extra") {
		t.Errorf("unknown forward-compat string must pass through, got %v", got)
	}
	// Pro default 13 ("masking" は default に既に含まれる) + "explicit_extra" 1 = 14
	if len(got) != 14 {
		t.Errorf("expected 14 features (Pro 13 default + 'explicit_extra'), got %d: %v",
			len(got), got)
	}
}

func TestResolveFeatures_LegacyAndCanonicalCollapse(t *testing.T) {
	// tier=Community を選んで default を空にし、explicit のみで判定する
	got := ResolveFeatures(TierCommunity, []string{
		"saml_sso", "oidc_sso", // 同じ feature の旧/新表記
		"compliance_pdf", "compliance_docs",
		" session_playback ", // trim + alias
		"session_recording",
	})
	expected := []string{
		"compliance_docs",
		"oidc_sso",
		"session_recording",
	}
	if len(got) != len(expected) {
		t.Errorf("got %d features (want %d after collapse): %v", len(got), len(expected), got)
	}
	for _, want := range expected {
		if !slices.Contains(got, want) {
			t.Errorf("expected %q in collapsed result, got %v", want, got)
		}
	}
}

func TestDefaultLimitsForTier_MatchesDoc(t *testing.T) {
	cases := []struct {
		tier string
		want Limits
	}{
		{TierCommunity, Limits{
			MaxInstances: 1, DevSeats: 1, AuditRetentionDays: 0,
			AIRequestsPerDay: 100, MaxPolicyRules: 20,
		}},
		{TierPro, Limits{
			MaxInstances: 5, DevSeats: 10, AuditRetentionDays: 30,
			AIRequestsPerDay: 5000, MaxPolicyRules: 0,
		}},
		{TierEnterprise, Limits{}}, // 全部 0 = unlimited
	}
	for _, tc := range cases {
		got := DefaultLimitsForTier(tc.tier)
		if got != tc.want {
			t.Errorf("DefaultLimitsForTier(%s) = %+v, want %+v (docs/entitlements.md §4)",
				tc.tier, got, tc.want)
		}
	}
}

// TestValidate_LegacyTokenStillWorks: pre-ENTITLEMENTS-2 形式の token (Limits 無し、
// MaxInstances flat、features は legacy string) が新コードで正しく validate されるか。
func TestValidate_LegacyTokenStillWorks(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	v, _ := NewValidator(pub)

	tok, err := SignToken(Claims{
		Tier:         TierEnterprise,
		Exp:          time.Now().Add(7 * 24 * time.Hour).Unix(),
		Company:      "LegacyCorp",
		MaxInstances: 3,
		Features: []string{
			"saml_sso",       // legacy → oidc_sso
			"compliance_pdf", // legacy → compliance_docs
			"masking",        // unchanged
		},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	status := v.Validate(tok)
	if !status.Valid {
		t.Fatalf("legacy token should validate: %s", status.Error)
	}
	if got := status.GetMaxInstances(); got != 3 {
		t.Errorf("legacy MaxInstances fallback: got %d, want 3", got)
	}
	if !status.IsFeatureEnabled(FeatureOIDCSSO) {
		t.Error("legacy 'saml_sso' must resolve to FeatureOIDCSSO")
	}
	if !status.IsFeatureEnabled(FeatureComplianceDocs) {
		t.Error("legacy 'compliance_pdf' must resolve to FeatureComplianceDocs")
	}
	if !status.IsFeatureEnabled(FeatureMasking) {
		t.Error("'masking' must be enabled")
	}
}

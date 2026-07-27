package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Role はDBユーザーのロールを表す。
type Role string

const (
	RoleReadOnly  Role = "read_only"
	RoleJuniorDev Role = "junior_dev"
	RoleSeniorDev Role = "senior_dev"
	RoleAdmin     Role = "admin"
)

// Action はクエリ操作の種類を表す。
type Action string

const (
	ActionSelect Action = "SELECT"
	ActionInsert Action = "INSERT"
	ActionUpdate Action = "UPDATE"
	ActionDelete Action = "DELETE"
	ActionDDL    Action = "DDL" // DROP, TRUNCATE, ALTER等
)

// Decision はポリシー評価の結果を表す。
type Decision int

const (
	DecisionDeny         Decision = iota // 即座にReject
	DecisionRequireHuman                 // 人間承認必須（AI判定+厳しい閾値）
	DecisionAutoApprove                  // AI審査スキップで即時Approve
)

// PolicyConfig はJSONポリシーファイルの構造。
type PolicyConfig struct {
	Roles       map[string]RoleConfig `json:"roles"`
	Users       map[string]string     `json:"users"`
	DefaultRole string                `json:"default_role"`
	Rules       []Rule                `json:"rules"`
}

// RoleConfig はロールごとの許可/拒否設定。
type RoleConfig struct {
	AllowedActions         []string `json:"allowed_actions"`
	DeniedActions          []string `json:"denied_actions,omitempty"`
	RequireApprovalActions []string `json:"require_approval_actions,omitempty"`
	AutoApproveThreshold   int      `json:"auto_approve_threshold"`
	MaxJITTTLSeconds       int      `json:"max_jit_ttl_seconds,omitempty"`
}

// Rule はカスタムルール定義。
type Rule struct {
	Description string    `json:"description"`
	Match       RuleMatch `json:"match"`
	Decision    string    `json:"decision"` // "deny", "require_human", "auto_approve"
}

// RuleMatch はルールのマッチ条件。
type RuleMatch struct {
	Action           string   `json:"action,omitempty"`
	QueryContains    []string `json:"query_contains,omitempty"`
	QueryNotContains []string `json:"query_not_contains,omitempty"`
	Users            []string `json:"users,omitempty"`
	Roles            []string `json:"roles,omitempty"`
}

// PolicyEngine はロールベースのアクセス制御を行う。
type PolicyEngine struct {
	mu                   sync.RWMutex
	userRoles            map[string]Role // DBユーザー名 → ロール
	defaultRole          Role            // デフォルトロール
	autoApproveThreshold map[Role]int    // ロール別のauto_approve閾値
	roleConfigs          map[string]RoleConfig
	rules                []Rule
}

// NewPolicyEngine はデフォルトポリシーで初期化したエンジンを返す。
func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{
		userRoles:   map[string]Role{},
		defaultRole: RoleJuniorDev,
		autoApproveThreshold: map[Role]int{
			RoleReadOnly:  0,   // read_onlyは更新系を全拒否するのでこの値は使わない
			RoleJuniorDev: 10,  // 非常に厳しい閾値
			RoleSeniorDev: 50,  // 緩めの閾値
			RoleAdmin:     100, // 全て自動承認
		},
		roleConfigs: map[string]RoleConfig{},
		rules:       nil,
	}
}

// SetUserRole はDBユーザーにロールを割り当てる。
func (p *PolicyEngine) SetUserRole(username string, role Role) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.userRoles[username] = role
}

// GetRole はDBユーザーのロールを返す。未設定ならデフォルトロールを返す。
func (p *PolicyEngine) GetRole(username string) Role {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.getRoleLocked(username)
}

// getRoleLocked はロック済み前提でロールを返す内部メソッド。
func (p *PolicyEngine) getRoleLocked(username string) Role {
	if role, ok := p.userRoles[username]; ok {
		return role
	}
	return p.defaultRole
}

// builtInRoles は組み込みロール集合。Users / DefaultRole が参照するロールは
// この集合か、入力 PolicyConfig.Roles で明示定義されたものでなければならない。
var builtInRoles = map[Role]struct{}{
	RoleReadOnly:  {},
	RoleJuniorDev: {},
	RoleSeniorDev: {},
	RoleAdmin:     {},
}

// validatePolicyConfig は users / default_role / rules.match.roles で参照される
// ロール名が組み込みロール or roles マップに定義されていることを検証する。
// 整合性違反があれば、すべての違反を集めた error を返す。
func validatePolicyConfig(config PolicyConfig) error {
	knownRoles := make(map[Role]struct{}, len(builtInRoles)+len(config.Roles))
	for r := range builtInRoles {
		knownRoles[r] = struct{}{}
	}
	for r := range config.Roles {
		knownRoles[Role(r)] = struct{}{}
	}

	var unknownUsers []string
	for user, roleName := range config.Users {
		if _, ok := knownRoles[Role(roleName)]; !ok {
			unknownUsers = append(unknownUsers, fmt.Sprintf("user %q -> %q", user, roleName))
		}
	}

	var defaultRoleErr string
	if config.DefaultRole != "" {
		if _, ok := knownRoles[Role(config.DefaultRole)]; !ok {
			defaultRoleErr = fmt.Sprintf("default_role %q is not defined in roles map and is not a built-in role", config.DefaultRole)
		}
	}

	var ruleErrs []string
	for i, rule := range config.Rules {
		for _, ref := range rule.Match.Roles {
			if _, ok := knownRoles[Role(ref)]; !ok {
				ruleErrs = append(ruleErrs, fmt.Sprintf("rules[%d].match.roles[%q] is not defined", i, ref))
			}
		}
	}

	if len(unknownUsers) == 0 && defaultRoleErr == "" && len(ruleErrs) == 0 {
		return nil
	}

	msg := "policy validation failed:"
	if len(unknownUsers) > 0 {
		msg += fmt.Sprintf("\n  - assignments referencing unknown roles: %v", unknownUsers)
	}
	if defaultRoleErr != "" {
		msg += "\n  - " + defaultRoleErr
	}
	if len(ruleErrs) > 0 {
		msg += fmt.Sprintf("\n  - %v", ruleErrs)
	}
	return fmt.Errorf("%s", msg)
}

// LoadPolicyFromJSON はJSONバイト列からポリシーを読み込む。
// users / default_role / rules.match.roles で参照されるロールがすべて
// 既知（組み込み or roles マップ定義）であることを先に検証し、未定義参照が
// あれば一切の状態を変えずに error を返す（FIX-1: half-applied policy 防止）。
func (p *PolicyEngine) LoadPolicyFromJSON(data []byte) error {
	var config PolicyConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("invalid policy JSON: %w", err)
	}

	if err := validatePolicyConfig(config); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// ユーザー→ロール設定
	for user, roleName := range config.Users {
		p.userRoles[user] = Role(roleName)
	}

	// デフォルトロール
	if config.DefaultRole != "" {
		p.defaultRole = Role(config.DefaultRole)
	}

	// ロール設定をroleConfigsに保存し、autoApproveThresholdも更新
	p.roleConfigs = config.Roles
	for roleName, rc := range config.Roles {
		p.autoApproveThreshold[Role(roleName)] = rc.AutoApproveThreshold
	}

	// ルール設定
	p.rules = config.Rules

	return nil
}

// LoadPolicyFromFile はJSONファイルからポリシーを読み込む。
func (p *PolicyEngine) LoadPolicyFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read policy file: %w", err)
	}
	return p.LoadPolicyFromJSON(data)
}

// GetPolicyConfig は現在のポリシー設定をPolicyConfigとして返す。
func (p *PolicyEngine) GetPolicyConfig() PolicyConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()

	users := make(map[string]string, len(p.userRoles))
	for u, r := range p.userRoles {
		users[u] = string(r)
	}

	roles := make(map[string]RoleConfig, len(p.roleConfigs))
	for k, v := range p.roleConfigs {
		roles[k] = v
	}

	rules := make([]Rule, len(p.rules))
	copy(rules, p.rules)

	return PolicyConfig{
		Roles:       roles,
		Users:       users,
		DefaultRole: string(p.defaultRole),
		Rules:       rules,
	}
}

// Evaluate はロールとアクションからポリシー判定を行う（後方互換）。
func (p *PolicyEngine) Evaluate(username string, action Action) Decision {
	return p.EvaluateWithQuery(username, action, "")
}

// EvaluateWithQuery はロール・アクション・クエリ文字列からポリシー判定を行う。
// カスタムルールを最優先で評価し、マッチしなければロール設定にフォールバックする。
func (p *PolicyEngine) EvaluateWithQuery(username string, action Action, query string) Decision {
	p.mu.RLock()
	defer p.mu.RUnlock()

	role := p.getRoleLocked(username)

	// 1. カスタムルールの評価（最優先）
	for _, rule := range p.rules {
		if p.matchRule(rule.Match, username, role, action, query) {
			switch rule.Decision {
			case "deny":
				return DecisionDeny
			case "require_human":
				return DecisionRequireHuman
			case "auto_approve":
				return DecisionAutoApprove
			}
		}
	}

	// 2. roleConfigsが設定されている場合はそれに基づく判定
	if rc, ok := p.roleConfigs[string(role)]; ok {
		return p.evaluateRoleConfig(rc, action)
	}

	// 3. ハードコードされたデフォルトロジック（従来互換）
	return p.evaluateDefault(role, action)
}

// matchRule はルールの全条件がマッチするかを判定する。
func (p *PolicyEngine) matchRule(match RuleMatch, username string, role Role, action Action, query string) bool {
	// action条件
	if match.Action != "" && match.Action != string(action) {
		return false
	}

	// query_contains条件: いずれかの文字列が含まれればマッチ
	if len(match.QueryContains) > 0 {
		upperQuery := strings.ToUpper(query)
		found := false
		for _, s := range match.QueryContains {
			if strings.Contains(upperQuery, strings.ToUpper(s)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// query_not_contains条件 (MED-2):
	// セマンティクス = 「列挙したどの文字列もクエリに含まれない場合にのみ条件成立
	// (= ルールがマッチする)」。逆に言うと、列挙のいずれか 1 つでもクエリに含まれて
	// いれば not_contains 条件を満たさず、このルールはマッチしない (return false)。
	//
	// 典型用途は防御ガードレール: 例えば
	//   { "match": {"action":"DELETE", "query_not_contains":["WHERE"]}, "decision":"deny" }
	// は「WHERE を含まない DELETE を拒否」を意味する。
	//   - "DELETE FROM t"          → WHERE を含まない → 条件成立 → match → deny ✓
	//   - "DELETE FROM t WHERE ..." → WHERE を含む     → 条件不成立 → not match → 許可 ✓
	//
	// 複数列挙時 (例 ["WHERE","LIMIT"]) は OR で「安全句のいずれかがあれば免除」となる:
	// WHERE か LIMIT のどちらか一方でも含めば match しない (deny されない)。両方欠けて
	// 初めて match (deny)。
	//
	// 旧実装は「列挙が *すべて* 含まれるときだけ not match」という AND 逆転セマンティクス
	// で、安全句を 1 つ付けても deny が外れず、防御ルールがサイレント無効化していた。
	if len(match.QueryNotContains) > 0 {
		upperQuery := strings.ToUpper(query)
		for _, s := range match.QueryNotContains {
			if strings.Contains(upperQuery, strings.ToUpper(s)) {
				// 列挙のいずれかが含まれる → not_contains 条件は不成立 → マッチしない。
				return false
			}
		}
	}

	// users条件
	if len(match.Users) > 0 {
		found := false
		for _, u := range match.Users {
			if u == username {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// roles条件
	if len(match.Roles) > 0 {
		found := false
		for _, r := range match.Roles {
			if r == string(role) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	return true
}

// evaluateRoleConfig はRoleConfig設定に基づいてアクションを判定する。
func (p *PolicyEngine) evaluateRoleConfig(rc RoleConfig, action Action) Decision {
	actionStr := string(action)

	// denied_actionsに含まれていたらDeny
	for _, a := range rc.DeniedActions {
		if a == actionStr {
			return DecisionDeny
		}
	}

	// require_approval_actionsに含まれていたらRequireHuman
	for _, a := range rc.RequireApprovalActions {
		if a == actionStr {
			return DecisionRequireHuman
		}
	}

	// allowed_actionsに含まれていたらAutoApprove
	for _, a := range rc.AllowedActions {
		if a == actionStr {
			return DecisionAutoApprove
		}
	}

	// どのリストにも含まれない場合はDeny（最も安全な選択）
	return DecisionDeny
}

// evaluateDefault はハードコードされた従来のロジックで判定する。
func (p *PolicyEngine) evaluateDefault(role Role, action Action) Decision {
	switch role {
	case RoleReadOnly:
		if action == ActionSelect {
			return DecisionAutoApprove
		}
		return DecisionDeny

	case RoleSeniorDev, RoleAdmin:
		return DecisionAutoApprove

	case RoleJuniorDev:
		if action == ActionSelect || action == ActionInsert {
			return DecisionAutoApprove
		}
		return DecisionRequireHuman

	default:
		return DecisionRequireHuman
	}
}

// MaxJITTTLSeconds はロールごとの JIT TTL 上限 (秒) を返す。
// roleConfigs に当該ロールの設定が無い、または max_jit_ttl_seconds が
// 未設定 (0 以下) の場合は 0 を返す — 呼び出し側は「per-role 上限なし」と
// 解釈し、global maxTTL のみで clamp すること (H2b)。
func (p *PolicyEngine) MaxJITTTLSeconds(role Role) int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if rc, ok := p.roleConfigs[string(role)]; ok && rc.MaxJITTTLSeconds > 0 {
		return rc.MaxJITTTLSeconds
	}
	return 0
}

// AutoApproveThreshold はロールに応じたAIスコア閾値を返す。
func (p *PolicyEngine) AutoApproveThreshold(username string) int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	role := p.getRoleLocked(username)
	if threshold, ok := p.autoApproveThreshold[role]; ok {
		return threshold
	}
	return 10 // デフォルトは厳しい閾値
}

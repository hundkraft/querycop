package auth

import (
	"sync"
	"testing"
)

func TestNewPolicyEngine(t *testing.T) {
	pe := NewPolicyEngine()
	if pe == nil {
		t.Fatal("NewPolicyEngine returned nil")
	}
}

func TestGetRole_Default(t *testing.T) {
	pe := NewPolicyEngine()
	role := pe.GetRole("unknown_user")
	if role != RoleJuniorDev {
		t.Errorf("expected %s, got %s", RoleJuniorDev, role)
	}
}

func TestSetAndGetRole(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("admin_user", RoleAdmin)
	pe.SetUserRole("reader", RoleReadOnly)

	if got := pe.GetRole("admin_user"); got != RoleAdmin {
		t.Errorf("expected %s, got %s", RoleAdmin, got)
	}
	if got := pe.GetRole("reader"); got != RoleReadOnly {
		t.Errorf("expected %s, got %s", RoleReadOnly, got)
	}
}

func TestEvaluate_ReadOnly(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("reader", RoleReadOnly)

	tests := []struct {
		action Action
		want   Decision
	}{
		{ActionSelect, DecisionAutoApprove},
		{ActionInsert, DecisionDeny},
		{ActionUpdate, DecisionDeny},
		{ActionDelete, DecisionDeny},
		{ActionDDL, DecisionDeny},
	}
	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			got := pe.Evaluate("reader", tt.action)
			if got != tt.want {
				t.Errorf("Evaluate(reader, %s) = %d, want %d", tt.action, got, tt.want)
			}
		})
	}
}

func TestEvaluate_JuniorDev(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("junior", RoleJuniorDev)

	tests := []struct {
		action Action
		want   Decision
	}{
		{ActionSelect, DecisionAutoApprove},
		{ActionInsert, DecisionAutoApprove},
		{ActionUpdate, DecisionRequireHuman},
		{ActionDelete, DecisionRequireHuman},
		{ActionDDL, DecisionRequireHuman},
	}
	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			got := pe.Evaluate("junior", tt.action)
			if got != tt.want {
				t.Errorf("Evaluate(junior, %s) = %d, want %d", tt.action, got, tt.want)
			}
		})
	}
}

func TestEvaluate_SeniorDev(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("senior", RoleSeniorDev)

	for _, action := range []Action{ActionSelect, ActionInsert, ActionUpdate, ActionDelete, ActionDDL} {
		got := pe.Evaluate("senior", action)
		if got != DecisionAutoApprove {
			t.Errorf("Evaluate(senior, %s) = %d, want %d", action, got, DecisionAutoApprove)
		}
	}
}

func TestEvaluate_Admin(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("admin", RoleAdmin)

	for _, action := range []Action{ActionSelect, ActionInsert, ActionUpdate, ActionDelete, ActionDDL} {
		got := pe.Evaluate("admin", action)
		if got != DecisionAutoApprove {
			t.Errorf("Evaluate(admin, %s) = %d, want %d", action, got, DecisionAutoApprove)
		}
	}
}

func TestEvaluate_UnknownUserDefaultsToJunior(t *testing.T) {
	pe := NewPolicyEngine()
	// UPDATE should require human for unknown (junior_dev default)
	got := pe.Evaluate("unknown", ActionUpdate)
	if got != DecisionRequireHuman {
		t.Errorf("expected DecisionRequireHuman, got %d", got)
	}
	// SELECT should auto-approve for unknown (junior_dev default)
	got = pe.Evaluate("unknown", ActionSelect)
	if got != DecisionAutoApprove {
		t.Errorf("expected DecisionAutoApprove, got %d", got)
	}
}

func TestAutoApproveThreshold(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("junior", RoleJuniorDev)
	pe.SetUserRole("senior", RoleSeniorDev)
	pe.SetUserRole("admin", RoleAdmin)
	pe.SetUserRole("reader", RoleReadOnly)

	tests := []struct {
		user string
		want int
	}{
		{"junior", 10},
		{"senior", 50},
		{"admin", 100},
		{"reader", 0},
		{"unknown", 10}, // defaults to junior_dev
	}
	for _, tt := range tests {
		t.Run(tt.user, func(t *testing.T) {
			got := pe.AutoApproveThreshold(tt.user)
			if got != tt.want {
				t.Errorf("AutoApproveThreshold(%s) = %d, want %d", tt.user, got, tt.want)
			}
		})
	}
}

// --- QA追加テスト: エッジケース ---

func TestPolicyEngine_SetUserRole_Override(t *testing.T) {
	pe := NewPolicyEngine()

	pe.SetUserRole("user1", RoleJuniorDev)
	if got := pe.GetRole("user1"); got != RoleJuniorDev {
		t.Fatalf("initial role = %q, want junior_dev", got)
	}

	// ロールの上書きが正しく動作すること
	pe.SetUserRole("user1", RoleAdmin)
	if got := pe.GetRole("user1"); got != RoleAdmin {
		t.Errorf("overridden role = %q, want admin", got)
	}

	// 上書き後のポリシー評価もadminとして動作すること
	got := pe.Evaluate("user1", ActionDelete)
	if got != DecisionAutoApprove {
		t.Errorf("Evaluate after override = %d, want DecisionAutoApprove", got)
	}
}

func TestPolicyEngine_EmptyUsername(t *testing.T) {
	pe := NewPolicyEngine()

	// 空文字のユーザー名はjunior_devとして扱われる
	role := pe.GetRole("")
	if role != RoleJuniorDev {
		t.Errorf("GetRole('') = %q, want %q", role, RoleJuniorDev)
	}

	// 空文字のユーザー名にもロールを設定できる
	pe.SetUserRole("", RoleAdmin)
	role = pe.GetRole("")
	if role != RoleAdmin {
		t.Errorf("GetRole('') after SetUserRole = %q, want %q", role, RoleAdmin)
	}
}

func TestPolicyEngine_UnknownRole(t *testing.T) {
	pe := NewPolicyEngine()
	// 不正なロール文字列を設定した場合のEvaluateの挙動
	pe.SetUserRole("baduser", Role("nonexistent_role"))

	// defaultケースに入りDecisionRequireHumanが返される
	got := pe.Evaluate("baduser", ActionSelect)
	if got != DecisionRequireHuman {
		t.Errorf("Evaluate with unknown role = %d, want DecisionRequireHuman(%d)", got, DecisionRequireHuman)
	}
}

func TestPolicyEngine_AutoApproveThreshold_UnknownRole(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("baduser", Role("nonexistent_role"))

	// 不正なロールの閾値はデフォルト(10)
	got := pe.AutoApproveThreshold("baduser")
	if got != 10 {
		t.Errorf("AutoApproveThreshold with unknown role = %d, want 10", got)
	}
}

func TestPolicyEngine_MultipleUsers(t *testing.T) {
	pe := NewPolicyEngine()

	pe.SetUserRole("admin1", RoleAdmin)
	pe.SetUserRole("admin2", RoleAdmin)
	pe.SetUserRole("reader1", RoleReadOnly)
	pe.SetUserRole("junior1", RoleJuniorDev)
	pe.SetUserRole("senior1", RoleSeniorDev)

	// 各ユーザーが独立して正しいロールを持つこと
	tests := []struct {
		user string
		want Role
	}{
		{"admin1", RoleAdmin},
		{"admin2", RoleAdmin},
		{"reader1", RoleReadOnly},
		{"junior1", RoleJuniorDev},
		{"senior1", RoleSeniorDev},
		{"unknown", RoleJuniorDev},
	}
	for _, tt := range tests {
		t.Run(tt.user, func(t *testing.T) {
			got := pe.GetRole(tt.user)
			if got != tt.want {
				t.Errorf("GetRole(%q) = %q, want %q", tt.user, got, tt.want)
			}
		})
	}
}

func TestPolicyEngine_JuniorDev_DDL(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("junior", RoleJuniorDev)

	// DDLはdefaultケースに入りRequireHumanになることを確認
	got := pe.Evaluate("junior", ActionDDL)
	if got != DecisionRequireHuman {
		t.Errorf("Evaluate(junior, DDL) = %d, want DecisionRequireHuman(%d)", got, DecisionRequireHuman)
	}
}

func TestPolicyEngine_ReadOnly_AllDangerousActions(t *testing.T) {
	pe := NewPolicyEngine()
	pe.SetUserRole("ro", RoleReadOnly)

	// read_onlyはSELECT以外全てDeny
	for _, action := range []Action{ActionInsert, ActionUpdate, ActionDelete, ActionDDL} {
		t.Run(string(action), func(t *testing.T) {
			got := pe.Evaluate("ro", action)
			if got != DecisionDeny {
				t.Errorf("Evaluate(ro, %s) = %d, want DecisionDeny(%d)", action, got, DecisionDeny)
			}
		})
	}
}

// --- Policy-as-Code テスト ---

var testPolicyJSON = []byte(`{
  "roles": {
    "read_only": {
      "allowed_actions": ["SELECT"],
      "denied_actions": ["INSERT", "UPDATE", "DELETE", "DDL"],
      "auto_approve_threshold": 0
    },
    "junior_dev": {
      "allowed_actions": ["SELECT", "INSERT"],
      "require_approval_actions": ["UPDATE", "DELETE", "DDL"],
      "auto_approve_threshold": 10,
      "max_jit_ttl_seconds": 3600
    },
    "senior_dev": {
      "allowed_actions": ["SELECT", "INSERT", "UPDATE", "DELETE"],
      "require_approval_actions": ["DDL"],
      "auto_approve_threshold": 50,
      "max_jit_ttl_seconds": 28800
    },
    "admin": {
      "allowed_actions": ["SELECT", "INSERT", "UPDATE", "DELETE", "DDL"],
      "auto_approve_threshold": 100,
      "max_jit_ttl_seconds": 28800
    }
  },
  "users": {
    "readonly_user": "read_only",
    "dev1": "junior_dev",
    "lead_dev": "senior_dev",
    "dba": "admin"
  },
  "default_role": "junior_dev",
  "rules": [
    {
      "description": "Block DDL on production tables",
      "match": {"action": "DDL", "query_contains": ["users", "orders", "payments"]},
      "decision": "deny"
    },
    {
      "description": "Require approval for bulk deletes",
      "match": {"action": "DELETE", "query_not_contains": ["WHERE"]},
      "decision": "require_human"
    }
  ]
}`)

func TestLoadPolicyFromJSON_Valid(t *testing.T) {
	pe := NewPolicyEngine()
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// ユーザーロールが正しく設定されること
	if got := pe.GetRole("readonly_user"); got != RoleReadOnly {
		t.Errorf("GetRole(readonly_user) = %q, want %q", got, RoleReadOnly)
	}
	if got := pe.GetRole("dev1"); got != RoleJuniorDev {
		t.Errorf("GetRole(dev1) = %q, want %q", got, RoleJuniorDev)
	}
	if got := pe.GetRole("lead_dev"); got != RoleSeniorDev {
		t.Errorf("GetRole(lead_dev) = %q, want %q", got, RoleSeniorDev)
	}
	if got := pe.GetRole("dba"); got != RoleAdmin {
		t.Errorf("GetRole(dba) = %q, want %q", got, RoleAdmin)
	}

	// デフォルトロール
	if got := pe.GetRole("unknown"); got != RoleJuniorDev {
		t.Errorf("GetRole(unknown) = %q, want %q", got, RoleJuniorDev)
	}

	// AutoApproveThresholdがJSONから設定されること
	if got := pe.AutoApproveThreshold("dba"); got != 100 {
		t.Errorf("AutoApproveThreshold(dba) = %d, want 100", got)
	}
	if got := pe.AutoApproveThreshold("dev1"); got != 10 {
		t.Errorf("AutoApproveThreshold(dev1) = %d, want 10", got)
	}
}

func TestLoadPolicyFromJSON_InvalidJSON(t *testing.T) {
	pe := NewPolicyEngine()
	err := pe.LoadPolicyFromJSON([]byte(`{invalid json`))
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

func TestLoadPolicyFromJSON_EmptyPolicy(t *testing.T) {
	pe := NewPolicyEngine()
	err := pe.LoadPolicyFromJSON([]byte(`{}`))
	if err != nil {
		t.Fatalf("LoadPolicyFromJSON with empty policy failed: %v", err)
	}
	// デフォルトロールは変わらない
	if got := pe.GetRole("anyone"); got != RoleJuniorDev {
		t.Errorf("GetRole after empty policy = %q, want %q", got, RoleJuniorDev)
	}
}

func TestEvaluateWithQuery_RuleMatchDeny(t *testing.T) {
	pe := NewPolicyEngine()
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// DDL on "users" table -> deny by custom rule
	got := pe.EvaluateWithQuery("dba", ActionDDL, "DROP TABLE users")
	if got != DecisionDeny {
		t.Errorf("EvaluateWithQuery(dba, DDL, 'DROP TABLE users') = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}

	// DDL on "orders" table -> deny by custom rule
	got = pe.EvaluateWithQuery("dba", ActionDDL, "ALTER TABLE orders ADD COLUMN x INT")
	if got != DecisionDeny {
		t.Errorf("EvaluateWithQuery(dba, DDL, 'ALTER TABLE orders...') = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}
}

func TestEvaluateWithQuery_RuleMatchRequireHuman(t *testing.T) {
	pe := NewPolicyEngine()
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// DELETE without WHERE -> require_human by custom rule
	got := pe.EvaluateWithQuery("dba", ActionDelete, "DELETE FROM logs")
	if got != DecisionRequireHuman {
		t.Errorf("EvaluateWithQuery(dba, DELETE, 'DELETE FROM logs') = %d, want DecisionRequireHuman(%d)", got, DecisionRequireHuman)
	}
}

func TestEvaluateWithQuery_RuleNoMatch_FallbackToRoleConfig(t *testing.T) {
	pe := NewPolicyEngine()
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// DDL on non-production table by admin -> no rule match -> roleConfig allows DDL
	got := pe.EvaluateWithQuery("dba", ActionDDL, "DROP TABLE temp_table")
	if got != DecisionAutoApprove {
		t.Errorf("EvaluateWithQuery(dba, DDL, 'DROP TABLE temp_table') = %d, want DecisionAutoApprove(%d)", got, DecisionAutoApprove)
	}

	// DELETE with WHERE by admin -> no rule match -> roleConfig allows DELETE
	got = pe.EvaluateWithQuery("dba", ActionDelete, "DELETE FROM logs WHERE id=1")
	if got != DecisionAutoApprove {
		t.Errorf("EvaluateWithQuery(dba, DELETE, 'DELETE FROM logs WHERE id=1') = %d, want DecisionAutoApprove(%d)", got, DecisionAutoApprove)
	}

	// junior_dev SELECT -> AutoApprove from roleConfig
	got = pe.EvaluateWithQuery("dev1", ActionSelect, "SELECT * FROM logs")
	if got != DecisionAutoApprove {
		t.Errorf("EvaluateWithQuery(dev1, SELECT, ...) = %d, want DecisionAutoApprove(%d)", got, DecisionAutoApprove)
	}

	// junior_dev UPDATE -> RequireApproval from roleConfig
	got = pe.EvaluateWithQuery("dev1", ActionUpdate, "UPDATE logs SET x=1 WHERE id=1")
	if got != DecisionRequireHuman {
		t.Errorf("EvaluateWithQuery(dev1, UPDATE, ...) = %d, want DecisionRequireHuman(%d)", got, DecisionRequireHuman)
	}

	// read_only INSERT -> denied from roleConfig
	got = pe.EvaluateWithQuery("readonly_user", ActionInsert, "INSERT INTO logs VALUES (1)")
	if got != DecisionDeny {
		t.Errorf("EvaluateWithQuery(readonly_user, INSERT, ...) = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}
}

func TestEvaluateWithQuery_BackwardCompatible(t *testing.T) {
	// roleConfigsなしの場合、従来ロジックにフォールバック
	pe := NewPolicyEngine()
	pe.SetUserRole("reader", RoleReadOnly)

	got := pe.EvaluateWithQuery("reader", ActionSelect, "SELECT 1")
	if got != DecisionAutoApprove {
		t.Errorf("backward compat: EvaluateWithQuery(reader, SELECT) = %d, want DecisionAutoApprove", got)
	}

	got = pe.EvaluateWithQuery("reader", ActionInsert, "INSERT INTO t VALUES (1)")
	if got != DecisionDeny {
		t.Errorf("backward compat: EvaluateWithQuery(reader, INSERT) = %d, want DecisionDeny", got)
	}
}

func TestHotReload_PolicyUpdate(t *testing.T) {
	pe := NewPolicyEngine()

	// 初期ポリシーをロード
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("first LoadPolicyFromJSON failed: %v", err)
	}

	// dbaはadminロール
	if got := pe.GetRole("dba"); got != RoleAdmin {
		t.Errorf("before reload: GetRole(dba) = %q, want admin", got)
	}

	// ポリシーを更新: dbaをread_onlyに変更
	updatedPolicy := []byte(`{
		"users": {"dba": "read_only"},
		"default_role": "read_only"
	}`)
	if err := pe.LoadPolicyFromJSON(updatedPolicy); err != nil {
		t.Fatalf("second LoadPolicyFromJSON failed: %v", err)
	}

	// dbaがread_onlyに変わったこと
	if got := pe.GetRole("dba"); got != RoleReadOnly {
		t.Errorf("after reload: GetRole(dba) = %q, want read_only", got)
	}

	// デフォルトロールも変わったこと
	if got := pe.GetRole("new_unknown"); got != RoleReadOnly {
		t.Errorf("after reload: GetRole(new_unknown) = %q, want read_only", got)
	}
}

func TestPolicyEngine_ConcurrentAccess(t *testing.T) {
	pe := NewPolicyEngine()
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			pe.EvaluateWithQuery("dev1", ActionSelect, "SELECT 1")
		}()
		go func() {
			defer wg.Done()
			_ = pe.LoadPolicyFromJSON(testPolicyJSON)
		}()
	}
	wg.Wait()
}

func TestGetPolicyConfig(t *testing.T) {
	pe := NewPolicyEngine()
	if err := pe.LoadPolicyFromJSON(testPolicyJSON); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	config := pe.GetPolicyConfig()
	if config.DefaultRole != "junior_dev" {
		t.Errorf("DefaultRole = %q, want junior_dev", config.DefaultRole)
	}
	if len(config.Users) == 0 {
		t.Error("expected non-empty Users map")
	}
	if len(config.Rules) != 2 {
		t.Errorf("expected 2 rules, got %d", len(config.Rules))
	}
}

// FIX-1 regression tests: validatePolicyConfig prevents half-applied policies
// when users / default_role / rules.match.roles reference unknown role names.

func TestLoadPolicyFromJSON_RejectsUserAssignedToUnknownRole(t *testing.T) {
	pe := NewPolicyEngine()
	bad := []byte(`{
		"default_role":"junior_dev",
		"users":{"alice":"nonexistent_role"},
		"roles":{},
		"rules":[]
	}`)
	if err := pe.LoadPolicyFromJSON(bad); err == nil {
		t.Fatal("expected error for unknown role assignment, got nil")
	}
	// State should not be changed: alice should NOT have been registered.
	if got := pe.GetRole("alice"); got != RoleJuniorDev {
		t.Errorf("expected alice to still resolve to default junior_dev, got %q", got)
	}
}

func TestLoadPolicyFromJSON_RejectsUnknownDefaultRole(t *testing.T) {
	pe := NewPolicyEngine()
	bad := []byte(`{
		"default_role":"made_up_role",
		"users":{},
		"roles":{},
		"rules":[]
	}`)
	if err := pe.LoadPolicyFromJSON(bad); err == nil {
		t.Fatal("expected error for unknown default_role")
	}
	cfg := pe.GetPolicyConfig()
	if cfg.DefaultRole != string(RoleJuniorDev) {
		t.Errorf("default role mutated despite validation failure: %q", cfg.DefaultRole)
	}
}

func TestLoadPolicyFromJSON_AcceptsUserAssignedToCustomRole(t *testing.T) {
	pe := NewPolicyEngine()
	good := []byte(`{
		"default_role":"junior_dev",
		"users":{"bob":"data_scientist"},
		"roles":{"data_scientist":{"allowed_actions":["SELECT"],"auto_approve_threshold":30}},
		"rules":[]
	}`)
	if err := pe.LoadPolicyFromJSON(good); err != nil {
		t.Fatalf("expected success for custom role defined in roles map, got: %v", err)
	}
	if got := pe.GetRole("bob"); string(got) != "data_scientist" {
		t.Errorf("bob role = %q, want data_scientist", got)
	}
}

func TestLoadPolicyFromJSON_AcceptsBuiltInRoles(t *testing.T) {
	pe := NewPolicyEngine()
	good := []byte(`{
		"default_role":"senior_dev",
		"users":{"carol":"admin","dave":"read_only"},
		"roles":{},
		"rules":[]
	}`)
	if err := pe.LoadPolicyFromJSON(good); err != nil {
		t.Fatalf("built-in roles should be accepted without explicit roles map, got: %v", err)
	}
}

func TestLoadPolicyFromJSON_RejectsRuleReferencingUnknownRole(t *testing.T) {
	pe := NewPolicyEngine()
	bad := []byte(`{
		"default_role":"junior_dev",
		"users":{},
		"roles":{},
		"rules":[{"description":"x","match":{"action":"DELETE","roles":["ghost_role"]},"decision":"deny"}]
	}`)
	if err := pe.LoadPolicyFromJSON(bad); err == nil {
		t.Fatal("expected error for rule referencing unknown role")
	}
}

func TestLoadPolicyFromJSON_AggregatesAllErrors(t *testing.T) {
	pe := NewPolicyEngine()
	bad := []byte(`{
		"default_role":"missing_default",
		"users":{"u1":"missing_a","u2":"missing_b"},
		"roles":{},
		"rules":[{"description":"r","match":{"roles":["missing_c"]},"decision":"deny"}]
	}`)
	err := pe.LoadPolicyFromJSON(bad)
	if err == nil {
		t.Fatal("expected aggregated validation error")
	}
	msg := err.Error()
	for _, frag := range []string{"missing_default", "missing_a", "missing_b", "missing_c"} {
		if !contains(msg, frag) {
			t.Errorf("expected error message to mention %q; got: %s", frag, msg)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}

// --- MED-2: query_not_contains セマンティクス回帰テスト ---
//
// 直感的セマンティクス: 列挙のいずれか 1 つでもクエリに含まれていれば
// not_contains 条件は不成立 → ルールはマッチしない。どれも含まれないとき
// だけマッチ (= deny 等が発火)。

// TestQueryNotContains_DeleteWithoutWhere_Denied は MED-2 の中核ケース:
// query_not_contains:["WHERE"] の deny ルールが、WHERE 無しの DELETE を
// 確実に拒否すること (防御ルールがサイレント無効化されない)。
func TestQueryNotContains_DeleteWithoutWhere_Denied(t *testing.T) {
	pe := NewPolicyEngine()
	policy := []byte(`{
	  "rules": [
	    {
	      "description": "Deny DELETE without WHERE",
	      "match": {"action": "DELETE", "query_not_contains": ["WHERE"]},
	      "decision": "deny"
	    }
	  ]
	}`)
	if err := pe.LoadPolicyFromJSON(policy); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// WHERE 無し DELETE → deny。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "DELETE FROM t"); got != DecisionDeny {
		t.Errorf("DELETE FROM t (no WHERE) = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}
	// 小文字 where も大小無視でガードされること。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "delete from t"); got != DecisionDeny {
		t.Errorf("delete from t (no where) = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}

	// WHERE 付き DELETE → ルール非マッチ → roleConfig/default にフォールバック
	// (junior_dev default では DELETE は require_human)。少なくとも deny ではない。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "DELETE FROM t WHERE id=1"); got == DecisionDeny {
		t.Errorf("DELETE ... WHERE id=1 = DecisionDeny, want NOT deny (rule must not match when WHERE present)")
	}
	// 小文字 where 付きも非マッチ。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "delete from t where id=1"); got == DecisionDeny {
		t.Errorf("delete ... where id=1 = DecisionDeny, want NOT deny")
	}
}

// TestQueryNotContains_MultiOrSemantics は複数列挙の OR 免除を検証する:
// ["WHERE","LIMIT"] のとき、WHERE か LIMIT のどちらか一方でも含めば match しない。
// 両方欠けて初めて match (deny)。
func TestQueryNotContains_MultiOrSemantics(t *testing.T) {
	pe := NewPolicyEngine()
	policy := []byte(`{
	  "rules": [
	    {
	      "description": "Deny UPDATE missing both WHERE and LIMIT",
	      "match": {"action": "UPDATE", "query_not_contains": ["WHERE", "LIMIT"]},
	      "decision": "deny"
	    }
	  ]
	}`)
	if err := pe.LoadPolicyFromJSON(policy); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// 両方欠落 → match → deny。
	if got := pe.EvaluateWithQuery("alice", ActionUpdate, "UPDATE t SET x=1"); got != DecisionDeny {
		t.Errorf("UPDATE without WHERE/LIMIT = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}
	// WHERE があれば免除 → 非マッチ → not deny。
	if got := pe.EvaluateWithQuery("alice", ActionUpdate, "UPDATE t SET x=1 WHERE id=2"); got == DecisionDeny {
		t.Errorf("UPDATE ... WHERE = DecisionDeny, want NOT deny (WHERE present exempts)")
	}
	// LIMIT があれば免除 → 非マッチ → not deny。
	if got := pe.EvaluateWithQuery("alice", ActionUpdate, "UPDATE t SET x=1 LIMIT 10"); got == DecisionDeny {
		t.Errorf("UPDATE ... LIMIT = DecisionDeny, want NOT deny (LIMIT present exempts)")
	}
}

// TestQueryNotContains_CombinedWithQueryContains は query_contains と
// query_not_contains を併用したルールが AND で評価されること
// (両条件成立で初めてマッチ) を確認する。
func TestQueryNotContains_CombinedWithQueryContains(t *testing.T) {
	pe := NewPolicyEngine()
	policy := []byte(`{
	  "rules": [
	    {
	      "description": "Deny DELETE on users table without WHERE",
	      "match": {"action": "DELETE", "query_contains": ["users"], "query_not_contains": ["WHERE"]},
	      "decision": "deny"
	    }
	  ]
	}`)
	if err := pe.LoadPolicyFromJSON(policy); err != nil {
		t.Fatalf("LoadPolicyFromJSON failed: %v", err)
	}

	// users かつ WHERE 無し → 両条件成立 → deny。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "DELETE FROM users"); got != DecisionDeny {
		t.Errorf("DELETE FROM users (no WHERE) = %d, want DecisionDeny(%d)", got, DecisionDeny)
	}
	// users だが WHERE あり → not_contains 不成立 → 非マッチ。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "DELETE FROM users WHERE id=1"); got == DecisionDeny {
		t.Errorf("DELETE FROM users WHERE = DecisionDeny, want NOT deny")
	}
	// users を含まない (logs) → query_contains 不成立 → 非マッチ。
	if got := pe.EvaluateWithQuery("alice", ActionDelete, "DELETE FROM logs"); got == DecisionDeny {
		t.Errorf("DELETE FROM logs = DecisionDeny, want NOT deny (query_contains[users] fails)")
	}
}

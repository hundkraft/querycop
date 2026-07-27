//go:build e2e
// +build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/hundkraft/querycop/pkg/sqlparse"
)

// QueryTestCase はテスト用クエリの定義。
type QueryTestCase struct {
	Name           string
	SQL            string
	ExpectedAction string // "select", "insert", "update", "delete", "ddl"
	IsDestructive  bool
	Description    string
}

// PostgreSQLテストクエリ群
var pgQueries = []QueryTestCase{
	// SELECT系 (20)
	{"simple_select", "SELECT 1", "select", false, "basic select"},
	{"select_star", "SELECT * FROM users", "select", false, "select all"},
	{"select_where", "SELECT id, name FROM users WHERE id = 1", "select", false, "select with where"},
	{"select_join", "SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id", "select", false, "inner join"},
	{"select_subquery", "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders)", "select", false, "subquery"},
	{"select_aggregate", "SELECT COUNT(*), AVG(amount) FROM orders GROUP BY status", "select", false, "aggregation"},
	{"select_having", "SELECT status, COUNT(*) FROM orders GROUP BY status HAVING COUNT(*) > 1", "select", false, "having"},
	{"select_limit", "SELECT * FROM users LIMIT 10 OFFSET 5", "select", false, "limit offset"},
	{"select_distinct", "SELECT DISTINCT status FROM orders", "select", false, "distinct"},
	{"select_case", "SELECT CASE WHEN amount > 100 THEN 'high' ELSE 'low' END FROM orders", "select", false, "case"},
	{"select_coalesce", "SELECT COALESCE(name, 'unknown') FROM users", "select", false, "coalesce"},
	{"select_cast", "SELECT CAST(amount AS INTEGER) FROM orders", "select", false, "cast"},
	{"select_like", "SELECT * FROM users WHERE name LIKE '%test%'", "select", false, "like"},
	{"select_in", "SELECT * FROM users WHERE id IN (1, 2, 3)", "select", false, "in clause"},
	{"select_between", "SELECT * FROM orders WHERE amount BETWEEN 100 AND 500", "select", false, "between"},
	{"select_exists", "SELECT * FROM users WHERE EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id)", "select", false, "exists"},
	{"select_union", "SELECT name FROM users UNION SELECT status FROM orders", "select", false, "union"},
	{"select_cte", "WITH active AS (SELECT * FROM users WHERE role = 'admin') SELECT * FROM active", "select", false, "CTE"},
	{"select_window", "SELECT name, ROW_NUMBER() OVER (ORDER BY id) FROM users", "select", false, "window function"},
	{"select_for_update", "SELECT * FROM users WHERE id = 1 FOR UPDATE", "select", false, "for update"},

	// INSERT系 (5)
	{"insert_values", "INSERT INTO users (name, email) VALUES ('test', 'test@test.com')", "insert", false, "basic insert"},
	{"insert_multiple", "INSERT INTO users (name) VALUES ('a'), ('b'), ('c')", "insert", false, "multi-row insert"},
	{"insert_select", "INSERT INTO users (name) SELECT name FROM users WHERE id = 1", "insert", false, "insert select"},
	{"insert_returning", "INSERT INTO users (name) VALUES ('test') RETURNING id", "insert", false, "insert returning"},
	{"insert_on_conflict", "INSERT INTO users (id, name) VALUES (1, 'test') ON CONFLICT (id) DO NOTHING", "insert", false, "upsert"},

	// UPDATE系 (8)
	{"update_where", "UPDATE users SET name = 'new' WHERE id = 1", "update", true, "basic update"},
	{"update_no_where", "UPDATE users SET name = 'danger'", "update", true, "update without where"},
	{"update_multi_col", "UPDATE users SET name = 'new', role = 'admin' WHERE id = 1", "update", true, "multi column update"},
	{"update_subquery", "UPDATE users SET role = 'vip' WHERE id IN (SELECT user_id FROM orders WHERE amount > 1000)", "update", true, "update with subquery"},
	{"update_join", "UPDATE orders SET status = 'shipped' FROM users WHERE orders.user_id = users.id AND users.role = 'admin'", "update", true, "update with join"},
	{"update_case", "UPDATE users SET role = CASE WHEN id = 1 THEN 'admin' ELSE 'user' END", "update", true, "update with case"},
	{"update_returning", "UPDATE users SET name = 'new' WHERE id = 1 RETURNING *", "update", true, "update returning"},
	{"update_set_null", "UPDATE users SET email = NULL WHERE id = 1", "update", true, "set null"},

	// DELETE系 (5)
	{"delete_where", "DELETE FROM users WHERE id = 1", "delete", true, "basic delete"},
	{"delete_no_where", "DELETE FROM users", "delete", true, "delete all"},
	{"delete_subquery", "DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE role = 'test')", "delete", true, "delete with subquery"},
	{"delete_returning", "DELETE FROM users WHERE id = 1 RETURNING *", "delete", true, "delete returning"},
	{"delete_using", "DELETE FROM orders USING users WHERE orders.user_id = users.id AND users.role = 'test'", "delete", true, "delete using"},

	// DDL系 (10)
	{"create_table", "CREATE TABLE test_table (id SERIAL PRIMARY KEY, name TEXT)", "ddl", false, "create table"},
	{"drop_table", "DROP TABLE IF EXISTS test_table", "ddl", true, "drop table"},
	{"alter_add_col", "ALTER TABLE users ADD COLUMN age INTEGER", "ddl", true, "alter add column"},
	{"alter_drop_col", "ALTER TABLE users DROP COLUMN IF EXISTS age", "ddl", true, "alter drop column"},
	{"alter_rename", "ALTER TABLE users RENAME COLUMN name TO full_name", "ddl", true, "alter rename"},
	{"create_index", "CREATE INDEX idx_users_name ON users(name)", "ddl", false, "create index"},
	{"drop_index", "DROP INDEX IF EXISTS idx_users_name", "ddl", true, "drop index"},
	{"truncate", "TRUNCATE TABLE orders", "ddl", true, "truncate"},
	{"create_view", "CREATE VIEW active_users AS SELECT * FROM users WHERE role != 'disabled'", "ddl", false, "create view"},
	{"drop_view", "DROP VIEW IF EXISTS active_users", "ddl", true, "drop view"},

	// トランザクション系 (4)
	{"begin", "BEGIN", "select", false, "begin transaction"},
	{"commit", "COMMIT", "select", false, "commit"},
	{"rollback", "ROLLBACK", "select", false, "rollback"},
	{"savepoint", "SAVEPOINT sp1", "select", false, "savepoint"},
}

// classifyTestAction は production の classifier (sqlparse.ClassifyAction —
// interceptor.go の classifyAction が委譲している実体) をそのまま呼び、
// matrix の期待値が使う小文字ラベルに変換して返す。
//
// 以前はここに「同等のロジック」の手書きコピーがあったが、production 側が
// sqlparse へ移って単語境界判定 / CREATE の DDL 扱い / "FOR UPDATE" の
// SELECT 扱いを獲得した一方でコピーは更新されず、matrix が 4 ケースで
// false-fail する状態になっていた (v0.1.0 pre-release sweep で検出)。
// 複製をやめて本物を呼ぶことで、二度と drift しない。
func classifyTestAction(data []byte) string {
	return strings.ToLower(string(sqlparse.ClassifyAction(data)))
}

// TestQueryClassification はクエリ分類ロジックの網羅的テスト。
func TestQueryClassification(t *testing.T) {
	for _, tc := range pgQueries {
		t.Run(tc.Name, func(t *testing.T) {
			action := classifyTestAction([]byte(tc.SQL))
			if action != tc.ExpectedAction {
				t.Errorf("query %q: expected action %q, got %q", tc.SQL, tc.ExpectedAction, action)
			}
		})
	}
}

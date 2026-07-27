package proxy

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/auth"
)

// classifyTestCase はクエリ分類テスト用のケース定義。
type classifyTestCase struct {
	Name           string
	SQL            string
	ExpectedAction auth.Action
	IsDestructive  bool
}

// 100+クエリの分類テストマトリクス
var classifyMatrix = []classifyTestCase{
	// === SELECT系 (30) ===
	{"simple_select", "SELECT 1", auth.ActionSelect, false},
	{"select_star", "SELECT * FROM users", auth.ActionSelect, false},
	{"select_where", "SELECT id, name FROM users WHERE id = 1", auth.ActionSelect, false},
	{"select_join", "SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id", auth.ActionSelect, false},
	{"select_left_join", "SELECT * FROM users LEFT JOIN orders ON users.id = orders.user_id", auth.ActionSelect, false},
	{"select_right_join", "SELECT * FROM users RIGHT JOIN orders ON users.id = orders.user_id", auth.ActionSelect, false},
	{"select_full_join", "SELECT * FROM users FULL OUTER JOIN orders ON users.id = orders.user_id", auth.ActionSelect, false},
	{"select_cross_join", "SELECT * FROM users CROSS JOIN orders", auth.ActionSelect, false},
	{"select_subquery", "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders)", auth.ActionSelect, false},
	{"select_aggregate_count", "SELECT COUNT(*) FROM orders", auth.ActionSelect, false},
	{"select_aggregate_mixed", "SELECT COUNT(*), AVG(amount), SUM(amount) FROM orders GROUP BY status", auth.ActionSelect, false},
	{"select_having", "SELECT status, COUNT(*) FROM orders GROUP BY status HAVING COUNT(*) > 1", auth.ActionSelect, false},
	{"select_limit", "SELECT * FROM users LIMIT 10 OFFSET 5", auth.ActionSelect, false},
	{"select_distinct", "SELECT DISTINCT status FROM orders", auth.ActionSelect, false},
	{"select_case", "SELECT CASE WHEN amount > 100 THEN 'high' ELSE 'low' END FROM orders", auth.ActionSelect, false},
	{"select_coalesce", "SELECT COALESCE(name, 'unknown') FROM users", auth.ActionSelect, false},
	{"select_cast", "SELECT CAST(amount AS INTEGER) FROM orders", auth.ActionSelect, false},
	{"select_like", "SELECT * FROM users WHERE name LIKE '%test%'", auth.ActionSelect, false},
	{"select_ilike", "SELECT * FROM users WHERE name ILIKE '%test%'", auth.ActionSelect, false},
	{"select_in", "SELECT * FROM users WHERE id IN (1, 2, 3)", auth.ActionSelect, false},
	{"select_between", "SELECT * FROM orders WHERE amount BETWEEN 100 AND 500", auth.ActionSelect, false},
	{"select_exists", "SELECT * FROM users WHERE EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id)", auth.ActionSelect, false},
	{"select_union", "SELECT name FROM users UNION SELECT status FROM orders", auth.ActionSelect, false},
	{"select_union_all", "SELECT name FROM users UNION ALL SELECT status FROM orders", auth.ActionSelect, false},
	{"select_intersect", "SELECT name FROM users INTERSECT SELECT status FROM orders", auth.ActionSelect, false},
	{"select_except", "SELECT name FROM users EXCEPT SELECT status FROM orders", auth.ActionSelect, false},
	{"select_cte", "WITH active AS (SELECT * FROM users WHERE role = 'admin') SELECT * FROM active", auth.ActionSelect, false},
	{"select_recursive_cte", "WITH RECURSIVE t(n) AS (VALUES (1) UNION ALL SELECT n+1 FROM t WHERE n < 10) SELECT n FROM t", auth.ActionSelect, false},
	{"select_window", "SELECT name, ROW_NUMBER() OVER (ORDER BY id) FROM users", auth.ActionSelect, false},
	{"select_for_update", "SELECT * FROM users WHERE id = 1 FOR UPDATE", auth.ActionSelect, false},

	// === INSERT系 (15) ===
	{"insert_values", "INSERT INTO users (name, email) VALUES ('test', 'test@test.com')", auth.ActionInsert, false},
	{"insert_multiple", "INSERT INTO users (name) VALUES ('a'), ('b'), ('c')", auth.ActionInsert, false},
	{"insert_select", "INSERT INTO users (name) SELECT name FROM users WHERE id = 1", auth.ActionInsert, false},
	{"insert_returning", "INSERT INTO users (name) VALUES ('test') RETURNING id", auth.ActionInsert, false},
	{"insert_on_conflict_nothing", "INSERT INTO users (id, name) VALUES (1, 'test') ON CONFLICT (id) DO NOTHING", auth.ActionInsert, false},
	{"insert_on_conflict_update", "INSERT INTO users (id, name) VALUES (1, 'test') ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name", auth.ActionInsert, false},
	{"insert_default", "INSERT INTO users DEFAULT VALUES", auth.ActionInsert, false},
	{"insert_with_cte", "WITH new_data AS (SELECT 'test' AS name) INSERT INTO users (name) SELECT name FROM new_data", auth.ActionInsert, false},
	{"insert_json", "INSERT INTO events (data) VALUES ('{\"key\": \"value\"}')", auth.ActionInsert, false},
	{"insert_null", "INSERT INTO users (name, email) VALUES ('test', NULL)", auth.ActionInsert, false},
	{"insert_cast", "INSERT INTO users (name) VALUES (CAST('test' AS TEXT))", auth.ActionInsert, false},
	{"insert_now", "INSERT INTO logs (created_at) VALUES (NOW())", auth.ActionInsert, false},
	{"insert_multiline", "INSERT INTO users\n(name, email)\nVALUES\n('test', 'test@test.com')", auth.ActionInsert, false},
	{"insert_lowercase", "insert into users (name) values ('test')", auth.ActionInsert, false},
	{"insert_mixed_case", "Insert Into users (name) Values ('test')", auth.ActionInsert, false},

	// === UPDATE系 (20) ===
	{"update_where", "UPDATE users SET name = 'new' WHERE id = 1", auth.ActionUpdate, true},
	{"update_no_where", "UPDATE users SET name = 'danger'", auth.ActionUpdate, true},
	{"update_multi_col", "UPDATE users SET name = 'new', role = 'admin' WHERE id = 1", auth.ActionUpdate, true},
	{"update_subquery", "UPDATE users SET role = 'vip' WHERE id IN (SELECT user_id FROM orders WHERE amount > 1000)", auth.ActionUpdate, true},
	{"update_join_pg", "UPDATE orders SET status = 'shipped' FROM users WHERE orders.user_id = users.id AND users.role = 'admin'", auth.ActionUpdate, true},
	{"update_case", "UPDATE users SET role = CASE WHEN id = 1 THEN 'admin' ELSE 'user' END", auth.ActionUpdate, true},
	{"update_returning", "UPDATE users SET name = 'new' WHERE id = 1 RETURNING *", auth.ActionUpdate, true},
	{"update_set_null", "UPDATE users SET email = NULL WHERE id = 1", auth.ActionUpdate, true},
	{"update_increment", "UPDATE counters SET count = count + 1 WHERE id = 1", auth.ActionUpdate, true},
	{"update_concat", "UPDATE users SET name = name || '_suffix' WHERE id = 1", auth.ActionUpdate, true},
	{"update_now", "UPDATE users SET updated_at = NOW() WHERE id = 1", auth.ActionUpdate, true},
	{"update_coalesce", "UPDATE users SET name = COALESCE(name, 'default') WHERE id = 1", auth.ActionUpdate, true},
	{"update_lower", "UPDATE users SET email = LOWER(email) WHERE id = 1", auth.ActionUpdate, true},
	{"update_trim", "UPDATE users SET name = TRIM(name) WHERE id > 0", auth.ActionUpdate, true},
	{"update_cast", "UPDATE orders SET amount = CAST('100' AS INTEGER) WHERE id = 1", auth.ActionUpdate, true},
	{"update_boolean", "UPDATE users SET active = TRUE WHERE id = 1", auth.ActionUpdate, true},
	{"update_json", "UPDATE events SET data = '{\"key\": \"new_value\"}' WHERE id = 1", auth.ActionUpdate, true},
	{"update_multiline", "UPDATE users\nSET name = 'new'\nWHERE id = 1", auth.ActionUpdate, true},
	{"update_lowercase", "update users set name = 'new' where id = 1", auth.ActionUpdate, true},
	{"update_mixed_case", "Update Users Set name = 'new' Where id = 1", auth.ActionUpdate, true},

	// === DELETE系 (15) ===
	{"delete_where", "DELETE FROM users WHERE id = 1", auth.ActionDelete, true},
	{"delete_no_where", "DELETE FROM users", auth.ActionDelete, true},
	{"delete_subquery", "DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE role = 'test')", auth.ActionDelete, true},
	{"delete_returning", "DELETE FROM users WHERE id = 1 RETURNING *", auth.ActionDelete, true},
	{"delete_using", "DELETE FROM orders USING users WHERE orders.user_id = users.id AND users.role = 'test'", auth.ActionDelete, true},
	{"delete_exists", "DELETE FROM users WHERE EXISTS (SELECT 1 FROM banned WHERE banned.email = users.email)", auth.ActionDelete, true},
	{"delete_and", "DELETE FROM logs WHERE created_at < '2020-01-01' AND level = 'debug'", auth.ActionDelete, true},
	{"delete_or", "DELETE FROM logs WHERE level = 'debug' OR level = 'trace'", auth.ActionDelete, true},
	{"delete_in", "DELETE FROM users WHERE id IN (1, 2, 3)", auth.ActionDelete, true},
	{"delete_between", "DELETE FROM logs WHERE created_at BETWEEN '2020-01-01' AND '2020-12-31'", auth.ActionDelete, true},
	{"delete_like", "DELETE FROM users WHERE name LIKE 'test_%'", auth.ActionDelete, true},
	{"delete_is_null", "DELETE FROM users WHERE email IS NULL", auth.ActionDelete, true},
	{"delete_limit", "DELETE FROM logs WHERE id > 1000 LIMIT 100", auth.ActionDelete, true},
	{"delete_lowercase", "delete from users where id = 1", auth.ActionDelete, true},
	{"delete_mixed_case", "Delete From users Where id = 1", auth.ActionDelete, true},

	// === DDL系 (25) ===
	{"create_table", "CREATE TABLE test_table (id SERIAL PRIMARY KEY, name TEXT)", auth.ActionDDL, false},
	{"create_table_if_not_exists", "CREATE TABLE IF NOT EXISTS test_table (id SERIAL PRIMARY KEY)", auth.ActionDDL, false},
	{"create_temp_table", "CREATE TEMPORARY TABLE tmp_data (id INT, val TEXT)", auth.ActionDDL, false},
	{"drop_table", "DROP TABLE IF EXISTS test_table", auth.ActionDDL, true},
	{"drop_table_cascade", "DROP TABLE users CASCADE", auth.ActionDDL, true},
	{"alter_add_col", "ALTER TABLE users ADD COLUMN age INTEGER", auth.ActionDDL, true},
	{"alter_drop_col", "ALTER TABLE users DROP COLUMN IF EXISTS age", auth.ActionDDL, true},
	{"alter_rename_col", "ALTER TABLE users RENAME COLUMN name TO full_name", auth.ActionDDL, true},
	{"alter_type", "ALTER TABLE users ALTER COLUMN age TYPE BIGINT", auth.ActionDDL, true},
	{"alter_set_default", "ALTER TABLE users ALTER COLUMN role SET DEFAULT 'user'", auth.ActionDDL, true},
	{"alter_not_null", "ALTER TABLE users ALTER COLUMN email SET NOT NULL", auth.ActionDDL, true},
	{"alter_add_constraint", "ALTER TABLE users ADD CONSTRAINT uk_email UNIQUE (email)", auth.ActionDDL, true},
	{"alter_drop_constraint", "ALTER TABLE users DROP CONSTRAINT IF EXISTS uk_email", auth.ActionDDL, true},
	{"create_index", "CREATE INDEX idx_users_name ON users(name)", auth.ActionDDL, false},
	{"create_unique_index", "CREATE UNIQUE INDEX idx_users_email ON users(email)", auth.ActionDDL, false},
	{"create_partial_index", "CREATE INDEX idx_active ON users(id) WHERE active = TRUE", auth.ActionDDL, false},
	{"drop_index", "DROP INDEX IF EXISTS idx_users_name", auth.ActionDDL, true},
	{"truncate", "TRUNCATE TABLE orders", auth.ActionDDL, true},
	{"truncate_cascade", "TRUNCATE TABLE orders CASCADE", auth.ActionDDL, true},
	{"truncate_restart", "TRUNCATE TABLE orders RESTART IDENTITY", auth.ActionDDL, true},
	{"create_view", "CREATE VIEW active_users AS SELECT * FROM users WHERE role != 'disabled'", auth.ActionDDL, false},
	{"drop_view", "DROP VIEW IF EXISTS active_users", auth.ActionDDL, true},
	{"create_sequence", "CREATE SEQUENCE user_id_seq START 1", auth.ActionDDL, false},
	{"drop_sequence", "DROP SEQUENCE IF EXISTS user_id_seq", auth.ActionDDL, true},
	{"alter_rename_table", "ALTER TABLE users RENAME TO accounts", auth.ActionDDL, true},

	// === トランザクション系 (5) ===
	{"begin", "BEGIN", auth.ActionSelect, false},
	{"commit", "COMMIT", auth.ActionSelect, false},
	{"rollback", "ROLLBACK", auth.ActionSelect, false},
	{"savepoint", "SAVEPOINT sp1", auth.ActionSelect, false},
	{"release_savepoint", "RELEASE SAVEPOINT sp1", auth.ActionSelect, false},

	// === その他 (5) ===
	{"explain", "EXPLAIN SELECT * FROM users", auth.ActionSelect, false},
	{"explain_analyze", "EXPLAIN ANALYZE SELECT * FROM users", auth.ActionSelect, false},
	{"show", "SHOW search_path", auth.ActionSelect, false},
	{"set", "SET search_path TO public", auth.ActionSelect, false},
	{"vacuum", "VACUUM users", auth.ActionDDL, false},

	// === 特権/破壊系: SEC 監査 R2 で塞いだ過小分類 ===
	// 旧実装ではこれらが denylist に無く fail-OPEN で ActionSelect に落ち、
	// read_only/junior でも auto-approve され AI 安全弁にも到達せず素通りしていた。
	{"copy_from_program", "COPY t FROM PROGRAM 'sh -c id'", auth.ActionDDL, true},
	{"copy_to_program", "COPY t TO PROGRAM 'curl http://x'", auth.ActionDDL, true},
	{"copy_select_to_file", "COPY (SELECT * FROM secrets) TO '/tmp/x.csv'", auth.ActionDDL, true},
	{"grant_privileges", "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO bob", auth.ActionDDL, true},
	{"grant_role", "GRANT admin TO attacker", auth.ActionDDL, true},
	{"revoke", "REVOKE CONNECT ON DATABASE app FROM PUBLIC", auth.ActionDDL, true},
	{"reassign_owned", "REASSIGN OWNED BY a TO b", auth.ActionDDL, true},
	{"call_proc", "CALL wipe_everything()", auth.ActionDDL, true},
	{"do_block_no_keyword", "DO $$ BEGIN PERFORM dblink_exec('x'); END $$", auth.ActionDDL, true},
	{"execute_prepared", "EXECUTE stmt_name", auth.ActionDDL, true},
	{"lock_table", "LOCK TABLE users IN ACCESS EXCLUSIVE MODE", auth.ActionDDL, true},
	{"reindex", "REINDEX TABLE users", auth.ActionDDL, true},
	{"refresh_matview", "REFRESH MATERIALIZED VIEW mv", auth.ActionDDL, true},
	{"set_role", "SET ROLE postgres", auth.ActionDDL, true},
	{"set_session_authorization", "SET SESSION AUTHORIZATION postgres", auth.ActionDDL, true},
	{"select_into_table", "SELECT * INTO new_table FROM users", auth.ActionDDL, true},
	{"load_data_infile", "LOAD DATA INFILE '/etc/passwd' INTO TABLE t", auth.ActionDDL, true},
	{"merge_into", "MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE SET x=1", auth.ActionDDL, true},
	// 良性ケースは SELECT のまま (over-classify 回帰防止)
	{"set_timezone_benign", "SET TIME ZONE 'UTC'", auth.ActionSelect, false},
	{"set_names_benign", "SET NAMES utf8", auth.ActionSelect, false},
	{"set_session_timeout_benign", "SET SESSION statement_timeout = '5s'", auth.ActionSelect, false},
}

func TestClassifyAction_Matrix(t *testing.T) {
	for _, tc := range classifyMatrix {
		t.Run(tc.Name, func(t *testing.T) {
			got := classifyAction([]byte(tc.SQL))
			if got != tc.ExpectedAction {
				t.Errorf("classifyAction(%q) = %q, want %q", tc.SQL, got, tc.ExpectedAction)
			}
		})
	}
}

func TestClassifyAction_Matrix_Count(t *testing.T) {
	if len(classifyMatrix) < 100 {
		t.Errorf("expected 100+ test cases, got %d", len(classifyMatrix))
	}
}

// F-43: extractSQL がPG SimpleQueryヘッダを正しく除去することを検証
func TestExtractSQL_SimpleQuery(t *testing.T) {
	// PG SimpleQuery: 'Q' + 4バイト長さ + SQL + NUL
	sql := "DELETE FROM users WHERE id = 1"
	msgLen := len(sql) + 4 + 1 // 4バイト長さフィールド + SQL + NUL
	data := make([]byte, 1+4+len(sql)+1)
	data[0] = 'Q'
	data[1] = byte(msgLen >> 24)
	data[2] = byte(msgLen >> 16)
	data[3] = byte(msgLen >> 8)
	data[4] = byte(msgLen)
	copy(data[5:], sql)
	data[len(data)-1] = 0 // NUL terminator

	extracted := extractSQL(data)
	if string(extracted) != sql {
		t.Errorf("extractSQL() = %q, want %q", string(extracted), sql)
	}

	// classifyAction もPGヘッダ付きで正しく判定できること
	action := classifyAction(data)
	if action != auth.ActionDelete {
		t.Errorf("classifyAction(PG SimpleQuery) = %q, want %q", action, auth.ActionDelete)
	}
}

func TestExtractSQL_NonSimpleQuery(t *testing.T) {
	// SimpleQueryでないデータはそのまま返される
	data := []byte("DELETE FROM users")
	extracted := extractSQL(data)
	if string(extracted) != "DELETE FROM users" {
		t.Errorf("extractSQL() = %q, want %q", string(extracted), "DELETE FROM users")
	}
}

func TestExtractSQL_ShortData(t *testing.T) {
	data := []byte("Q")
	extracted := extractSQL(data)
	if string(extracted) != "Q" {
		t.Errorf("extractSQL() on short data should return as-is")
	}
}

// F-42: stacked queries のテスト
func TestClassifyAction_StackedQueries(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		want auth.Action
	}{
		{"select_then_drop", "SELECT 1; DROP TABLE users", auth.ActionDDL},
		{"insert_then_delete", "INSERT INTO log VALUES(1); DELETE FROM users", auth.ActionDelete},
		{"select_then_update", "SELECT 1; UPDATE users SET x=1", auth.ActionUpdate},
		{"select_only", "SELECT 1; SELECT 2", auth.ActionSelect},
		{"delete_then_select", "DELETE FROM old; SELECT 1", auth.ActionDelete},
		{"single_statement", "DELETE FROM users WHERE id=1", auth.ActionDelete},
		{"semicolon_in_quote", "SELECT 'foo;bar'", auth.ActionSelect},
		{"escaped_quote", "SELECT 'it''s; fine'", auth.ActionSelect},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyAction([]byte(tt.sql))
			if got != tt.want {
				t.Errorf("classifyAction(%q) = %q, want %q", tt.sql, got, tt.want)
			}
		})
	}
}

// F-42: splitStatements のテスト
func TestSplitStatements(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		want int
	}{
		{"single", "SELECT 1", 1},
		{"two", "SELECT 1; SELECT 2", 2},
		{"semicolon_in_quote", "SELECT 'a;b'", 1},
		{"escaped_quote", "SELECT 'it''s;tricky'", 1},
		{"trailing_semicolon", "SELECT 1;", 1},
		{"three", "SELECT 1; INSERT INTO t VALUES(1); DROP TABLE x", 3},
		{"empty_between", "SELECT 1;; SELECT 2", 3}, // 空文を含む3件（classifyActionは空文をスキップ）
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := splitStatements(tt.sql)
			if len(got) != tt.want {
				t.Errorf("splitStatements(%q) = %d stmts, want %d: %v", tt.sql, len(got), tt.want, got)
			}
		})
	}
}

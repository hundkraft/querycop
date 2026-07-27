package proxy

import (
	"strings"
	"testing"
	"time"
)

// TestResolveSessionSQL_SimpleQuery は Simple Query ('Q') の SQL が
// 従来どおり本文のみで返ることを確認する。
func TestResolveSessionSQL_SimpleQuery(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	ci := &connectionInterceptor{parent: interceptor}

	// buildQMessage: 'Q' + 4-byte length + SQL + NUL
	sql := "SELECT * FROM users"
	msg := []byte{'Q', 0, 0, 0, byte(4 + len(sql) + 1)}
	msg = append(msg, []byte(sql)...)
	msg = append(msg, 0)

	got := string(ci.resolveSessionSQL(msg))
	if got != sql {
		t.Errorf("Simple Query session SQL = %q, want %q", got, sql)
	}
}

// TestResolveSessionSQL_Parse は Parse メッセージが "Parse [name]: SQL" 形式で
// 記録されることを確認する。
func TestResolveSessionSQL_Parse(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	ci := &connectionInterceptor{parent: interceptor}

	sql := "SELECT * FROM orders WHERE id = $1"
	msg := buildParseMessage("stmt1", sql)

	// Parse 前に明示的に trackExtendedQuery を呼ばなくても
	// resolveSessionSQL 単独で Parse を解釈できること
	got := string(ci.resolveSessionSQL(msg))
	if !strings.Contains(got, sql) {
		t.Errorf("Parse session SQL missing query text: %q", got)
	}
	if !strings.Contains(got, "Parse") {
		t.Errorf("Parse session SQL missing 'Parse' prefix: %q", got)
	}
	if !strings.Contains(got, "stmt1") {
		t.Errorf("Parse session SQL missing stmt name: %q", got)
	}
}

// TestResolveSessionSQL_BindExecute は Bind/Execute が preparedStmts/portalStmts の
// mapping を使って元の SQL を復元できることを確認する。
func TestResolveSessionSQL_BindExecute(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	ci := &connectionInterceptor{parent: interceptor}

	// 1) Parse でステートメントを登録
	sql := "UPDATE users SET active = false WHERE id = $1"
	parseMsg := buildParseMessage("stmt_upd", sql)
	ci.trackExtendedQuery(parseMsg)

	// 2) Bind で portal を登録
	bindMsg := buildBindMessage("portal_upd", "stmt_upd")
	ci.trackExtendedQuery(bindMsg)

	// Bind を解決できる
	bindGot := string(ci.resolveSessionSQL(bindMsg))
	if !strings.Contains(bindGot, sql) {
		t.Errorf("Bind session SQL missing query: %q", bindGot)
	}
	if !strings.Contains(bindGot, "Bind") {
		t.Errorf("Bind session SQL missing Bind prefix: %q", bindGot)
	}
	if !strings.Contains(bindGot, "portal_upd") {
		t.Errorf("Bind session SQL missing portal name: %q", bindGot)
	}

	// 3) Execute で同じ portal を指定
	execMsg := buildExecuteMessage("portal_upd")
	execGot := string(ci.resolveSessionSQL(execMsg))
	if !strings.Contains(execGot, sql) {
		t.Errorf("Execute session SQL missing query: %q", execGot)
	}
	if !strings.Contains(execGot, "Execute") {
		t.Errorf("Execute session SQL missing Execute prefix: %q", execGot)
	}
}

// TestResolveSessionSQL_ExecuteUnknownPortal は未知の portal で Execute された場合
// nil が返ることを確認する (session recorder をノイズから守る)。
func TestResolveSessionSQL_ExecuteUnknownPortal(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	ci := &connectionInterceptor{parent: interceptor}

	execMsg := buildExecuteMessage("unknown_portal")
	got := ci.resolveSessionSQL(execMsg)
	if got != nil {
		t.Errorf("Execute with unknown portal should return nil; got %q", got)
	}
}

// TestResolveSessionSQL_UnknownMessage は Close/Sync など未対応のメッセージで
// nil が返ることを確認する。
func TestResolveSessionSQL_UnknownMessage(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	ci := &connectionInterceptor{parent: interceptor}

	closeMsg := []byte{'C', 0, 0, 0, 7, 'S', 's', 0}
	if got := ci.resolveSessionSQL(closeMsg); got != nil {
		t.Errorf("Close message should produce nil session SQL; got %q", got)
	}

	syncMsg := []byte{'S', 0, 0, 0, 4}
	if got := ci.resolveSessionSQL(syncMsg); got != nil {
		t.Errorf("Sync message should produce nil session SQL; got %q", got)
	}
}

// TestResolveSessionSQL_UnnamedStatement は unnamed statement (空 name) でも
// SQL が正しく記録されることを確認する (psql などが unnamed を多用する)。
func TestResolveSessionSQL_UnnamedStatement(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	ci := &connectionInterceptor{parent: interceptor}

	sql := "SELECT 1"
	parseMsg := buildParseMessage("", sql)
	ci.trackExtendedQuery(parseMsg)

	bindMsg := buildBindMessage("", "")
	ci.trackExtendedQuery(bindMsg)

	execMsg := buildExecuteMessage("")
	got := string(ci.resolveSessionSQL(execMsg))
	if !strings.Contains(got, sql) {
		t.Errorf("Execute (unnamed) session SQL missing SQL: %q", got)
	}
}

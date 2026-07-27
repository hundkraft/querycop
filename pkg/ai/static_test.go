package ai

import (
	"strings"
	"testing"
)

func TestStaticAnalyzer_NeverErrors(t *testing.T) {
	s := NewStaticAnalyzer()
	inputs := []string{
		"",
		"garbage \x00\xff input",
		strings.Repeat("DROP ", 1000),
		"SELECT 1",
		"-- comment only",
		"/* block comment */",
		"SELECT id FROM users WHERE id=1",
	}
	for _, q := range inputs {
		if _, err := s.AnalyzeSQL(q); err != nil {
			t.Errorf("input %q produced error %v (must never error per docs §7.4)", q, err)
		}
	}
}

func TestStaticAnalyzer_ScoreInRange(t *testing.T) {
	s := NewStaticAnalyzer()
	inputs := []string{
		"DROP TABLE x",
		"SELECT 1",
		"DELETE FROM users",
		"DELETE FROM users WHERE id=1",
		"UPDATE users SET name='x'",
		"SELECT pg_sleep(5)",
		"SELECT 1; DELETE FROM users",
		"SELECT * FROM users",
	}
	for _, q := range inputs {
		r, _ := s.AnalyzeSQL(q)
		if r.Score < 0 || r.Score > 100 {
			t.Errorf("%q: score=%d out of [0,100]", q, r.Score)
		}
	}
}

func TestStaticAnalyzer_DDLAndPermissionsHigh(t *testing.T) {
	s := NewStaticAnalyzer()
	cases := []string{
		"DROP TABLE users",
		"drop table users",
		"TRUNCATE users",
		"ALTER TABLE users ADD COLUMN x INT",
		"CREATE TABLE foo (id INT)",
		"GRANT ALL ON users TO bar",
		"REVOKE SELECT ON users FROM bar",
	}
	for _, q := range cases {
		r, _ := s.AnalyzeSQL(q)
		if r.Score < 80 {
			t.Errorf("%q: score=%d, want >=80 (DDL/permission)", q, r.Score)
		}
	}
}

func TestStaticAnalyzer_DeleteWithoutWhereHigh(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("DELETE FROM users")
	if r.Score < 80 {
		t.Errorf("DELETE without WHERE: score=%d, want >=80", r.Score)
	}
	rWhere, _ := s.AnalyzeSQL("DELETE FROM users WHERE id=1")
	if rWhere.Score >= 80 {
		t.Errorf("DELETE with WHERE: score=%d, should be < 80 (less risky)", rWhere.Score)
	}
}

func TestStaticAnalyzer_UpdateWithoutWhereHigh(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("UPDATE users SET name='x'")
	if r.Score < 80 {
		t.Errorf("UPDATE without WHERE: score=%d, want >=80", r.Score)
	}
	rWhere, _ := s.AnalyzeSQL("UPDATE users SET name='x' WHERE id=1")
	if rWhere.Score >= 80 {
		t.Errorf("UPDATE with WHERE: score=%d, should be < 80", rWhere.Score)
	}
}

func TestStaticAnalyzer_PgSleepHigh(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("SELECT pg_sleep(5)")
	if r.Score < 80 {
		t.Errorf("pg_sleep: score=%d, want >=80 (time-based injection signal)", r.Score)
	}
}

func TestStaticAnalyzer_MultipleStatementsMedium(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("SELECT 1; SELECT 2")
	if r.Score < 50 {
		t.Errorf("multiple statements: score=%d, want >=50", r.Score)
	}

	// trailing single semicolon is fine
	rOne, _ := s.AnalyzeSQL("SELECT 1;")
	if rOne.Score >= 50 {
		t.Errorf("single statement with trailing ;: score=%d, should NOT be flagged as multiple", rOne.Score)
	}
}

func TestStaticAnalyzer_SelectStarMedium(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("SELECT * FROM users")
	if r.Score < 30 {
		t.Errorf("SELECT *: score=%d, want >=30", r.Score)
	}
	if r.Score >= 80 {
		t.Errorf("SELECT *: score=%d, should be medium not high", r.Score)
	}
}

func TestStaticAnalyzer_SafeSelectLow(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("SELECT id, name FROM users WHERE id=1")
	if r.Score >= 50 {
		t.Errorf("safe SELECT: score=%d, should be < 50", r.Score)
	}
}

// Reason field must mention "static" so logs / dashboards can
// distinguish AI-graded vs static-graded reports during quota events.
func TestStaticAnalyzer_ReasonMentionsStatic(t *testing.T) {
	s := NewStaticAnalyzer()
	r, _ := s.AnalyzeSQL("DROP TABLE x")
	if !strings.Contains(strings.ToLower(r.Reason), "static") {
		t.Errorf("Reason should mention 'static', got %q", r.Reason)
	}
}

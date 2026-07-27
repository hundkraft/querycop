package sqlparse

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hundkraft/querycop/pkg/auth"
)

func TestSplitStatements_Basic(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want []string
	}{
		{"empty", "", nil},
		{"single", "SELECT 1", []string{"SELECT 1"}},
		{"two", "SELECT 1; SELECT 2", []string{"SELECT 1", " SELECT 2"}},
		{
			"semicolon-in-string",
			"SELECT ';'; SELECT 2",
			[]string{"SELECT ';'", " SELECT 2"},
		},
		{
			"escaped-quote",
			"SELECT 'a''b;c'; SELECT 1",
			[]string{"SELECT 'a''b;c'", " SELECT 1"},
		},
		{
			"dollar-quote",
			"CREATE FUNCTION f() RETURNS void AS $$ BEGIN INSERT INTO t VALUES (';'); END $$ LANGUAGE plpgsql; SELECT 1",
			[]string{
				"CREATE FUNCTION f() RETURNS void AS $$ BEGIN INSERT INTO t VALUES (';'); END $$ LANGUAGE plpgsql",
				" SELECT 1",
			},
		},
		{
			"line-comment",
			"SELECT 1; -- comment;\nSELECT 2",
			[]string{"SELECT 1", " -- comment;\nSELECT 2"},
		},
		{
			"block-comment-with-semicolon",
			"SELECT 1; /* ; ; ; */ SELECT 2",
			[]string{"SELECT 1", " /* ; ; ; */ SELECT 2"},
		},
		// LOW-3: tagged dollar-quote bodies must not be split on inner ';'.
		{
			"tagged-dollar-quote-no-split",
			"$func$ a; DROP TABLE t; b $func$",
			[]string{"$func$ a; DROP TABLE t; b $func$"},
		},
		{
			"tagged-dollar-quote-then-stacked",
			"SELECT $tag$x;y$tag$; DROP TABLE t",
			[]string{"SELECT $tag$x;y$tag$", " DROP TABLE t"},
		},
		// LOW-3: an UNTERMINATED tagged dollar-quote (valid opener shape, no
		// matching close) is swallowed to end of input — same as the historical
		// no-close $$ behavior. The inner ';' is NOT a separator, so this stays a
		// single statement. Over-merging is fail-safe: classifySingleStatement's
		// whole-statement keyword scan still sees the DROP (so ClassifyAction of
		// the merged blob is DDL — see tagged-dollar classification cases below).
		// This O(n) swallow replaces a per-'$' close-existence check that was
		// O(n^2) on adversarial input (see TestDollarQuote_NoQuadraticDoS).
		{
			"unterminated-tagged-dollar-swallows-to-end",
			"SELECT $tag$ a; DROP TABLE t",
			[]string{"SELECT $tag$ a; DROP TABLE t"},
		},
		// LOW-3: empty-tag $$ still works as a special case (matched close).
		{
			"empty-tag-dollar-quote-no-split",
			"$$ a; b $$; SELECT 1",
			[]string{"$$ a; b $$", " SELECT 1"},
		},
		// LOW-3: a price-like $1$ that has no matching close is NOT a dollar quote;
		// '$' chars are ordinary and the ';' splits normally.
		{
			"price-dollar-no-close-splits",
			"SELECT 1; SELECT '$5'",
			[]string{"SELECT 1", " SELECT '$5'"},
		},
		{
			"utf8",
			"SELECT 'こんにちは'; SELECT 'ありがとう'",
			[]string{"SELECT 'こんにちは'", " SELECT 'ありがとう'"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SplitStatements(tc.sql)
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d, want %d (got=%#v)", len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestStripSQLComments(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"no-comment", "SELECT 1", "SELECT 1"},
		{"line-comment", "SELECT 1 -- drop all\nFROM t", "SELECT 1  \nFROM t"},
		{"block-comment", "SELECT /* x */ 1", "SELECT   1"},
		{"quote-preserves-dashes", "SELECT '--'", "SELECT '--'"},
		// FIX 2: MySQL executable comments /*! ... */ must NOT be stripped
		// (MySQL executes the body), so the bytes are preserved verbatim.
		{"mysql-exec-comment-kept", "/*! DROP TABLE t */ SELECT 1", "/*! DROP TABLE t */ SELECT 1"},
		{"mysql-exec-comment-versioned-kept", "/*!40000 DELETE FROM t */", "/*!40000 DELETE FROM t */"},
		// A normal block comment that merely starts near a '!' is still stripped.
		{"normal-block-still-stripped", "/* harmless DROP */ SELECT 1", "  SELECT 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(StripSQLComments([]byte(tc.in)))
			if got != tc.want {
				t.Errorf("StripSQLComments(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestStripSQLComments_NoCopyWhenCommentFree(t *testing.T) {
	input := []byte("SELECT id, name FROM users WHERE status = 'active'")
	out := StripSQLComments(input)
	// 同じ backing array を返すはず (zero-copy)
	if &input[0] != &out[0] {
		t.Error("expected zero-copy return for comment-free input")
	}
}

func TestClassifyAction(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want auth.Action
	}{
		{"select", []byte("SELECT * FROM users"), auth.ActionSelect},
		{"insert", []byte("INSERT INTO users VALUES (1)"), auth.ActionInsert},
		{"update", []byte("UPDATE users SET name='x'"), auth.ActionUpdate},
		{"delete", []byte("DELETE FROM users"), auth.ActionDelete},
		{"drop", []byte("DROP TABLE users"), auth.ActionDDL},
		{"truncate", []byte("TRUNCATE users"), auth.ActionDDL},
		{"alter", []byte("ALTER TABLE users ADD COLUMN age INT"), auth.ActionDDL},
		{"for-update-is-select", []byte("SELECT * FROM users FOR UPDATE"), auth.ActionSelect},
		{
			"comment-hidden-keyword",
			[]byte("SELECT 1 /* DROP TABLE users */"),
			auth.ActionSelect,
		},
		{
			"stacked-worst-wins",
			[]byte("SELECT 1; DELETE FROM users"),
			auth.ActionDelete,
		},
		{
			"stacked-ddl-wins-over-delete",
			[]byte("DELETE FROM a; DROP TABLE b"),
			auth.ActionDDL,
		},
		{
			"insert-on-conflict-do-update-is-insert",
			[]byte("INSERT INTO t (id) VALUES (1) ON CONFLICT DO UPDATE SET x=1"),
			auth.ActionInsert,
		},
		// FIX 1: a real modifying UPDATE following a FOR UPDATE lock clause must
		// classify as ActionUpdate (the old single-Index + 4-byte lookbehind
		// returned ActionSelect here = firewall bypass).
		{
			"cte-for-update-then-real-update",
			[]byte("WITH cte AS (SELECT id FROM foo FOR UPDATE) UPDATE foo SET x=1"),
			auth.ActionUpdate,
		},
		{
			"cte-for-update-short-then-real-update",
			[]byte("WITH c AS (SELECT 1 FOR UPDATE) UPDATE foo SET x=1"),
			auth.ActionUpdate,
		},
		{
			"for-tab-update-then-real-update",
			[]byte("WITH c AS (SELECT 1 FOR\tUPDATE) UPDATE foo SET x=1"),
			auth.ActionUpdate,
		},
		{
			// /**/ is collapsed to a single space by StripSQLComments, so the
			// lock clause is still recognized as "FOR UPDATE", and the trailing
			// real UPDATE wins.
			"for-comment-update-then-real-update",
			[]byte("WITH c AS (SELECT 1 FOR/**/UPDATE) UPDATE foo SET x=1"),
			auth.ActionUpdate,
		},
		// FIX 1: pure lock-clause queries must STAY ActionSelect.
		{"for-update-of-is-select", []byte("SELECT id FROM accounts FOR UPDATE OF accounts"), auth.ActionSelect},
		// FIX 2: MySQL executable comments execute their body, so destructive
		// keywords inside /*! ... */ must drive classification.
		{"mysql-exec-comment-drop-is-ddl", []byte("/*! DROP TABLE t */ SELECT 1"), auth.ActionDDL},
		{"mysql-exec-comment-versioned-delete", []byte("/*!40000 DELETE FROM t */"), auth.ActionDelete},
		// FIX 2: normal comments are still stripped (benign cases unchanged).
		{"normal-block-comment-stays-select", []byte("/* harmless DROP */ SELECT 1"), auth.ActionSelect},
		{"line-comment-stays-select", []byte("-- DROP\nSELECT 1"), auth.ActionSelect},

		// ---- LOW-1: keywords INSIDE single-quote string literals are DATA and
		// must NOT drive classification (over-block suppression). ----
		{"literal-drop-is-select", []byte("SELECT 'please DROP everything from prod'"), auth.ActionSelect},
		{"literal-just-drop-is-select", []byte("SELECT 'DROP'"), auth.ActionSelect},
		{"literal-escaped-quote-drop-is-select", []byte("SELECT 'a''b DROP'"), auth.ActionSelect},
		// A real DELETE with a literal containing DROP stays DELETE (the literal's
		// DROP is blanked, the statement's DELETE keyword still classifies).
		{"delete-with-literal-drop-is-delete", []byte("DELETE FROM t WHERE name='DROP'"), auth.ActionDelete},
		// LOW-1 safety: an UNTERMINATED literal is NOT blanked — its keywords stay
		// visible => fail-safe over-classify (DDL), never under-classify.
		{"unterminated-literal-drop-is-ddl", []byte("SELECT 'unterminated DROP"), auth.ActionDDL},
		// LOW-1 safety: dollar-quote bodies are NOT blanked (they can execute), so
		// a DELETE inside a DO $$ ... $$ block must still classify as destructive.
		{"do-dollar-body-delete-is-delete", []byte("DO $$ BEGIN DELETE FROM t; END $$"), auth.ActionDelete},
		// Real DDL outside any literal is unaffected.
		{"plain-drop-is-ddl", []byte("DROP TABLE t"), auth.ActionDDL},

		// ---- LOW-2: nested block comment fail-safe. PG nests /* */, MySQL does
		// NOT (it closes the comment at the FIRST */). StripSQLComments
		// intentionally stops at the first */ so it stays fail-safe for MySQL
		// (a nesting-aware strip would hide MySQL-executable code past the first
		// */ = under-classify / bypass). The documented consequence: a keyword
		// sitting BETWEEN the inner */ and the outer */ is exposed as code and
		// over-classifies on PG (where it is really still inside a comment),
		// while being correctly classified on MySQL (where it really executes).
		{
			// DROP is between the inner "*/" and the outer "*/". After stopping at
			// the first "*/", the bytes " DROP TABLE t */ SELECT 1" remain, so the
			// DROP is scanned as code => DDL. PG: over-classify (fail-safe).
			// MySQL: correct (the comment ended at the first */, DROP executes).
			"nested-block-comment-exposed-drop-is-ddl",
			[]byte("/* outer /* inner */ DROP TABLE t */ SELECT 1"),
			auth.ActionDDL,
		},
		{
			// The task's literal example. Here DROP sits BEFORE the first "*/",
			// i.e. genuinely inside the comment on BOTH PG and MySQL, so stopping
			// at the first "*/" strips it away and the statement is SELECT. This
			// is the correct (not merely fail-safe) result — DROP never executes
			// on either engine. Documented here to pin the actual behavior.
			"nested-block-comment-inner-drop-stays-select",
			[]byte("/* a /* DROP TABLE t */ x */ SELECT 1"),
			auth.ActionSelect,
		},
		{"simple-block-comment-stays-select", []byte("/* simple */ SELECT 1"), auth.ActionSelect},

		// ---- LOW-3: tagged dollar-quote stacked-query classification. ----
		{"tagged-dollar-then-drop-is-ddl", []byte("SELECT $tag$x;y$tag$; DROP TABLE t"), auth.ActionDDL},
		{"tagged-dollar-self-is-select", []byte("SELECT $func$ a; b $func$"), auth.ActionSelect},

		// ---- SEC 監査 R2: denylist の穴 (privilegedKeywords / DO / SET ROLE / SELECT INTO)。
		// これらは旧実装で fail-OPEN で ActionSelect に落ち、ファイアウォールを素通りしていた
		// (COPY…PROGRAM=RCE, GRANT=権限昇格 等)。over-classify (ActionDDL) に倒すのが fail-safe。
		{"copy-from-program-is-ddl", []byte("COPY t FROM PROGRAM 'sh -c id'"), auth.ActionDDL},
		{"copy-select-to-file-is-ddl", []byte("COPY (SELECT * FROM secrets) TO '/tmp/x.csv'"), auth.ActionDDL},
		{"grant-is-ddl", []byte("GRANT admin TO attacker"), auth.ActionDDL},
		{"revoke-is-ddl", []byte("REVOKE CONNECT ON DATABASE app FROM PUBLIC"), auth.ActionDDL},
		{"reassign-owned-is-ddl", []byte("REASSIGN OWNED BY a TO b"), auth.ActionDDL},
		{"call-proc-is-ddl", []byte("CALL wipe_everything()"), auth.ActionDDL},
		{"do-block-no-keyword-is-ddl", []byte("DO $$ BEGIN PERFORM dblink_exec('x'); END $$"), auth.ActionDDL},
		{"execute-prepared-is-ddl", []byte("EXECUTE stmt"), auth.ActionDDL},
		{"lock-table-is-ddl", []byte("LOCK TABLE users IN ACCESS EXCLUSIVE MODE"), auth.ActionDDL},
		{"reindex-is-ddl", []byte("REINDEX TABLE users"), auth.ActionDDL},
		{"refresh-matview-is-ddl", []byte("REFRESH MATERIALIZED VIEW mv"), auth.ActionDDL},
		{"set-role-is-ddl", []byte("SET ROLE postgres"), auth.ActionDDL},
		{"set-session-authorization-is-ddl", []byte("SET SESSION AUTHORIZATION postgres"), auth.ActionDDL},
		{"select-into-is-ddl", []byte("SELECT * INTO newt FROM users"), auth.ActionDDL},
		{"load-data-infile-is-ddl", []byte("LOAD DATA INFILE '/etc/passwd' INTO TABLE t"), auth.ActionDDL},
		// 良性は SELECT のまま (over-classify 回帰防止): 通常 SET / トランザクション
		{"set-timezone-stays-select", []byte("SET TIME ZONE 'UTC'"), auth.ActionSelect},
		{"set-names-stays-select", []byte("SET NAMES utf8"), auth.ActionSelect},
		{"set-session-timeout-stays-select", []byte("SET SESSION statement_timeout = '5s'"), auth.ActionSelect},
		{"begin-stays-select", []byte("BEGIN"), auth.ActionSelect},
		{"commit-stays-select", []byte("COMMIT"), auth.ActionSelect},
		// worst-wins: 良性 SELECT に続く COPY…PROGRAM は DDL
		{"stacked-select-then-copy-program-is-ddl", []byte("SELECT 1; COPY t FROM PROGRAM 'id'"), auth.ActionDDL},
		// 回帰: INSERT…ON CONFLICT DO / SELECT…FOR UPDATE は DO/SET の追加後も不変
		{"insert-on-conflict-do-nothing-stays-insert", []byte("INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO NOTHING"), auth.ActionInsert},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyAction(tc.in)
			if got != tc.want {
				t.Errorf("ClassifyAction(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestExtractSQL(t *testing.T) {
	// SimpleQuery: 'Q' + 4-byte length + SQL + NUL
	sql := "SELECT 1"
	msg := []byte{'Q', 0, 0, 0, byte(4 + len(sql) + 1)}
	msg = append(msg, []byte(sql)...)
	msg = append(msg, 0)

	got := ExtractSQL(msg)
	if !bytes.Equal(got, []byte(sql)) {
		t.Errorf("ExtractSQL = %q, want %q", got, sql)
	}

	// 非 SimpleQuery 形式はそのまま返す
	raw := []byte("random bytes")
	if !bytes.Equal(ExtractSQL(raw), raw) {
		t.Errorf("ExtractSQL fallback failed")
	}
}

// splitStatementsRune is the previous []rune-based reference implementation of
// SplitStatements, kept ONLY in tests as an oracle. FIX 3 rewrote the production
// SplitStatements to scan bytes (to avoid a ~4x allocation / OOM on ~256MB
// inputs); the byte version must be behaviorally identical to this rune version.
func splitStatementsRune(sql string) []string {
	var result []string
	var current strings.Builder
	runes := []rune(sql)
	i := 0
	for i < len(runes) {
		ch := runes[i]
		switch {
		case ch == '\'':
			current.WriteRune(ch)
			i++
			for i < len(runes) {
				if runes[i] == '\'' {
					current.WriteRune(runes[i])
					i++
					if i < len(runes) && runes[i] == '\'' {
						current.WriteRune(runes[i])
						i++
						continue
					}
					break
				}
				current.WriteRune(runes[i])
				i++
			}
		case ch == '$':
			// LOW-3 mirror: tagged ($tag$) and empty-tag ($$) dollar-quotes.
			// Only treat as quoted when the opener is valid AND a matching close
			// exists later; otherwise fall through and emit a single '$'. This must
			// stay byte-for-byte equivalent to dollarQuoteOpener in production.
			if openLen := dollarQuoteOpenerRunes(runes, i); openLen > 0 {
				tag := runes[i : i+openLen]
				for _, r := range tag {
					current.WriteRune(r)
				}
				i += openLen
				for i < len(runes) {
					if i+openLen <= len(runes) && runesEqual(runes[i:i+openLen], tag) {
						for _, r := range tag {
							current.WriteRune(r)
						}
						i += openLen
						break
					}
					current.WriteRune(runes[i])
					i++
				}
			} else {
				current.WriteRune(ch)
				i++
			}
		case ch == '-' && i+1 < len(runes) && runes[i+1] == '-':
			for i < len(runes) && runes[i] != '\n' {
				current.WriteRune(runes[i])
				i++
			}
		case ch == '/' && i+1 < len(runes) && runes[i+1] == '*':
			current.WriteRune(ch)
			current.WriteRune(runes[i+1])
			i += 2
			for i+1 < len(runes) {
				if runes[i] == '*' && runes[i+1] == '/' {
					current.WriteRune(runes[i])
					current.WriteRune(runes[i+1])
					i += 2
					break
				}
				current.WriteRune(runes[i])
				i++
			}
		case ch == ';':
			result = append(result, current.String())
			current.Reset()
			i++
		default:
			current.WriteRune(ch)
			i++
		}
	}
	if s := current.String(); strings.TrimSpace(s) != "" {
		result = append(result, s)
	}
	return result
}

// dollarQuoteOpenerRunes is the []rune oracle counterpart of dollarQuoteOpener.
// Because every byte the production opener parser inspects ('$', ASCII letters,
// digits, '_') is single-byte ASCII, the rune-index version yields identical
// open lengths for all VALID UTF-8 inputs (the only domain the parity oracle is
// asserted over).
func dollarQuoteOpenerRunes(runes []rune, i int) int {
	n := len(runes)
	if i >= n || runes[i] != '$' {
		return 0
	}
	j := i + 1
	for j < n {
		c := runes[j]
		isAlphaRune := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		if isAlphaRune || (j > i+1 && c >= '0' && c <= '9') {
			j++
			continue
		}
		break
	}
	if j >= n || runes[j] != '$' {
		return 0
	}
	// Mirror of production: validate the opener SHAPE only — no close-existence
	// scan (that would be O(n^2) on adversarial input; the caller swallows to end
	// when no close is found). See dollarQuoteOpener.
	return j - i + 1
}

func runesEqual(a, b []rune) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestSplitStatements_ByteVsRuneParity asserts the new byte-based SplitStatements
// produces identical output to the old []rune implementation across a broad set
// of inputs (quotes, dollar-quotes, comments, multi-byte UTF-8, unterminated
// tokens, control chars). This locks in FIX 3 (alloc change must not change behavior).
func TestSplitStatements_ByteVsRuneParity(t *testing.T) {
	inputs := []string{
		"",
		"   ",
		"SELECT 1",
		"SELECT 1; SELECT 2",
		"SELECT ';'; SELECT 2",
		"SELECT 'a''b;c'; SELECT 1",
		"CREATE FUNCTION f() RETURNS void AS $$ BEGIN INSERT INTO t VALUES (';'); END $$ LANGUAGE plpgsql; SELECT 1",
		"SELECT 1; -- comment;\nSELECT 2",
		"SELECT 1; /* ; ; ; */ SELECT 2",
		"SELECT 'こんにちは'; SELECT 'ありがとう'",
		"SELECT 'mixed 漢字 ;' ; DROP TABLE t",
		"SELECT 1;; SELECT 2",
		"SELECT 1;",
		";",
		";;;",
		// unterminated tokens (the byte version must scan to EOF the same way)
		"SELECT 'unterminated",
		"SELECT $$ unterminated dollar",
		"SELECT /* unterminated block",
		"SELECT -- trailing line comment no newline",
		"WITH c AS (SELECT 1 FOR UPDATE) UPDATE foo SET x=1; SELECT 2",
		// LOW-3: tagged dollar quotes (matched + unterminated + nested-looking)
		"$func$ a; DROP TABLE t; b $func$",
		"SELECT $tag$x;y$tag$; DROP TABLE t",
		"$$ a; b $$; SELECT 1",
		"SELECT $tag$ a; DROP TABLE t",          // unterminated tag => swallow to end (O(n))
		"SELECT $1$ a; b",                       // invalid tag (digit first) => fall through
		"$outer$ x $inner$ y $inner$ z $outer$", // distinct tags: outer wins
		"$a$ p; $a$ q; $a$ r $a$",               // same tag appears 4x
		"SELECT '$5'; SELECT 1",                 // '$' inside string literal, not a quote
		"$ ; $",                                 // '$' then space: not a valid opener
		"$tag ;",                                // '$' + tag but no closing '$' of opener
		// multibyte char immediately adjacent to a delimiter byte
		"漢;字",
		"a\x00b;c",
		"\x01\x02;\x03",
	}
	for _, in := range inputs {
		gotByte := SplitStatements(in)
		gotRune := splitStatementsRune(in)
		if len(gotByte) != len(gotRune) {
			t.Fatalf("len mismatch for %q: byte=%d rune=%d (byte=%#v rune=%#v)",
				in, len(gotByte), len(gotRune), gotByte, gotRune)
		}
		for i := range gotByte {
			if gotByte[i] != gotRune[i] {
				t.Errorf("mismatch for %q [%d]: byte=%q rune=%q", in, i, gotByte[i], gotRune[i])
			}
		}
	}
}

// TestSplitStatements_LargeInput verifies a multi-megabyte input splits correctly.
// The byte-based implementation must handle this without the ~4x allocation the
// old []rune version incurred (which risked OOM near the proxy's wire cap).
func TestSplitStatements_LargeInput(t *testing.T) {
	// Build ~3MB of stacked statements: a SELECT with a long literal, then a DELETE.
	var b strings.Builder
	b.WriteString("SELECT '")
	const padBytes = 3 << 20 // 3 MiB of payload inside a string literal
	for b.Len() < padBytes {
		b.WriteString("xxxxxxxxxxxxxxxx") // no quotes/semicolons inside
	}
	b.WriteString("'; DELETE FROM big_table WHERE id = 1")

	stmts := SplitStatements(b.String())
	if len(stmts) != 2 {
		t.Fatalf("large input: got %d statements, want 2", len(stmts))
	}
	if !strings.HasPrefix(strings.TrimSpace(stmts[0]), "SELECT") {
		t.Errorf("large input stmt[0] not a SELECT: %.40q", stmts[0])
	}
	if !strings.Contains(stmts[1], "DELETE FROM big_table") {
		t.Errorf("large input stmt[1] missing DELETE: %.60q", stmts[1])
	}
	// And the classifier must see the DELETE (worst-wins).
	if got := ClassifyAction([]byte(b.String())); got != auth.ActionDelete {
		t.Errorf("large input ClassifyAction = %v, want %v", got, auth.ActionDelete)
	}
}

// TestSplitStatements_InvalidUTF8Preserved documents a deliberate, safe
// divergence introduced by FIX 3: the new byte-based SplitStatements preserves
// invalid UTF-8 bytes verbatim, whereas the old []rune version was lossy
// (it re-encoded each bad byte as U+FFFD, the 3-byte replacement char). The new
// behavior is strictly more faithful and never hides or invents keywords, so
// it is the safer choice for a security classifier.
func TestSplitStatements_InvalidUTF8Preserved(t *testing.T) {
	in := "SELECT '\xff\xfe'; DROP TABLE t"
	stmts := SplitStatements(in)
	if len(stmts) != 2 {
		t.Fatalf("got %d statements, want 2: %#v", len(stmts), stmts)
	}
	if !strings.Contains(stmts[0], "\xff\xfe") {
		t.Errorf("invalid UTF-8 bytes not preserved in stmt[0]: %q", stmts[0])
	}
	// The DROP must still be classified as DDL (no keyword lost to lossy decode).
	if got := ClassifyAction([]byte(in)); got != auth.ActionDDL {
		t.Errorf("ClassifyAction = %v, want %v", got, auth.ActionDDL)
	}
}

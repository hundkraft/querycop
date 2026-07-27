package sqlparse

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hundkraft/querycop/pkg/auth"
)

// fuzzSeeds are inputs exercised by every fuzz target below. They cover the
// audit's known repros plus the structural edge cases that previously risked
// panics / out-of-bounds indexing: empty / whitespace-only input, NUL and other
// control bytes, unterminated single-quote / dollar-quote / block comment, and
// multi-byte UTF-8 adjacent to single-byte delimiters.
var fuzzSeeds = []string{
	"",
	" ",
	"\t\n\r ",
	"\x00",
	"\x00\x01\x02\x03",
	"SELECT 1",
	"SELECT 1; DELETE FROM t",
	// FIX 1 repros
	"WITH cte AS (SELECT id FROM foo FOR UPDATE) UPDATE foo SET x=1",
	"WITH c AS (SELECT 1 FOR UPDATE) UPDATE foo SET x=1",
	"WITH c AS (SELECT 1 FOR\tUPDATE) UPDATE foo SET x=1",
	"WITH c AS (SELECT 1 FOR/**/UPDATE) UPDATE foo SET x=1",
	"SELECT * FROM t FOR UPDATE",
	"SELECT id FROM accounts FOR UPDATE OF accounts",
	"INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET x=1",
	// FIX 2 repros
	"/*! DROP TABLE t */ SELECT 1",
	"/*!40000 DELETE FROM t */",
	"/* harmless DROP */ SELECT 1",
	"-- DROP\nSELECT 1",
	// unterminated tokens
	"SELECT 'unterminated",
	"SELECT 'it''s",
	"SELECT $$ unterminated",
	"SELECT $$ a ; b",
	"SELECT /* unterminated",
	"/*!",
	"/*",
	"/*!*",
	"--",
	"'",
	"$",
	"$$",
	";",
	";;;",
	// LOW-1 repros (string-literal keyword blanking)
	"SELECT 'please DROP everything from prod'",
	"SELECT 'DROP'",
	"SELECT 'a''b DROP'",
	"DELETE FROM t WHERE name='DROP'",
	"SELECT 'unterminated DROP",
	"DO $$ BEGIN DELETE FROM t; END $$",
	// LOW-2 repros (nested block comment fail-safe)
	"/* a /* DROP TABLE t */ x */ SELECT 1",
	"/* simple */ SELECT 1",
	// LOW-3 repros (tagged dollar quotes)
	"$func$ a; DROP TABLE t; b $func$",
	"SELECT $tag$x;y$tag$; DROP TABLE t",
	"SELECT $tag$ a; DROP TABLE t",
	"$$ a; b $$; SELECT 1",
	"$1$ a; b",
	"$outer$ x $inner$ y $inner$ z $outer$",
	"$a$ p; $a$ q; $a$ r $a$",
	"SELECT '$5'; SELECT 1",
	"$",
	"$x",
	"$x$",
	"$x$ unterminated",
	"$_tag123$ body $_tag123$",
	// multi-byte UTF-8 next to delimiters
	"SELECT 'こんにちは'; SELECT 'ありがとう'",
	"漢;字",
	"漢/*字*/",
	"\xff\xfe\xfd", // invalid UTF-8 bytes
}

func FuzzClassifyAction(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
	// also seed with a PG SimpleQuery header form
	f.Add([]byte{'Q', 0, 0, 0, 9, 'S', 'E', 'L', 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic. The returned action is always one of the known
		// constants; severity lookup tolerates any value, so we only assert
		// the call completes.
		_ = ClassifyAction(data)
	})
}

func FuzzSplitStatements(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		// Must never panic / index out of bounds.
		stmts := SplitStatements(sql)
		// Invariant: a non-empty result implies the input was non-empty after
		// trimming; and every returned statement, re-joined conceptually, must
		// be a substring-by-bytes of the original (no bytes invented). We check
		// the weaker, robust property that total returned bytes never exceed
		// the input length (splitting/skipping only removes delimiters).
		total := 0
		for _, s := range stmts {
			total += len(s)
		}
		if total > len(sql) {
			t.Fatalf("SplitStatements produced more bytes (%d) than input (%d) for %q",
				total, len(sql), sql)
		}
		// Equivalence with the rune oracle must hold for any VALID UTF-8 input.
		// For INVALID UTF-8 the old []rune version is lossy (it re-encodes each
		// bad byte as U+FFFD), whereas the new byte version preserves the bytes
		// verbatim — a deliberate, strictly-safer divergence (no keywords are
		// invented or hidden), so we only assert parity on valid UTF-8.
		if utf8.ValidString(sql) {
			oracle := splitStatementsRune(sql)
			if len(oracle) != len(stmts) {
				t.Fatalf("byte/rune count mismatch: byte=%d rune=%d for %q", len(stmts), len(oracle), sql)
			}
			for i := range stmts {
				if stmts[i] != oracle[i] {
					t.Fatalf("byte/rune mismatch [%d]: %q vs %q for %q", i, stmts[i], oracle[i], sql)
				}
			}
		}
	})
}

func FuzzStripSQLComments(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic / index out of bounds. Output length must not exceed
		// input length (stripping only removes or 1:1-replaces bytes with a
		// single space; executable /*! bodies are passed through 1:1).
		out := StripSQLComments(data)
		if len(out) > len(data) {
			t.Fatalf("StripSQLComments grew input: in=%d out=%d for %q", len(data), len(out), data)
		}
		// Idempotence sanity: stripping an already-stripped buffer must not panic.
		_ = StripSQLComments(out)
		// A purely-ASCII-letter input with no comment markers is returned
		// zero-copy and unchanged.
		if !strings.ContainsAny(string(data), "-/'") && len(data) > 0 {
			if string(out) != string(data) {
				t.Fatalf("comment-free input altered: %q -> %q", data, out)
			}
		}
	})
}

// FuzzBlankStringLiteralContents pins the LOW-1 safety invariants for the
// single-quote literal blanking pass used by classifySingleStatement:
//   - it never changes the input length (only 1:1 byte->space substitution);
//   - every single-quote byte is preserved verbatim (only content is blanked);
//   - it never INTRODUCES a destructive keyword that the raw input lacked,
//     i.e. classification of the blanked form is never MORE severe than the
//     raw form (blanking can only lower or keep severity = over-block removal,
//     never an under-classify and never a new false positive escalation).
func FuzzBlankStringLiteralContents(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out := blankStringLiteralContents(data)
		if len(out) != len(data) {
			t.Fatalf("length changed: in=%d out=%d for %q", len(data), len(out), data)
		}
		// Every byte is either identical to the input or replaced by a space,
		// and single quotes are always preserved at the same positions.
		for i := range data {
			if data[i] == '\'' && out[i] != '\'' {
				t.Fatalf("quote at %d not preserved: %q -> %q", i, data, out)
			}
			if out[i] != data[i] && out[i] != ' ' {
				t.Fatalf("byte %d changed to non-space %q: %q -> %q", i, out[i], data, out)
			}
		}
		// Blanking must not raise severity: the action computed from the blanked
		// bytes must be <= the action computed from the raw bytes. (classify uses
		// blanking internally; here we compare the raw keyword scan as a baseline.)
		rawUpper := bytes.ToUpper(bytes.TrimSpace(StripSQLComments(data)))
		blankUpper := bytes.ToUpper(bytes.TrimSpace(blankStringLiteralContents(StripSQLComments(data))))
		if actionSeverity(classifyUpper(blankUpper)) > actionSeverity(classifyUpper(rawUpper)) {
			t.Fatalf("blanking RAISED severity for %q: raw=%v blanked=%v",
				data, classifyUpper(rawUpper), classifyUpper(blankUpper))
		}
	})
}

// classifyUpper runs the keyword-severity ladder on already upper-cased bytes.
// It mirrors classifySingleStatement's keyword tests without re-stripping or
// re-blanking, so the fuzz target can compare raw-vs-blanked severities.
func classifyUpper(upper []byte) auth.Action {
	if containsWord(upper, []byte("DROP")) ||
		containsWord(upper, []byte("TRUNCATE")) ||
		containsWord(upper, []byte("ALTER")) ||
		containsWord(upper, []byte("CREATE")) {
		return auth.ActionDDL
	}
	if containsWord(upper, []byte("DELETE")) {
		return auth.ActionDelete
	}
	if containsWord(upper, []byte("INSERT")) {
		return auth.ActionInsert
	}
	if hasRealUpdate(upper) {
		return auth.ActionUpdate
	}
	return auth.ActionSelect
}

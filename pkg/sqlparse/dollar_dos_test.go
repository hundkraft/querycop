package sqlparse

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/auth"
)

// TestDollarQuote_NoQuadraticDoS guards against the O(n^2) blowup that a
// per-'$' close-existence scan would reintroduce in SplitStatements /
// ClassifyAction. Adversarial input: many distinct, never-closed dollar-quote
// openers separated by a non-'$' byte (so no recurring $$ junction lets the
// scan short-circuit). A correct linear implementation finishes in
// milliseconds; an O(n^2) one takes many seconds on this ~1MB input.
//
// It also asserts a destructive keyword hidden after the openers is still
// classified (the split granularity may merge statements, but the global
// keyword scan must never under-classify).
func TestDollarQuote_NoQuadraticDoS(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 160000; i++ {
		b.WriteString("$t")
		b.WriteString(strconv.FormatInt(int64(i), 36)) // distinct tag, first char 't' (alpha)
		b.WriteString("$ ")                            // trailing space avoids a $$ junction
	}
	b.WriteString("; DROP TABLE secrets")
	in := b.String()
	t.Logf("input size = %d bytes", len(in))

	done := make(chan auth.Action, 1)
	start := time.Now()
	go func() { done <- ClassifyAction([]byte(in)) }()

	select {
	case got := <-done:
		el := time.Since(start)
		t.Logf("ClassifyAction took %s", el)
		if el > 3*time.Second {
			t.Fatalf("ClassifyAction too slow (%s) on %d-byte dollar-heavy input: likely O(n^2)", el, len(in))
		}
		if got != auth.ActionDDL {
			t.Fatalf("ClassifyAction = %v, want ActionDDL (DROP must still be detected)", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("ClassifyAction did not finish within 20s on %d-byte dollar-heavy input: O(n^2) DoS", len(in))
	}
}

package api

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// inlineHandlerRe matches HTML inline event-handler attributes like
// onclick=, onchange=, onsubmit=, etc. It deliberately requires a
// preceding space/quote/< boundary so it does NOT match JS property
// assignments such as `ws.onerror=function(){}` in external scripts
// (those are CSP-safe; only HTML attributes are blocked).
var inlineHandlerRe = regexp.MustCompile(`(?i)[\s"'<]on[a-z]+\s*=`)

// TestStaticAssets_NoInlineEventHandlers is the regression guard for the
// dashboard CSP/onclick blocker found during the v0.1.0 pre-release UI
// sweep.
//
// The dashboard ships under a strict CSP (middleware.go:
// `script-src 'self'`, no 'unsafe-inline' / 'unsafe-hashes'). Under that
// policy, inline on* handler ATTRIBUTES in HTML are refused by the
// browser even when the referenced function exists — so every
// onclick="approve(...)" silently does nothing and the approval UI is
// dead in any compliant browser.
//
// The prior CSP work externalized the <script> block but left the inline
// on* attributes in place, and no test loaded the page in a browser, so
// it shipped. This test scans the embedded static HTML/JS for inline
// handler attributes and fails if any reappear. Interactive controls
// must use data-act + the delegated listener in dashboard.js instead.
func TestStaticAssets_NoInlineEventHandlers(t *testing.T) {
	files := []string{"static/index.html", "static/dashboard.js"}
	for _, name := range files {
		data, err := fs.ReadFile(staticFS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var bad []string
		for i, line := range strings.Split(string(data), "\n") {
			// Skip the WebSocket handler property assignments in
			// dashboard.js: `ws.onopen=`, `ws.onmessage=`, `ws.onclose=`,
			// `ws.onerror=`. These are JS object properties (CSP-safe),
			// not HTML attributes.
			if strings.Contains(line, "ws.on") {
				continue
			}
			if inlineHandlerRe.MatchString(line) {
				bad = append(bad, name+":"+itoa(i+1)+"  "+strings.TrimSpace(line))
			}
		}
		if len(bad) > 0 {
			t.Errorf("inline event-handler attribute(s) found — these are dead under the dashboard CSP "+
				"(script-src 'self'); use data-act + the delegated click listener instead:\n%s",
				strings.Join(bad, "\n"))
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

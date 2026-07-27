package proxy

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// CommandAuthenticator: shell-out semantics, env passing, timeout, error
// reporting, defensive guards. These are the "non-blocking guards" the CDB-3
// design call-out asked us to test thickly: stdout trim, empty-output error,
// timeout, stderr truncation, no token in logs, env-not-shell-interpolation.
// ---------------------------------------------------------------------------

func TestCommandAuthenticator_NilOnEmptyCmd(t *testing.T) {
	if got := NewCommandAuthenticator("", 0); got != nil {
		t.Errorf("expected nil for empty cmd, got %#v", got)
	}
}

func TestCommandAuthenticator_DefaultTimeout(t *testing.T) {
	auth := NewCommandAuthenticator("echo ok", 0)
	if auth == nil {
		t.Fatal("expected non-nil authenticator")
	}
	if auth.timeout != 10*time.Second {
		t.Errorf("default timeout = %s, want 10s", auth.timeout)
	}
}

func TestCommandAuthenticator_HappyPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax; covered by sh-based CI runners")
	}
	auth := NewCommandAuthenticator("echo my-token", 5*time.Second)
	got, err := auth.ResolvePassword(context.Background(), "alice", "db.example.com")
	if err != nil {
		t.Fatalf("ResolvePassword: %v", err)
	}
	if got != "my-token" {
		t.Errorf("got token %q, want %q (stdout must be trimmed)", got, "my-token")
	}
}

func TestCommandAuthenticator_TrimsWhitespace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	// Many credential helpers emit a trailing newline; the design note
	// explicitly required strings.TrimSpace here.
	auth := NewCommandAuthenticator(`printf "padded-token   \n\n"`, 5*time.Second)
	got, err := auth.ResolvePassword(context.Background(), "u", "h")
	if err != nil {
		t.Fatalf("ResolvePassword: %v", err)
	}
	if got != "padded-token" {
		t.Errorf("got %q, want %q (must trim both ends)", got, "padded-token")
	}
}

func TestCommandAuthenticator_EmptyStdoutIsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	auth := NewCommandAuthenticator("true", 5*time.Second) // exits 0, no stdout
	_, err := auth.ResolvePassword(context.Background(), "u", "h")
	if err == nil {
		t.Fatal("expected error for empty stdout")
	}
	if !strings.Contains(err.Error(), "empty output") {
		t.Errorf("error %q does not mention empty output", err.Error())
	}
}

func TestCommandAuthenticator_NonZeroExitIsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	auth := NewCommandAuthenticator(`echo "boom" >&2; exit 7`, 5*time.Second)
	_, err := auth.ResolvePassword(context.Background(), "u", "h")
	if err == nil {
		t.Fatal("expected error for non-zero exit")
	}
	// CDB-3 #92 review P2#2: error must NOT contain stderr (token
	// confidentiality — a buggy command might leak a token to stderr).
	// Stderr lands in a separate slog.Warn line; the returned error
	// carries only the exec diagnosis.
	if strings.Contains(err.Error(), "boom") {
		t.Errorf("error %q contains stderr 'boom' — token-confidentiality contract is that stderr must be logged separately, not folded into the error", err.Error())
	}
	// The error should mention the underlying exec failure (exit code).
	if !strings.Contains(err.Error(), "exit") {
		t.Errorf("error %q should mention the underlying exec failure", err.Error())
	}
}

func TestCommandAuthenticator_TimeoutFires(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	auth := NewCommandAuthenticator("sleep 5", 100*time.Millisecond)
	start := time.Now()
	_, err := auth.ResolvePassword(context.Background(), "u", "h")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("error %q does not mention timeout", err.Error())
	}
	// Should have fired well before the 5s sleep.
	if elapsed > 2*time.Second {
		t.Errorf("timeout took %s; should have fired near the 100ms cap", elapsed)
	}
}

// CDB-3 #92 review P1#1: parent process env must be inherited so the
// configured command can find AWS_PROFILE, GOOGLE_APPLICATION_CREDENTIALS,
// PATH, HOME, etc. Setting cmd.Env to a non-nil slice (even one built by
// append(nil, ...)) makes Go pass JUST that slice to the child, dropping
// everything the operator relies on.
func TestCommandAuthenticator_ParentEnvIsInherited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	// PATH is essentially universal; we use it as the canary.
	t.Setenv("CDB3_PARENT_CANARY", "from-parent")
	auth := NewCommandAuthenticator(`echo "canary=$CDB3_PARENT_CANARY path_present=$([ -n \"$PATH\" ] && echo yes || echo no)"`, 5*time.Second)
	got, err := auth.ResolvePassword(context.Background(), "u", "h")
	if err != nil {
		t.Fatalf("ResolvePassword: %v", err)
	}
	if !strings.Contains(got, "canary=from-parent") {
		t.Errorf("parent env not inherited: child saw canary=%q, want from-parent. Output: %q", got, got)
	}
	if !strings.Contains(got, "path_present=yes") {
		t.Errorf("PATH not inherited; output: %q", got)
	}
}

func TestCommandAuthenticator_EnvVarsArePassedNotInterpolated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	// User contains a shell metacharacter — `; rm -rf /`. If the proxy
	// interpolated into the command string the test runner would be in
	// trouble. With env var passing the user value is opaque to sh.
	auth := NewCommandAuthenticator(`echo "user=$QUERYCOP_BACKEND_USER host=$QUERYCOP_BACKEND_HOST"`, 5*time.Second)
	dangerousUser := "alice; touch /tmp/querycop-injection-test"
	got, err := auth.ResolvePassword(context.Background(), dangerousUser, "db")
	if err != nil {
		t.Fatalf("ResolvePassword: %v", err)
	}
	wantSubstr := "user=" + dangerousUser
	if !strings.Contains(got, wantSubstr) {
		t.Errorf("env did not pass through verbatim: got %q, want substring %q", got, wantSubstr)
	}
	if !strings.Contains(got, "host=db") {
		t.Errorf("host env did not pass: got %q", got)
	}
}

// CDB-3 #92 review P2#2 follow-up: confirm the truncation logic itself
// still bounds stderr to 256 bytes — exercised via truncateForLog directly
// since the error string no longer carries stderr (the unit test of the
// helper is in TestTruncateForLog).
//
// The slog.Warn log line that DOES carry stderr is asserted to exist by
// integration tests that use a custom slog handler; that's overkill for
// the unit suite, so we just pin the helper's bound here.
func TestCommandAuthenticator_StderrLoggedSeparatelyNotInError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix sh syntax")
	}
	auth := NewCommandAuthenticator(`printf "secret-leak-attempt" >&2; exit 1`, 5*time.Second)
	_, err := auth.ResolvePassword(context.Background(), "u", "h")
	if err == nil {
		t.Fatal("expected error")
	}
	// The returned error must NOT include the stderr content — protects
	// against accidental token leakage when callers log the error.
	if strings.Contains(err.Error(), "secret-leak-attempt") {
		t.Errorf("returned error contains stderr content: %q. "+
			"Token-confidentiality contract: stderr lives in slog.Warn only, not in the error value.", err.Error())
	}
}

// ---------------------------------------------------------------------------
// truncateForLog: the helper itself, since the test above exercises it via
// command stderr — pin the unit-level behavior explicitly.
// ---------------------------------------------------------------------------

func TestTruncateForLog(t *testing.T) {
	tests := []struct {
		name string
		s    string
		n    int
		want string
	}{
		{name: "short string passthrough", s: "hello", n: 10, want: "hello"},
		{name: "exactly n bytes passthrough", s: "abcde", n: 5, want: "abcde"},
		{name: "one byte over → truncate", s: "abcdef", n: 5, want: "abcde…"},
		{name: "empty string", s: "", n: 5, want: ""},
		{name: "zero n always truncates non-empty", s: "abc", n: 0, want: "…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := truncateForLog(tt.s, tt.n); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// mockAuthenticator: in-memory Authenticator for tests that exercise the PG
// and MySQL token-injection paths without needing a real shell command.
// ---------------------------------------------------------------------------

type mockAuthenticator struct {
	token    string
	err      error
	gotUser  string
	gotHost  string
	calls    int
}

func (m *mockAuthenticator) ResolvePassword(_ context.Context, user, host string) (string, error) {
	m.calls++
	m.gotUser = user
	m.gotHost = host
	if m.err != nil {
		return "", m.err
	}
	return m.token, nil
}

// staticErr is a tiny sentinel for the mock-error path.
var errMockAuthFailed = errors.New("simulated mint failure")

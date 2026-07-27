package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Authenticator mints a fresh backend password (typically a short-lived IAM
// token) for the proxy to substitute into the auth handshake. CDB-3 ships
// CommandAuthenticator as the only implementation — operators wire any
// token source (aws / gcloud / az CLIs, custom helpers, Workload Identity
// glue) through a shell command. Inline SigV4 / SDK-backed authenticators
// are intentionally deferred (CDB-0 Q3) so Querycop stays free of cloud
// SDKs and Workload-Identity-aware below the proxy.
//
// The interface takes an explicit context so callers can wire a deadline
// per backend connection. user / host arrive separately rather than as a
// formatted DSN — providers consume them through env vars
// (QUERYCOP_BACKEND_USER, QUERYCOP_BACKEND_HOST) rather than via shell
// interpolation, which would be an injection hazard.
type Authenticator interface {
	// ResolvePassword returns the password the proxy should substitute
	// into the backend auth exchange for this connection. user / host
	// are advisory — the implementation may ignore them (e.g. a static
	// token) or hand them to the mint command via env.
	//
	// Implementations MUST NOT include the returned token in any log
	// statement they emit. Token confidentiality is the contract.
	ResolvePassword(ctx context.Context, user, host string) (string, error)
}

// CommandAuthenticator shells out to a configured command per connection
// to mint a backend password. Decisions baked in (CDB-3 review of #91
// follow-up notes):
//
//   - stdout is trimmed of leading/trailing whitespace (`strings.TrimSpace`)
//     before being treated as the token; empty trimmed stdout is an error.
//     This matches how `aws rds generate-db-auth-token` and `gcloud sql
//     generate-login-token` emit a single line with a trailing newline.
//   - timeout defaults to 10 seconds. Connection setup pauses for at most
//     that long while we wait for `aws sts assume-role-with-web-identity`
//     or similar to land.
//   - on non-zero exit / non-empty stderr, the stderr is truncated to a
//     bounded length (256 bytes) and logged. The token itself is never
//     logged.
//   - inputs (user / host) flow into the command via env vars
//     QUERYCOP_BACKEND_USER and QUERYCOP_BACKEND_HOST. Operators reference
//     them as `$QUERYCOP_BACKEND_USER` inside their shell command. We do
//     NOT do `fmt.Sprintf` interpolation into the command string — that
//     would be an injection-style hazard if `user` ever contained shell
//     metacharacters.
//   - the command runs in the OS shell so operators can pipe / chain
//     (`aws … | jq -r .Token`). On Windows we use `cmd /C` so this works
//     on operator-installed runners without extra shell setup; everywhere
//     else we use `sh -c`.
type CommandAuthenticator struct {
	cmd     string
	timeout time.Duration
}

// NewCommandAuthenticator constructs a CommandAuthenticator. An empty cmd
// returns nil so call sites can pattern-match `if auth == nil { skip }`
// without an explicit "is it configured" boolean elsewhere.
func NewCommandAuthenticator(cmd string, timeout time.Duration) *CommandAuthenticator {
	if cmd == "" {
		return nil
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &CommandAuthenticator{cmd: cmd, timeout: timeout}
}

// ResolvePassword executes the configured command with QUERYCOP_BACKEND_USER
// and QUERYCOP_BACKEND_HOST set in the environment and returns the trimmed
// stdout as the token.
//
// Error contract: the returned error wraps the underlying cause and is safe
// to log — it never contains the token. stderr from the command is
// truncated and folded into the error message so operators can diagnose
// without surfacing potentially sensitive intermediate state.
func (c *CommandAuthenticator) ResolvePassword(ctx context.Context, user, host string) (string, error) {
	if c == nil {
		return "", errors.New("CommandAuthenticator is nil")
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	cmd := newShellCommand(ctx, c.cmd)
	// CDB-3 #92 review P1#1: cmd.Env must be `append(os.Environ(), ...)`,
	// NOT `append(cmd.Env, ...)` which evaluates to append(nil, ...) and
	// hands the child JUST our two vars. As soon as cmd.Env is non-nil
	// Go uses it verbatim — AWS_PROFILE / AWS_REGION /
	// GOOGLE_APPLICATION_CREDENTIALS / PATH / HOME all disappear, which
	// is exactly what aws / gcloud / az need to find credentials. The
	// previous comment claimed exec falls back to os.Environ() when env
	// is set explicitly; that's only true when env IS nil, not when it's
	// a non-nil but possibly empty slice.
	cmd.Env = append(os.Environ(),
		"QUERYCOP_BACKEND_USER="+user,
		"QUERYCOP_BACKEND_HOST="+host,
	)
	// WaitDelay bounds the post-context-cancel grace period for the I/O
	// drain. Without it, if the configured command spawns a grandchild
	// (e.g. `sh -c "aws rds … | jq"`) the grandchild holds the stdout
	// pipe open even after sh is killed, and cmd.Wait blocks
	// indefinitely. 500ms is generous: in practice the child cleans up
	// in microseconds; this is a safety net.
	cmd.WaitDelay = 500 * time.Millisecond

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		// CDB-3 #92 review (round 2): the WARN log only describes the
		// exit; stderr BODY is gated behind DEBUG. Rationale: a token
		// confidentiality contract that "never logs the token" can't be
		// satisfied by including stderr at WARN — a misbehaving helper
		// could echo the token to stderr and we'd log 256 bytes of it.
		//
		// Default-on observability: exit status / timeout / which user
		// / which host. Enough to know "the IAM auth mint failed for
		// alice connecting to db.example.com". For full diagnosis the
		// operator sets log level to DEBUG, which is the same gate
		// already used for other security-sensitive details across
		// Querycop (token payloads in webhook deliveries, e.g.).
		//
		// The returned error continues to carry ONLY the exec-level
		// diagnosis (no stderr), so error chains that callers re-log
		// at INFO/WARN don't accidentally surface stderr either.
		errStderr := truncateForLog(stderr.String(), 256)
		if ctx.Err() == context.DeadlineExceeded {
			slog.Warn("backend token command timed out",
				slog.String("user", user),
				slog.String("host", host),
				slog.Duration("timeout", c.timeout))
			if errStderr != "" {
				slog.Debug("backend token command stderr (truncated to 256 bytes)",
					slog.String("stderr", errStderr),
					slog.String("user", user),
					slog.String("host", host))
			}
			return "", fmt.Errorf("backend token command timed out after %s", c.timeout)
		}
		slog.Warn("backend token command failed",
			slog.String("user", user),
			slog.String("host", host),
			slog.String("error", err.Error()))
		if errStderr != "" {
			slog.Debug("backend token command stderr (truncated to 256 bytes)",
				slog.String("stderr", errStderr),
				slog.String("user", user),
				slog.String("host", host))
		}
		return "", fmt.Errorf("backend token command failed: %w", err)
	}

	token := strings.TrimSpace(stdout.String())
	if token == "" {
		// Don't log stderr at INFO here — it may contain the token if
		// the command wrote to the wrong stream. The error string is
		// the caller's choice to log.
		return "", errors.New("backend token command produced empty output after trim")
	}

	// Sanity slog (token NEVER included). At INFO so operators can see
	// per-connection auth wiring is alive without DEBUG noise.
	slog.Info("backend token command completed",
		slog.String("user", user),
		slog.String("host", host),
		slog.Duration("elapsed_cap", c.timeout))

	return token, nil
}

// newShellCommand returns an *exec.Cmd that runs `cmd` in the operator's
// shell. Split out to keep the platform-specific shell-invocation logic
// in one place — Windows uses cmd.exe /C, everything else uses sh -c.
//
// We pass the command as a SINGLE shell argument so the operator can use
// pipelines, command substitution, and quoting as in any shell script.
// We do NOT interpolate per-connection inputs into the command string —
// those flow via env vars (see ResolvePassword above) precisely because
// shell interpolation of arbitrary user / host strings would be an
// injection hazard.
func newShellCommand(ctx context.Context, cmd string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd.exe", "/C", cmd) //nolint:gosec // operator-supplied command is the point
	}
	return exec.CommandContext(ctx, "sh", "-c", cmd) //nolint:gosec // operator-supplied command is the point
}

// truncateForLog clips a string to at most n bytes (UTF-8 byte boundaries
// are NOT enforced — we're logging command stderr verbatim and a
// half-character is acceptable in a diagnostic). Appends "…" when
// truncation occurred so operators know the output was clipped.
func truncateForLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

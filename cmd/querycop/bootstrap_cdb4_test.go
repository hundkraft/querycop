package main

// CDB-4: bootstrap-side tests for the backend pooler awareness flag.
//
// buildBackendPooler is the success-path entry point: given a runtimeConfig
// it returns the parsed proxy.PoolerMode and emits a startup log line.
// The error path calls os.Exit(1) so it's covered separately via the
// proxy.ParsePoolerMode unit tests; here we focus on the
// runtimeConfig → log line bridge and the silent-default contract.

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/hundkraft/querycop/pkg/proxy"
)

// withCapturedLogs swaps slog's default logger for one writing to buf for
// the duration of fn. It restores the previous default afterwards so other
// tests aren't affected by log-routing changes.
func withCapturedLogs(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(prev)
	fn()
	return buf.String()
}

func TestBuildBackendPooler_UnsetIsSilentDefault(t *testing.T) {
	// D-CDB4-a: silent default when env is unset. No "backend pooler:"
	// log line should appear — operators not behind a pooler shouldn't
	// see boilerplate at startup.
	logs := withCapturedLogs(t, func() {
		cfg := &runtimeConfig{BackendPooler: ""}
		got := buildBackendPooler(cfg)
		if got != proxy.PoolerNone {
			t.Errorf("buildBackendPooler({}) = %q, want PoolerNone", got)
		}
	})
	if strings.Contains(logs, "backend pooler:") {
		t.Errorf("unset env produced a startup log line:\n%s", logs)
	}
}

func TestBuildBackendPooler_NoneLiteralIsSilent(t *testing.T) {
	// Operators copying the literal "none" from the cookbook example
	// must get the same silent treatment as an unset env.
	logs := withCapturedLogs(t, func() {
		cfg := &runtimeConfig{BackendPooler: "none"}
		got := buildBackendPooler(cfg)
		if got != proxy.PoolerNone {
			t.Errorf(`buildBackendPooler({"none"}) = %q, want PoolerNone`, got)
		}
	})
	if strings.Contains(logs, "backend pooler:") {
		t.Errorf(`"none" produced a startup log line:\n%s`, logs)
	}
}

func TestBuildBackendPooler_PgBouncerTxnLogsConstraints(t *testing.T) {
	// pgbouncer-txn must log the session-mode constraint summary so
	// operators reading the startup log don't need to re-read the cookbook
	// just to recall which features are gated by transaction pooling.
	// Pin the substrings the audit doc (D-CDB4-b) committed to.
	logs := withCapturedLogs(t, func() {
		cfg := &runtimeConfig{BackendPooler: "pgbouncer-txn"}
		got := buildBackendPooler(cfg)
		if got != proxy.PoolerPgBouncerTxn {
			t.Errorf("buildBackendPooler({pgbouncer-txn}) = %q, want PoolerPgBouncerTxn", got)
		}
	})
	for _, want := range []string{
		"backend pooler: pgbouncer-txn",
		"LISTEN/NOTIFY",
		"PREPARE/EXECUTE",
		"docs/cloud-db/neon.md",
		"docs/cloud-db/supabase.md",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("startup log missing %q; full output:\n%s", want, logs)
		}
	}
}

func TestBuildBackendPooler_PgBouncerSessionLogsTopology(t *testing.T) {
	logs := withCapturedLogs(t, func() {
		cfg := &runtimeConfig{BackendPooler: "pgbouncer-session"}
		got := buildBackendPooler(cfg)
		if got != proxy.PoolerPgBouncerSession {
			t.Errorf("buildBackendPooler({pgbouncer-session}) = %q, want PoolerPgBouncerSession", got)
		}
	})
	if !strings.Contains(logs, "backend pooler: pgbouncer-session") {
		t.Errorf("startup log missing pgbouncer-session topology line:\n%s", logs)
	}
	if !strings.Contains(logs, "docs/cloud-db/supabase.md") {
		t.Errorf("startup log missing supabase cookbook cross-link:\n%s", logs)
	}
}

func TestBuildBackendPooler_VitessLogsTopology(t *testing.T) {
	logs := withCapturedLogs(t, func() {
		cfg := &runtimeConfig{BackendPooler: "vitess"}
		got := buildBackendPooler(cfg)
		if got != proxy.PoolerVitess {
			t.Errorf("buildBackendPooler({vitess}) = %q, want PoolerVitess", got)
		}
	})
	if !strings.Contains(logs, "backend pooler: vitess") {
		t.Errorf("startup log missing vitess topology line:\n%s", logs)
	}
	if !strings.Contains(logs, "docs/cloud-db/planetscale.md") {
		t.Errorf("startup log missing planetscale cookbook cross-link:\n%s", logs)
	}
}

package proxy

import (
	"strings"
	"testing"
)

func TestParsePoolerMode_AcceptedValues(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want PoolerMode
	}{
		{"empty string → none", "", PoolerNone},
		{"literal none", "none", PoolerNone},
		{"pgbouncer-txn", "pgbouncer-txn", PoolerPgBouncerTxn},
		{"pgbouncer-session", "pgbouncer-session", PoolerPgBouncerSession},
		{"vitess", "vitess", PoolerVitess},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePoolerMode(tc.in)
			if err != nil {
				t.Fatalf("ParsePoolerMode(%q) returned error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("ParsePoolerMode(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestParsePoolerMode_RejectsUnknownValues(t *testing.T) {
	// Locks D-CDB4-b (typo fail-fast) and D-CDB4-c (unknown value
	// handling) from internal documentation
	rejected := []string{
		"pgbouncer-transaction", // long form is not accepted
		"pgbouncer-tx",          // shorter typo
		"PgBouncer-Txn",         // mixed case is not accepted (case-sensitive)
		"PGBOUNCER-TXN",         // upper case is not accepted
		"rds-proxy",             // provider-name guesses are not accepted
		"supavisor",             // ditto
		"transaction",           // bare mode without engine prefix
		"session",               // ditto
		"  pgbouncer-txn  ",     // trimming is deliberately NOT done — operators get a clear error
	}
	for _, in := range rejected {
		in := in
		t.Run(in, func(t *testing.T) {
			got, err := ParsePoolerMode(in)
			if err == nil {
				t.Fatalf("ParsePoolerMode(%q) = %q, want error", in, got)
			}
			if !strings.Contains(err.Error(), "accepted: none, pgbouncer-txn, pgbouncer-session, vitess") {
				t.Errorf("error %q must list accepted values for operator triage", err.Error())
			}
			if !strings.Contains(err.Error(), "GATEKEEPER_BACKEND_POOLER") {
				t.Errorf("error %q must reference the env var name", err.Error())
			}
		})
	}
}

func TestParsePoolerMode_PoolerNoneZeroValue(t *testing.T) {
	// Library embedders that leave Config.BackendPooler unset get the
	// zero value, which must be PoolerNone. Pins D-CDB4-f.
	var zero PoolerMode
	if zero != PoolerNone {
		t.Fatalf("PoolerMode zero value = %q, want %q (PoolerNone)", zero, PoolerNone)
	}
}

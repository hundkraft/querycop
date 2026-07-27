package proxy

import "fmt"

// PoolerMode is the topology hint for the backend pooler that sits
// between Querycop and the database. Set via the GATEKEEPER_BACKEND_POOLER
// env var; defaults to PoolerNone.
//
// CDB-4 surfaces the flag as an observability + startup-log signal only.
// Querycop does NOT parse client SQL to enforce pool-mode constraints
// (e.g. it does not reject LISTEN against a pgbouncer-txn instance) —
// the pool layer is the right enforcer; double-error is worse than
// letting the pool's own message reach the client.
type PoolerMode string

const (
	// PoolerNone preserves pre-CDB-4 behavior: no pooler-aware logging,
	// no startup warning. Selected when GATEKEEPER_BACKEND_POOLER is
	// unset or set to "none".
	PoolerNone PoolerMode = ""

	// PoolerPgBouncerTxn covers PgBouncer in pool_mode=transaction and
	// the cloud equivalents: Neon's -pooler endpoint, Supabase Supavisor
	// on port 6543, AWS RDS Proxy in transaction mode. Session-bound
	// state (LISTEN/NOTIFY, advisory locks, temp tables across COMMIT,
	// SQL-level PREPARE/EXECUTE, session GUCs) does not persist across
	// statements through this pooler.
	PoolerPgBouncerTxn PoolerMode = "pgbouncer-txn"

	// PoolerPgBouncerSession covers PgBouncer in pool_mode=session and
	// Supabase Supavisor on port 5432. Behaves identically to direct
	// connections for session features, but the distinct value lets
	// operators tag the topology in their startup logs / future
	// observability hooks.
	PoolerPgBouncerSession PoolerMode = "pgbouncer-session"

	// PoolerVitess covers PlanetScale and any other Vitess-fronted
	// MySQL deployment. Vitess enforces routing-key rules and rewrites
	// some SQL; the cookbook documents the surface. CDB-4 only logs
	// the topology.
	PoolerVitess PoolerMode = "vitess"
)

// ParsePoolerMode converts the env-var string to a PoolerMode. Accepts
// the empty string and "none" as synonyms for PoolerNone (operators
// often copy the literal "none" from the cookbook example).
//
// Returns an error for any other value, including near-misses like
// "pgbouncer-transaction" or upper-cased variants — fail-fast at
// startup so a typo doesn't silently fall back to PoolerNone.
func ParsePoolerMode(s string) (PoolerMode, error) {
	switch s {
	case "", "none":
		return PoolerNone, nil
	case "pgbouncer-txn":
		return PoolerPgBouncerTxn, nil
	case "pgbouncer-session":
		return PoolerPgBouncerSession, nil
	case "vitess":
		return PoolerVitess, nil
	default:
		return "", fmt.Errorf("invalid GATEKEEPER_BACKEND_POOLER %q "+
			"(accepted: none, pgbouncer-txn, pgbouncer-session, vitess)", s)
	}
}

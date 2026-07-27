package ai

import "strings"

// StaticAnalyzer is the deterministic, always-on rule-based fallback
// used by TrackedAnalyzer when the AI quota is exhausted
// (ENTITLEMENTS-4-D).
//
// Goal: return a sane non-zero risk score for obviously dangerous SQL
// while staying conservative on reads. NEVER returns an error — per
// docs/entitlements.md §7.4 the proxy must not block on AI quota
// issues. Reusable as a Community-grade scorer when AI is disabled
// outright.
//
// Heuristics are intentionally minimal and deterministic. The point
// is consistency, not cleverness — operators and CI need to reproduce
// the same RiskReport for the same input, every time.
type StaticAnalyzer struct{}

// NewStaticAnalyzer returns a ready-to-use StaticAnalyzer. The struct
// is empty so the constructor exists only for symmetry with the rest
// of pkg/ai.
func NewStaticAnalyzer() *StaticAnalyzer {
	return &StaticAnalyzer{}
}

const staticReason = "static rule-based fallback (AI quota exhausted)"

// AnalyzeSQL returns a deterministic RiskReport. The error return is
// always nil — see the type doc.
func (s *StaticAnalyzer) AnalyzeSQL(query string) (RiskReport, error) {
	// Pad with surrounding spaces so " DROP " / " WHERE " etc. behave
	// like word-boundary matches without the cost of regex compilation.
	upper := " " + strings.ToUpper(query) + " "

	// 1. DDL / permission changes — universally high risk.
	for _, kw := range []string{
		" DROP ", " TRUNCATE ", " ALTER ", " CREATE ", " GRANT ", " REVOKE ",
	} {
		if strings.Contains(upper, kw) {
			return RiskReport{
				Score:  90,
				Reason: staticReason + " — DDL or permission change detected",
			}, nil
		}
	}

	// 2. Suspicious function calls (time-based injection signal).
	if strings.Contains(upper, "PG_SLEEP") {
		return RiskReport{
			Score:  85,
			Reason: staticReason + " — suspicious function call (pg_sleep)",
		}, nil
	}

	// 3. DELETE / UPDATE without WHERE.
	hasWhere := strings.Contains(upper, " WHERE ")
	if strings.Contains(upper, " DELETE ") && !hasWhere {
		return RiskReport{
			Score:  85,
			Reason: staticReason + " — DELETE without WHERE",
		}, nil
	}
	if strings.Contains(upper, " UPDATE ") && !hasWhere {
		return RiskReport{
			Score:  85,
			Reason: staticReason + " — UPDATE without WHERE",
		}, nil
	}

	// 4. Multiple statements (potential injection / unintended fan-out).
	// Trim a trailing single semicolon (well-formed single statement)
	// before checking — only an internal `;` indicates batching.
	trimmed := strings.TrimRight(query, " \t\r\n;")
	if strings.Contains(trimmed, ";") {
		return RiskReport{
			Score:  60,
			Reason: staticReason + " — multiple statements",
		}, nil
	}

	// 5. SELECT * — medium (information leak / accidental scan).
	if strings.Contains(upper, " SELECT * ") || strings.Contains(upper, " SELECT *,") {
		return RiskReport{
			Score:  40,
			Reason: staticReason + " — SELECT * (full row exposure)",
		}, nil
	}

	// 6. Default: neither obviously safe nor obviously risky. We have
	// less context than the AI scorer, so stay cautious — non-zero so
	// downstream auto-approve thresholds don't accidentally pass
	// everything through during a quota exhaustion window.
	return RiskReport{
		Score:  30,
		Reason: staticReason + " — pattern not flagged",
	}, nil
}

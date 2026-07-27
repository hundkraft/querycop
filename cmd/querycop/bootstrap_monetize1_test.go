package main

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/license"
)

// TestHeartbeatEndpoint pins the MONETIZE-1 default-on matrix: paid Pro
// phones home by default, everything else keeps the historical opt-in
// behavior, and the "off" sentinel always wins (the escape hatch for
// air-gapped paid-Pro deployments that would otherwise burn the offline
// grace and silently downgrade).
func TestHeartbeatEndpoint(t *testing.T) {
	paidPro := license.Status{Valid: true, Tier: license.TierPro}
	trialPro := license.Status{Valid: true, Tier: license.TierPro, IsTrial: true}
	community := license.Status{Valid: true, Tier: license.TierCommunity}
	enterprise := license.Status{Valid: true, Tier: license.TierEnterprise}

	cases := []struct {
		name    string
		env     string
		status  license.Status
		wantURL string
		wantOn  bool
	}{
		{"paid pro defaults on", "", paidPro, defaultPaidHeartbeatURL, true},
		{"trial pro stays off", "", trialPro, "", false},
		{"community stays off", "", community, "", false},
		{"enterprise stays off", "", enterprise, "", false},
		{"explicit url wins for any tier", "https://hb.example.com/v1", community, "https://hb.example.com/v1", true},
		{"explicit url for paid pro", "https://hb.example.com/v1", paidPro, "https://hb.example.com/v1", true},
		{"off sentinel beats paid default", "off", paidPro, "", false},
		{"sentinel is case-insensitive", "DISABLED", paidPro, "", false},
		{"sentinel none", "none", paidPro, "", false},
		{"sentinel survives whitespace", "  off  ", paidPro, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url, on := heartbeatEndpoint(tc.env, tc.status)
			if url != tc.wantURL || on != tc.wantOn {
				t.Errorf("heartbeatEndpoint(%q, tier=%s trial=%v) = (%q, %v), want (%q, %v)",
					tc.env, tc.status.Tier, tc.status.IsTrial, url, on, tc.wantURL, tc.wantOn)
			}
		})
	}
}

//go:build !pro

package proxy

import "testing"

// OSS-SPLIT S1 PR3: Community side of the MySQLSupported() build-gate seam.
// The Pro counterpart (proxy_mysql_test.go::TestMySQLSupported_Pro) asserts
// the opposite. Whichever tag the test binary is built with, exactly one of
// these runs and pins that build's answer — which is what cmd/querycop's
// validateDBType relies on to reject DBType=mysql at startup on a Community
// binary.
func TestMySQLSupported_Community(t *testing.T) {
	if MySQLSupported() {
		t.Fatal("community build: MySQLSupported() must return false")
	}
}

//go:build !pro

package main

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/proxy"
)

// OSS-SPLIT S1 PR3: Community side of the validateDBType build gate. On the
// Community build proxy.MySQLSupported() must be false so validateDBType
// rejects DBType=mysql at startup (os.Exit(1)) regardless of the license —
// a Pro license token embedded in a Community binary must NOT let mysql
// through to a connection-time failure. The exit path itself needs a
// subprocess harness; this pins the seam value the gate branches on.
func TestMySQLSupportedSeam_Community(t *testing.T) {
	if proxy.MySQLSupported() {
		t.Fatal("community build: proxy.MySQLSupported() must be false so validateDBType rejects DBType=mysql at startup")
	}
}

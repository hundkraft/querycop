//go:build !pro

package proxy

import (
	"errors"
	"net"
	"sync"
)

// OSS-SPLIT S1 PR3: MySQL handshake / relay seam (Community stub).
//
// The Community build carries no MySQL wire-protocol code — the three seams
// here mirror the signatures of the Pro implementations in proxy_mysql.go but
// reference no MySQL symbol, so the Community binary's symbol table is free of
// any mysql* function (verified with `go tool nm`).
//
// In normal operation these stubs are unreachable: cmd/querycop's
// validateDBType calls MySQLSupported() and rejects DBType=mysql at startup on
// a Community binary, so handleConnection never takes the MySQL branch. The
// stubs exist purely so the shared proxy.go compiles, and they fail safe if
// ever reached (e.g. a library embedder that constructs a Proxy with
// DBType=mysql directly, bypassing the bootstrap gate).

// errMySQLNotSupported is returned by the Community handshake stub. The
// startup gate in cmd/querycop should make this unreachable for the official
// binary; embedders constructing a Proxy{DBType:"mysql"} directly get a clear
// error rather than a confusing partial relay.
var errMySQLNotSupported = errors.New("MySQL support requires the official Pro build; this Community binary only speaks PostgreSQL")

// MySQLSupported reports whether this build includes MySQL wire-protocol
// support. The Community build returns false (the Pro build in proxy_mysql.go
// returns true). cmd/querycop's validateDBType uses this to reject
// DBType=mysql at startup, independent of the license claims.
func MySQLSupported() bool { return false }

// handleMySQLHandshake is the Community stub: it always fails closed. The
// caller logs the error and abandons the connection — there is no MySQL
// handshake code in this build to fall through to.
func (p *Proxy) handleMySQLHandshake(clientConn, backendConn net.Conn, interceptor Interceptor, clientAddr string) (net.Conn, Interceptor, error) {
	return nil, nil, errMySQLNotSupported
}

// startMySQLRelay is the Community stub. It performs no relay; it only
// releases the two WaitGroup tokens the caller added (wg.Add(2)) and closes
// both conns so handleConnection's wg.Wait() doesn't block. Unreachable in
// practice because handleMySQLHandshake already failed the connection before
// the relay phase.
func (p *Proxy) startMySQLRelay(wg *sync.WaitGroup, clientConn, backendConn net.Conn, interceptor Interceptor) {
	clientConn.Close()
	backendConn.Close()
	wg.Done()
	wg.Done()
}

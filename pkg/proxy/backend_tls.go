package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"
)

// BackendTLSMode mirrors libpq's sslmode values.
// See https://www.postgresql.org/docs/current/libpq-ssl.html#LIBPQ-SSL-SSLMODE-STATEMENTS
type BackendTLSMode string

const (
	// BackendTLSDisable does not attempt TLS to the backend. Plain TCP only.
	BackendTLSDisable BackendTLSMode = "disable"

	// BackendTLSPrefer attempts TLS but falls back to plaintext if the backend
	// declines (replies 'N' to SSLRequest). This is the libpq default and the
	// CDB-1 default for PostgreSQL.
	BackendTLSPrefer BackendTLSMode = "prefer"

	// BackendTLSRequire mandates TLS but does not verify the certificate. Use
	// only on trusted networks where MITM is not a concern (rare in cloud).
	BackendTLSRequire BackendTLSMode = "require"

	// BackendTLSVerifyCA verifies that the server certificate chains to a
	// trusted CA. Does NOT verify the certificate hostname. The CA file
	// (BackendTLSConfig.CAFile) MUST be set; CDB-1 deliberately does not fall
	// back to the system root pool when CAFile is empty — that would silently
	// degrade trust across deployments. Operators wanting system roots must
	// set BackendTLSVerifyFull and feed an explicit path containing the
	// system bundle (or set Mode=require, accepting no verification).
	BackendTLSVerifyCA BackendTLSMode = "verify-ca"

	// BackendTLSVerifyFull verifies both the certificate chain AND the
	// hostname. The hostname comes from ServerName when set, otherwise it is
	// derived from the host portion of BackendAddr. IP-literal hosts cannot
	// satisfy hostname verification unless the certificate contains an IP
	// SAN — this returns a clear validation error at config time.
	BackendTLSVerifyFull BackendTLSMode = "verify-full"
)

// BackendTLSConfig governs the proxy→backend TLS handshake. A nil pointer on
// proxy.Config.BackendTLS preserves pre-CDB-1 behavior (plain TCP backend dial,
// no SSLRequest). Bootstrap populates the field from GATEKEEPER_BACKEND_TLS_*
// env vars; library embedders explicitly opt in.
type BackendTLSConfig struct {
	Mode       BackendTLSMode
	CAFile     string // PEM file with one or more PEM CERTIFICATE blocks.
	ServerName string // SNI / hostname-verification override.
}

// Validate enforces config-level invariants that do not depend on the
// backend address (mode-name, CA-file-set-when-required). Bootstrap calls
// this first; library embedders should too.
//
// Rationale for each rule is on the matching test case in
// backend_tls_test.go::TestBackendTLSConfig_Validate.
//
// For full startup fail-fast (CA file actually readable, PEM blocks valid,
// hostname not an IP literal in verify-full mode), call ValidateForBackend
// AFTER Validate. The two-step split exists because Validate only needs the
// config struct, whereas the backend-address-dependent checks (IP literal,
// derived ServerName) need to know the dial target.
func (c *BackendTLSConfig) Validate() error {
	if c == nil {
		return nil // nil means "skip backend TLS entirely" — that's valid.
	}
	switch c.Mode {
	case BackendTLSDisable, BackendTLSPrefer, BackendTLSRequire:
		// no further config requirements
	case BackendTLSVerifyCA, BackendTLSVerifyFull:
		if c.CAFile == "" {
			return fmt.Errorf("backend TLS mode %q requires GATEKEEPER_BACKEND_TLS_CA_FILE to be set "+
				"(implicit system root pool is deliberately not supported — set CAFile to an explicit "+
				"bundle, or use mode=require if certificate verification is intentionally skipped)", c.Mode)
		}
	default:
		return fmt.Errorf("backend TLS mode %q is invalid (valid: disable | prefer | require | verify-ca | verify-full)", c.Mode)
	}
	return nil
}

// ValidateForBackend runs the full startup fail-fast check including the
// pieces that depend on knowing the backend address — CA file readability,
// PEM block validity, and the verify-full + IP-literal hostname rejection.
// Internally it builds the tls.Config and discards the result; per-dial
// rebuilds inside negotiateBackendTLS pay for a fresh CA file read, which
// is also the mechanism that lets operators rotate CAs without restart.
//
// Bootstrap calls Validate first (cheap, address-independent) and then
// ValidateForBackend once the backend address is resolved. A bad CA path,
// empty/garbage PEM, or IP-literal verify-full target will abort startup
// rather than waiting for the first backend connection to surface the
// error.
func (c *BackendTLSConfig) ValidateForBackend(backendAddr string) error {
	if c == nil || c.Mode == BackendTLSDisable {
		return nil
	}
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := c.toTLSConfig(backendAddr)
	return err
}

// resolveServerName returns the hostname that TLS hostname verification will
// be checked against. The explicit ServerName field wins; otherwise the host
// portion of backendAddr is used. Returns an empty string when there's no
// usable name (caller must surface that as an error in verify-full mode).
func (c *BackendTLSConfig) resolveServerName(backendAddr string) string {
	if c.ServerName != "" {
		return c.ServerName
	}
	host, _, err := net.SplitHostPort(backendAddr)
	if err != nil {
		return ""
	}
	return host
}

// isIPLiteral returns true when the host string is a bare IP literal.
// PostgreSQL servers can include an IP SAN in their certificate but it's
// unusual outside private networks; verify-full against an IP literal is
// almost certainly a misconfiguration, so we surface it explicitly.
func isIPLiteral(host string) bool {
	if host == "" {
		return false
	}
	// Strip brackets from IPv6 literals like "[::1]".
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return net.ParseIP(host) != nil
}

// toTLSConfig builds a *tls.Config from the mode and trust material.
// backendAddr is the dial target (host:port); it's used as the SNI fallback
// when ServerName is not set explicitly.
//
// Returns nil, nil when Mode == disable (caller must not attempt TLS).
// Returns an error for verify-full against an IP literal without explicit
// ServerName, for unreadable CA files, and for malformed CA PEM blobs.
func (c *BackendTLSConfig) toTLSConfig(backendAddr string) (*tls.Config, error) {
	if c == nil || c.Mode == BackendTLSDisable {
		return nil, nil //nolint:nilnil // intentional: "no TLS config, skip TLS"
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	serverName := c.resolveServerName(backendAddr)

	switch c.Mode {
	case BackendTLSPrefer, BackendTLSRequire:
		// No verification (prefer keeps libpq parity; require is a deliberate
		// "encrypt-but-don't-trust" choice for trusted networks).
		cfg.InsecureSkipVerify = true //nolint:gosec // documented: mode require/prefer skips verification by design
		// Still set ServerName so SNI works for endpoints that route based on
		// it (e.g. Neon compute routing).
		cfg.ServerName = serverName

	case BackendTLSVerifyCA:
		// Verify chain, skip hostname. Go doesn't expose "skip name only" via
		// a flag, so we set InsecureSkipVerify=true + a custom
		// VerifyPeerCertificate that re-runs chain validation without the
		// DNSName check.
		roots, err := loadRoots(c.CAFile)
		if err != nil {
			return nil, err
		}
		cfg.InsecureSkipVerify = true //nolint:gosec // documented: verify-ca skips hostname check, chain still verified below
		cfg.ServerName = serverName
		cfg.VerifyPeerCertificate = verifyChainOnly(roots)

	case BackendTLSVerifyFull:
		if serverName == "" {
			return nil, errors.New("backend TLS mode verify-full requires a hostname for verification, but " +
				"GATEKEEPER_BACKEND_TLS_SERVER_NAME is empty and the backend host could not be derived from " +
				"the address")
		}
		if isIPLiteral(serverName) {
			return nil, fmt.Errorf("backend TLS mode verify-full cannot validate hostname against IP literal %q — "+
				"set GATEKEEPER_BACKEND_TLS_SERVER_NAME to the DNS name on the certificate, or use mode=verify-ca "+
				"if hostname verification is intentionally skipped", serverName)
		}
		roots, err := loadRoots(c.CAFile)
		if err != nil {
			return nil, err
		}
		cfg.ServerName = serverName
		cfg.RootCAs = roots
		// InsecureSkipVerify defaults to false → Go does full chain + hostname.
	}

	return cfg, nil
}

// loadRoots reads a PEM file and returns it as an *x509.CertPool. Returns a
// clear error when the file is unreadable or contains no valid CERTIFICATE
// blocks, so misconfiguration doesn't silently fall back to "no trust".
func loadRoots(caFile string) (*x509.CertPool, error) {
	pemData, err := os.ReadFile(caFile) //nolint:gosec // path is operator-supplied
	if err != nil {
		return nil, fmt.Errorf("read backend TLS CA file %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("backend TLS CA file %q contained no valid PEM CERTIFICATE blocks", caFile)
	}
	return pool, nil
}

// verifyChainOnly builds a VerifyPeerCertificate callback that runs full
// chain validation but omits the DNS name check. Used for verify-ca mode.
func verifyChainOnly(roots *x509.CertPool) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("backend TLS: server presented no certificates")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("backend TLS: parse leaf certificate: %w", err)
		}
		intermediates := x509.NewCertPool()
		for _, der := range rawCerts[1:] {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("backend TLS: parse intermediate certificate: %w", err)
			}
			intermediates.AddCert(cert)
		}
		_, err = leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			// DNSName left empty → hostname check is skipped.
		})
		if err != nil {
			return fmt.Errorf("backend TLS: chain verification failed: %w", err)
		}
		return nil
	}
}

// sslRequestPacket is the on-the-wire bytes the proxy sends to the backend to
// ask "do you support TLS?". Length(4) || Code(4) = total 8 bytes. The magic
// code value is fixed per PostgreSQL protocol (80877103 = 0x04D2162F).
//
// Constant rather than computed each call — easier to assert byte-by-byte in
// tests.
var sslRequestPacket = func() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 8)        // length, including itself
	binary.BigEndian.PutUint32(buf[4:8], 80877103) // SSLRequest magic
	return buf
}()

// negotiateBackendTLS performs the PostgreSQL SSLRequest dance on an already-
// opened backend TCP connection and returns the connection to use for the
// rest of the session.
//
// Return contract:
//   - When BackendTLS == nil or Mode == disable: returns (conn, nil) — caller
//     uses the original TCP connection unchanged.
//   - When backend accepts ('S'): returns (tlsConn, nil); caller proceeds on
//     the TLS-upgraded socket.
//   - When backend rejects ('N') in Mode=prefer: returns (conn, nil) and logs
//     at INFO level (per design note: existing plaintext PostgreSQL deployments
//     are common, this is not an error condition). The original TCP socket is
//     still usable since SSLRequest is the very first packet.
//   - When backend rejects ('N') in Mode=require/verify-*: returns
//     (nil, error); caller must close conn.
//   - On read timeout, EOF, or any other I/O error: returns (nil, error).
//
// The 10-second deadline matches the existing backend dial timeout in
// proxy.go::handleConnection. A misbehaving backend that doesn't reply within
// that window fails fast rather than hanging the new connection.
func negotiateBackendTLS(conn net.Conn, tlsCfg *BackendTLSConfig, backendAddr string) (net.Conn, error) {
	if tlsCfg == nil || tlsCfg.Mode == BackendTLSDisable {
		return conn, nil
	}

	// Bound the SSL handshake by deadline so a stuck backend can't wedge new
	// connections. Cleared before returning.
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, fmt.Errorf("backend TLS: set deadline: %w", err)
	}
	defer func() {
		// Best-effort clear; the relay loop sets its own deadlines.
		_ = conn.SetDeadline(time.Time{})
	}()

	if _, err := conn.Write(sslRequestPacket); err != nil {
		return nil, fmt.Errorf("backend TLS: send SSLRequest: %w", err)
	}

	reply := make([]byte, 1)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("backend TLS: read SSLRequest reply: %w", err)
	}

	switch reply[0] {
	case 'S':
		// Accept → upgrade to TLS.
		stdCfg, err := tlsCfg.toTLSConfig(backendAddr)
		if err != nil {
			return nil, fmt.Errorf("backend TLS: build tls.Config: %w", err)
		}
		// Cleared the deadline above; now arm a fresh one just for the
		// handshake. Without this a slow CA chain could stall indefinitely.
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return nil, fmt.Errorf("backend TLS: set handshake deadline: %w", err)
		}
		tlsConn := tls.Client(conn, stdCfg)
		if err := tlsConn.Handshake(); err != nil {
			return nil, fmt.Errorf("backend TLS: handshake: %w", err)
		}
		// Clear deadline post-handshake; relay will set its own as needed.
		_ = tlsConn.SetDeadline(time.Time{})
		slog.Info("backend TLS upgraded",
			slog.String("backend", backendAddr),
			slog.String("mode", string(tlsCfg.Mode)))
		return tlsConn, nil

	case 'N':
		// Reject. Mode determines whether this is fatal or a soft fallback.
		if tlsCfg.Mode == BackendTLSPrefer {
			// INFO not WARN — existing plaintext deployments are common and
			// well-supported; a warning here would spam logs unnecessarily.
			slog.Info("backend declined TLS (SSLRequest 'N'); continuing in plaintext",
				slog.String("backend", backendAddr),
				slog.String("mode", string(tlsCfg.Mode)))
			return conn, nil
		}
		return nil, fmt.Errorf("backend TLS: backend declined SSLRequest ('N') but mode is %q (requires TLS)", tlsCfg.Mode)

	default:
		// Some other byte — could be a PostgreSQL ErrorResponse first byte ('E')
		// from a server too old to recognize SSLRequest (pre-7.2; basically
		// extinct in 2026). Treat as a connection failure either way.
		return nil, fmt.Errorf("backend TLS: unexpected SSLRequest reply byte 0x%02x (want 'S' or 'N')", reply[0])
	}
}

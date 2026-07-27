package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Config validation matrix — exercises every (mode, CAFile, ServerName)
// combination that Validate() can see. This is the cookbook foundation:
// CDB-5 documentation will instruct operators by mode, so every mode's
// error surface needs to be predictable.
// ---------------------------------------------------------------------------

func TestBackendTLSConfig_Validate(t *testing.T) {
	tests := []struct {
		name      string
		cfg       *BackendTLSConfig
		wantError string // substring match; empty = expect nil
	}{
		{
			name:      "nil config is valid (means skip TLS entirely)",
			cfg:       nil,
			wantError: "",
		},
		{
			name:      "disable, no other fields → ok",
			cfg:       &BackendTLSConfig{Mode: BackendTLSDisable},
			wantError: "",
		},
		{
			name:      "prefer, no other fields → ok (libpq default)",
			cfg:       &BackendTLSConfig{Mode: BackendTLSPrefer},
			wantError: "",
		},
		{
			name:      "require, no other fields → ok (encrypt but no verify)",
			cfg:       &BackendTLSConfig{Mode: BackendTLSRequire},
			wantError: "",
		},
		{
			name:      "verify-ca, CAFile empty → fail-fast",
			cfg:       &BackendTLSConfig{Mode: BackendTLSVerifyCA},
			wantError: `requires GATEKEEPER_BACKEND_TLS_CA_FILE`,
		},
		{
			name:      "verify-full, CAFile empty → fail-fast",
			cfg:       &BackendTLSConfig{Mode: BackendTLSVerifyFull},
			wantError: `requires GATEKEEPER_BACKEND_TLS_CA_FILE`,
		},
		{
			name:      "verify-ca, CAFile set → ok",
			cfg:       &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: "/tmp/ca.pem"},
			wantError: "",
		},
		{
			name:      "verify-full, CAFile + ServerName set → ok at config time",
			cfg:       &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: "/tmp/ca.pem", ServerName: "db.example.com"},
			wantError: "",
		},
		{
			name:      "empty mode → invalid",
			cfg:       &BackendTLSConfig{Mode: BackendTLSMode("")},
			wantError: "is invalid",
		},
		{
			name:      "garbage mode → invalid with valid-set hint",
			cfg:       &BackendTLSConfig{Mode: BackendTLSMode("super-secure")},
			wantError: "is invalid (valid: disable | prefer | require | verify-ca | verify-full)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantError == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tt.wantError)
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("Validate() error = %q, want substring %q", err.Error(), tt.wantError)
			}
		})
	}
}

// TestBackendTLSConfig_ValidateForBackend exercises the startup fail-fast
// path (CDB-1 P1 review fix). Validate() alone only catches config-shape
// issues; ValidateForBackend additionally surfaces:
//   - unreadable CA file
//   - invalid PEM contents
//   - verify-full + IP-literal hostname
// These are the bugs that previously made it to first-connection-time
// rather than to startup.
func TestBackendTLSConfig_ValidateForBackend(t *testing.T) {
	goodCA := writeTempCA(t)
	emptyPath := writeFile(t, "empty.pem", []byte(""))

	tests := []struct {
		name        string
		cfg         *BackendTLSConfig
		backendAddr string
		wantErr     string
	}{
		{
			name:        "nil config → ok",
			cfg:         nil,
			backendAddr: "db:5432",
			wantErr:     "",
		},
		{
			name:        "disable + bogus CA path → ok (CA never consulted)",
			cfg:         &BackendTLSConfig{Mode: BackendTLSDisable, CAFile: "/nonexistent"},
			backendAddr: "db:5432",
			wantErr:     "",
		},
		{
			name:        "prefer + no CA → ok",
			cfg:         &BackendTLSConfig{Mode: BackendTLSPrefer},
			backendAddr: "db:5432",
			wantErr:     "",
		},
		{
			name:        "verify-ca + good CA → ok",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: goodCA},
			backendAddr: "db:5432",
			wantErr:     "",
		},
		{
			name:        "verify-ca + missing CA path → fail-fast at startup",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: "/nonexistent/ca.pem"},
			backendAddr: "db:5432",
			wantErr:     "read backend TLS CA file",
		},
		{
			name:        "verify-ca + empty CA file → fail-fast at startup",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: emptyPath},
			backendAddr: "db:5432",
			wantErr:     "no valid PEM CERTIFICATE blocks",
		},
		{
			name:        "verify-full + good CA + DNS host → ok",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: goodCA, ServerName: "db.example.com"},
			backendAddr: "db.example.com:5432",
			wantErr:     "",
		},
		{
			name:        "verify-full + good CA + IP-literal host → fail-fast at startup",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: goodCA},
			backendAddr: "10.0.0.5:5432",
			wantErr:     "cannot validate hostname against IP literal",
		},
		{
			name:        "config-shape error (empty mode) still surfaces",
			cfg:         &BackendTLSConfig{Mode: BackendTLSMode("")},
			backendAddr: "db:5432",
			wantErr:     "is invalid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.ValidateForBackend(tt.backendAddr)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("ValidateForBackend() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateForBackend() = nil, want error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// resolveServerName: explicit ServerName wins; else backend host is used.
// ---------------------------------------------------------------------------

func TestBackendTLSConfig_ResolveServerName(t *testing.T) {
	tests := []struct {
		name        string
		cfg         *BackendTLSConfig
		backendAddr string
		want        string
	}{
		{
			name:        "explicit ServerName wins",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyFull, ServerName: "sni.example.com"},
			backendAddr: "10.0.0.1:5432",
			want:        "sni.example.com",
		},
		{
			name:        "derive host from backend addr",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyFull},
			backendAddr: "db.example.com:5432",
			want:        "db.example.com",
		},
		{
			name:        "malformed backend addr → empty (caller surfaces as error)",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyFull},
			backendAddr: "no-port",
			want:        "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg.resolveServerName(tt.backendAddr)
			if got != tt.want {
				t.Errorf("resolveServerName(%q) = %q, want %q", tt.backendAddr, got, tt.want)
			}
		})
	}
}

func TestIsIPLiteral(t *testing.T) {
	tests := map[string]bool{
		"127.0.0.1":     true,
		"10.0.0.1":      true,
		"::1":           true,
		"[::1]":         true,
		"2001:db8::1":   true,
		"db.example.com": false,
		"localhost":     false,
		"":              false,
		"not-an-ip":     false,
	}
	for host, want := range tests {
		t.Run(host, func(t *testing.T) {
			if got := isIPLiteral(host); got != want {
				t.Errorf("isIPLiteral(%q) = %v, want %v", host, got, want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// toTLSConfig: ensures each mode produces the right tls.Config shape, and
// that invalid combinations (verify-full + IP literal; unreadable / malformed
// CA file) are caught here rather than at handshake time.
// ---------------------------------------------------------------------------

func TestBackendTLSConfig_ToTLSConfig(t *testing.T) {
	caPath := writeTempCA(t)
	emptyPath := writeFile(t, "empty.pem", []byte(""))
	garbagePath := writeFile(t, "garbage.pem", []byte("this is not a PEM block\n"))

	tests := []struct {
		name             string
		cfg              *BackendTLSConfig
		backendAddr      string
		wantNil          bool
		wantInsecure     *bool // nil = don't care
		wantServerName   string
		wantHasRoots     bool
		wantHasVerifyFn  bool
		wantErrSubstring string
	}{
		{
			name:        "nil config → nil tls.Config (no TLS)",
			cfg:         nil,
			backendAddr: "db:5432",
			wantNil:     true,
		},
		{
			name:        "disable → nil tls.Config",
			cfg:         &BackendTLSConfig{Mode: BackendTLSDisable},
			backendAddr: "db:5432",
			wantNil:     true,
		},
		{
			name:           "prefer → insecure, ServerName from backend",
			cfg:            &BackendTLSConfig{Mode: BackendTLSPrefer},
			backendAddr:    "neon.example.com:5432",
			wantInsecure:   boolPtr(true),
			wantServerName: "neon.example.com",
		},
		{
			name:           "require → insecure, ServerName from explicit override",
			cfg:            &BackendTLSConfig{Mode: BackendTLSRequire, ServerName: "override.example"},
			backendAddr:    "host:5432",
			wantInsecure:   boolPtr(true),
			wantServerName: "override.example",
		},
		{
			name:            "verify-ca → insecure flag set BUT custom verifier installed for chain check",
			cfg:             &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: caPath},
			backendAddr:     "db.example:5432",
			wantInsecure:    boolPtr(true),
			wantServerName:  "db.example",
			wantHasVerifyFn: true,
		},
		{
			name:           "verify-full → secure verification, ServerName + RootCAs set",
			cfg:            &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: caPath, ServerName: "db.example.com"},
			backendAddr:    "db.example.com:5432",
			wantInsecure:   boolPtr(false),
			wantServerName: "db.example.com",
			wantHasRoots:   true,
		},
		{
			name:             "verify-full + IP literal as derived ServerName → error",
			cfg:              &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: caPath},
			backendAddr:      "10.0.0.5:5432",
			wantErrSubstring: "cannot validate hostname against IP literal",
		},
		{
			name:             "verify-full + IP literal explicit ServerName → error",
			cfg:              &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: caPath, ServerName: "192.168.1.10"},
			backendAddr:      "host:5432",
			wantErrSubstring: "cannot validate hostname against IP literal",
		},
		{
			name:             "verify-ca + unreadable CA → clear error",
			cfg:              &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: "/nonexistent/path/to/ca.pem"},
			backendAddr:      "db:5432",
			wantErrSubstring: "read backend TLS CA file",
		},
		{
			name:             "verify-ca + empty CA file → no valid PEM blocks error",
			cfg:              &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: emptyPath},
			backendAddr:      "db:5432",
			wantErrSubstring: "no valid PEM CERTIFICATE blocks",
		},
		{
			name:             "verify-ca + garbage CA file → no valid PEM blocks error",
			cfg:              &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: garbagePath},
			backendAddr:      "db:5432",
			wantErrSubstring: "no valid PEM CERTIFICATE blocks",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.toTLSConfig(tt.backendAddr)
			if tt.wantErrSubstring != "" {
				if err == nil {
					t.Fatalf("toTLSConfig() = (%v, nil), want error containing %q", got, tt.wantErrSubstring)
				}
				if !strings.Contains(err.Error(), tt.wantErrSubstring) {
					t.Errorf("error = %q, want substring %q", err.Error(), tt.wantErrSubstring)
				}
				return
			}
			if err != nil {
				t.Fatalf("toTLSConfig() unexpected error: %v", err)
			}
			if tt.wantNil {
				if got != nil {
					t.Errorf("toTLSConfig() = %v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatal("toTLSConfig() = nil, want non-nil")
			}
			if got.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %d, want %d", got.MinVersion, tls.VersionTLS12)
			}
			if tt.wantInsecure != nil && got.InsecureSkipVerify != *tt.wantInsecure {
				t.Errorf("InsecureSkipVerify = %v, want %v", got.InsecureSkipVerify, *tt.wantInsecure)
			}
			if tt.wantServerName != "" && got.ServerName != tt.wantServerName {
				t.Errorf("ServerName = %q, want %q", got.ServerName, tt.wantServerName)
			}
			if tt.wantHasRoots && got.RootCAs == nil {
				t.Error("RootCAs = nil, want non-nil")
			}
			if tt.wantHasVerifyFn && got.VerifyPeerCertificate == nil {
				t.Error("VerifyPeerCertificate = nil, want non-nil (verify-ca needs custom verifier)")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// SSLRequest packet bytes: pinned to catch accidental edits to the magic
// number. PostgreSQL clients have relied on this exact byte sequence since
// the protocol's introduction.
// ---------------------------------------------------------------------------

func TestSSLRequestPacketBytes(t *testing.T) {
	if len(sslRequestPacket) != 8 {
		t.Fatalf("sslRequestPacket length = %d, want 8", len(sslRequestPacket))
	}
	if got := binary.BigEndian.Uint32(sslRequestPacket[0:4]); got != 8 {
		t.Errorf("length field = %d, want 8", got)
	}
	if got := binary.BigEndian.Uint32(sslRequestPacket[4:8]); got != 80877103 {
		t.Errorf("magic = %d, want 80877103 (0x04D2162F)", got)
	}
}

// ---------------------------------------------------------------------------
// negotiateBackendTLS: the decision matrix that determines whether a session
// proceeds on plaintext, on TLS, or fails. This is where the libpq sslmode
// contract is enforced in code, so every branch needs explicit coverage.
//
// Tests run against a fake backend goroutine that reads the 8-byte
// SSLRequest, replies the byte under test, and stops. The proxy code only
// needs to see the reply byte; no real TLS handshake happens in these tests
// because that's covered by Go's stdlib tests already — what we own is the
// branch logic above tls.Client.
// ---------------------------------------------------------------------------

func TestNegotiateBackendTLS(t *testing.T) {
	type want struct {
		errSubstring string // empty → expect success
		errIsNil     bool   // when true, must return nil error AND the original conn (plaintext)
	}
	tests := []struct {
		name         string
		cfg          *BackendTLSConfig
		serverReply  byte // 0 = don't reply (force EOF); 'S', 'N', or any other
		serverHangup bool // close server side without replying at all → EOF
		want         want
	}{
		{
			name:        "nil config → no SSLRequest sent, returns original conn",
			cfg:         nil,
			serverReply: 0, // never received
			want:        want{errIsNil: true},
		},
		{
			name:        "disable → no SSLRequest sent",
			cfg:         &BackendTLSConfig{Mode: BackendTLSDisable},
			serverReply: 0,
			want:        want{errIsNil: true},
		},
		{
			name:        "prefer + 'N' reply → plaintext fallback, no error",
			cfg:         &BackendTLSConfig{Mode: BackendTLSPrefer},
			serverReply: 'N',
			want:        want{errIsNil: true},
		},
		{
			name:        "require + 'N' reply → error (mode requires TLS)",
			cfg:         &BackendTLSConfig{Mode: BackendTLSRequire},
			serverReply: 'N',
			want:        want{errSubstring: `declined SSLRequest ('N') but mode is "require"`},
		},
		{
			name:        "verify-ca + 'N' reply → error",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyCA, CAFile: "/dev/null"},
			serverReply: 'N',
			want:        want{errSubstring: `declined SSLRequest ('N') but mode is "verify-ca"`},
		},
		{
			name:        "verify-full + 'N' reply → error",
			cfg:         &BackendTLSConfig{Mode: BackendTLSVerifyFull, CAFile: "/dev/null", ServerName: "db.example.com"},
			serverReply: 'N',
			want:        want{errSubstring: `declined SSLRequest ('N') but mode is "verify-full"`},
		},
		{
			name:        "prefer + unexpected byte → error (treat as protocol failure)",
			cfg:         &BackendTLSConfig{Mode: BackendTLSPrefer},
			serverReply: 'E',
			want:        want{errSubstring: "unexpected SSLRequest reply byte 0x45"},
		},
		{
			name:         "prefer + server hangs up → EOF surfaced as error",
			cfg:          &BackendTLSConfig{Mode: BackendTLSPrefer},
			serverHangup: true,
			want:         want{errSubstring: "read SSLRequest reply"},
		},
		// Note: the 'S' (accept) branch invokes tls.Client + Handshake. We
		// don't exercise the full handshake here because the upstream library
		// already tests it; covering the 'S' branch end-to-end requires a
		// real TLS server, which lives in the e2e_pg_tls integration suite.
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()

			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				if tt.cfg == nil || tt.cfg.Mode == BackendTLSDisable {
					// negotiateBackendTLS returns early, so the server side
					// shouldn't see any bytes; nothing to do.
					return
				}
				// Drain the 8-byte SSLRequest.
				header := make([]byte, 8)
				if _, err := io.ReadFull(serverConn, header); err != nil {
					return
				}
				if tt.serverHangup {
					_ = serverConn.Close()
					return
				}
				_, _ = serverConn.Write([]byte{tt.serverReply})
			}()

			// Give the fake server up to 2s; net.Pipe is in-memory but the
			// negotiation also calls SetDeadline which net.Pipe supports.
			done := make(chan struct{})
			var got net.Conn
			var gotErr error
			go func() {
				defer close(done)
				got, gotErr = negotiateBackendTLS(clientConn, tt.cfg, "db.example.com:5432")
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("negotiateBackendTLS hung — likely missing a return path")
			}
			wg.Wait()

			if tt.want.errSubstring != "" {
				if gotErr == nil {
					t.Fatalf("negotiateBackendTLS = (%v, nil), want error containing %q", got, tt.want.errSubstring)
				}
				if !strings.Contains(gotErr.Error(), tt.want.errSubstring) {
					t.Errorf("error = %q, want substring %q", gotErr.Error(), tt.want.errSubstring)
				}
				return
			}
			if tt.want.errIsNil {
				if gotErr != nil {
					t.Errorf("negotiateBackendTLS returned err = %v, want nil", gotErr)
				}
				if got != clientConn {
					t.Error("expected returned conn to be the original (plaintext) connection")
				}
			}
		})
	}
}

// TestNegotiateBackendTLS_AcceptPath exercises the 'S' branch end-to-end
// using a hermetic in-memory TLS server: net.Pipe + a self-signed cert that
// the test's CA file vouches for. This is the core success path of CDB-1 —
// without it the 'S' branch in negotiateBackendTLS (tls.Client + Handshake)
// has zero unit coverage and the only proof it works lives in CDB-6's
// scheduled internal CI. CDB-1 P3 review fix.
//
// Two sub-cases:
//   - "require": handshake succeeds without cert verification (the easy
//     mode; covers the tls.Client wiring + deadline + return value).
//   - "verify-full": full chain + hostname verification against the test
//     CA, with ServerName matching the cert's SAN.
//
// We do not cover every (mode × cert validity) combination here — that
// would re-test Go's own tls package. We pin the *proxy-side* contract:
// successful negotiation returns a non-nil *tls.Conn that the caller can
// use for relay.
func TestNegotiateBackendTLS_AcceptPath(t *testing.T) {
	// Generate an in-memory CA + leaf cert valid for "test.example.com".
	caCertPEM, leafCert, leafKey := generateTestTLSMaterial(t, "test.example.com")
	caPath := writeFile(t, "ca.pem", caCertPEM)

	tests := []struct {
		name string
		cfg  *BackendTLSConfig
	}{
		{
			name: "require: handshake succeeds without verification",
			cfg:  &BackendTLSConfig{Mode: BackendTLSRequire},
		},
		{
			name: "verify-full: full chain + hostname check against test CA",
			cfg: &BackendTLSConfig{
				Mode:       BackendTLSVerifyFull,
				CAFile:     caPath,
				ServerName: "test.example.com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()

			// Spawn a fake backend that: (1) drains the 8-byte SSLRequest,
			// (2) replies 'S', (3) wraps its side with tls.Server and runs
			// the handshake. We intentionally do not relay any startup
			// bytes — the proxy code under test only cares about the
			// handshake outcome.
			serverDone := make(chan error, 1)
			go func() {
				defer serverConn.Close()
				header := make([]byte, 8)
				if _, err := io.ReadFull(serverConn, header); err != nil {
					serverDone <- err
					return
				}
				if !bytes.Equal(header, sslRequestPacket) {
					serverDone <- errors.New("server got non-SSLRequest packet")
					return
				}
				if _, err := serverConn.Write([]byte{'S'}); err != nil {
					serverDone <- err
					return
				}
				tlsCfg := &tls.Config{
					Certificates: []tls.Certificate{{
						Certificate: [][]byte{leafCert.Raw},
						PrivateKey:  leafKey,
					}},
					MinVersion: tls.VersionTLS12,
				}
				ts := tls.Server(serverConn, tlsCfg)
				if err := ts.Handshake(); err != nil {
					serverDone <- err
					return
				}
				serverDone <- nil
			}()

			gotConn, err := negotiateBackendTLS(clientConn, tt.cfg, "test.example.com:5432")
			if err != nil {
				t.Fatalf("negotiateBackendTLS returned error on accept path: %v", err)
			}
			if gotConn == nil {
				t.Fatal("returned conn is nil on accept path")
			}
			// The returned conn must be a *tls.Conn — confirms the handshake
			// branch executed instead of the plaintext fallback.
			if _, ok := gotConn.(*tls.Conn); !ok {
				t.Errorf("returned conn type = %T, want *tls.Conn", gotConn)
			}

			if serr := <-serverDone; serr != nil {
				t.Errorf("server-side handshake failed: %v", serr)
			}
			_ = gotConn.Close()
		})
	}
}

// TestNegotiateBackendTLS_SendsCorrectBytes confirms the proxy sends exactly
// the 8-byte SSLRequest packet — no startup-message bytes, no header byte —
// before reading the reply. A wrong-format packet would cause the backend to
// error and close, breaking every cloud-DB connection.
func TestNegotiateBackendTLS_SendsCorrectBytes(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	received := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 8)
		_, _ = io.ReadFull(serverConn, buf)
		received <- buf
		// Reply 'N' so prefer mode returns cleanly.
		_, _ = serverConn.Write([]byte{'N'})
	}()

	cfg := &BackendTLSConfig{Mode: BackendTLSPrefer}
	_, _ = negotiateBackendTLS(clientConn, cfg, "db:5432")

	got := <-received
	if !bytes.Equal(got, sslRequestPacket) {
		t.Errorf("backend received %x, want %x", got, sslRequestPacket)
	}
}

// ---------------------------------------------------------------------------
// Helpers: in-memory PEM CA generation so we don't depend on testdata files.
// ---------------------------------------------------------------------------

func writeTempCA(t *testing.T) string {
	t.Helper()
	caPEM, _, _ := generateTestTLSMaterial(t, "")
	return writeFile(t, "ca.pem", caPEM)
}

// generateTestTLSMaterial builds a self-signed CA + a leaf cert signed by
// the CA, optionally with a DNS SAN entry. Returns (CA cert in PEM bytes,
// leaf *x509.Certificate, leaf private key) — the leaf cert + key are what
// a fake TLS server presents during a hermetic handshake. When the SAN
// arg is "", the leaf is still generated but won't satisfy hostname checks.
// Used by P3 accept-path test and by the validation-error helpers.
func generateTestTLSMaterial(t *testing.T, dnsSAN string) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	// Leaf cert signed by the CA.
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTemplate := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if dnsSAN != "" {
		leafTemplate.DNSNames = []string{dnsSAN}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &leafTemplate, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	return caPEM, leafCert, leafPriv
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func boolPtr(b bool) *bool { return &b }

// Compile-time guard: net.Pipe satisfies what we use. (Forces the std error
// types to be imported even if a future refactor drops a usage.)
var _ = errors.New

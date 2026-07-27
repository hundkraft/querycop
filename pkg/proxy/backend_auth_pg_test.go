package proxy

import (
	"bytes"
	"crypto/md5" //nolint:gosec // protocol-level, not a security boundary
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// pgMD5Password: pin the algorithm against the PG protocol spec. The hash
// the proxy mints MUST match what libpq computes for the same inputs, or
// every IAM-auth connection fails authentication at the backend.
// ---------------------------------------------------------------------------

func TestPGMD5Password_MatchesSpec(t *testing.T) {
	password := "secret-token"
	user := "iam_user"
	salt := [4]byte{0x01, 0x02, 0x03, 0x04}

	// Manually compute the expected value per PG protocol-flow:
	//   "md5" || lower_hex(md5(lower_hex(md5(password||user)) || salt))
	inner := md5.Sum([]byte(password + user))                  //nolint:gosec
	innerHex := hex.EncodeToString(inner[:])
	outer := md5.Sum(append([]byte(innerHex), salt[:]...))     //nolint:gosec
	want := "md5" + hex.EncodeToString(outer[:])

	got := pgMD5Password(password, user, salt)
	if got != want {
		t.Errorf("pgMD5Password output mismatch:\n got:  %q\n want: %q", got, want)
	}
	// Must always start with "md5" literal.
	if !strings.HasPrefix(got, "md5") {
		t.Errorf("output missing 'md5' prefix: %q", got)
	}
	// Total length must be 3 + 32 (hex of 16 bytes).
	if len(got) != 35 {
		t.Errorf("length = %d, want 35 ('md5' + 32 hex chars)", len(got))
	}
}

// ---------------------------------------------------------------------------
// buildPGPasswordMessage: byte-by-byte pin. A bad length field or missing
// NUL terminator silently desyncs the backend's parser.
// ---------------------------------------------------------------------------

func TestBuildPGPasswordMessage_Bytes(t *testing.T) {
	pwd := "tok"
	got := buildPGPasswordMessage(pwd)

	if got[0] != 'p' {
		t.Errorf("type byte = %c, want 'p'", got[0])
	}
	// length field counts itself + payload (3 bytes "tok" + 1 NUL = 4).
	// Total length in field = 4 + 4 = 8.
	gotLen := binary.BigEndian.Uint32(got[1:5])
	if gotLen != 8 {
		t.Errorf("length = %d, want 8", gotLen)
	}
	if string(got[5:8]) != "tok" {
		t.Errorf("payload = %q, want 'tok'", got[5:8])
	}
	if got[8] != 0 {
		t.Errorf("missing NUL terminator at offset 8, got 0x%02x", got[8])
	}
	if len(got) != 9 {
		t.Errorf("total length = %d, want 9", len(got))
	}
}

func TestBuildPGPasswordMessage_EmptyPassword(t *testing.T) {
	got := buildPGPasswordMessage("")
	// length field = 4 (itself) + 1 (just the NUL) = 5
	if binary.BigEndian.Uint32(got[1:5]) != 5 {
		t.Errorf("empty-pwd length = %d, want 5", binary.BigEndian.Uint32(got[1:5]))
	}
	if got[5] != 0 {
		t.Errorf("missing NUL for empty password")
	}
	if len(got) != 6 {
		t.Errorf("total length = %d, want 6", len(got))
	}
}

// ---------------------------------------------------------------------------
// injectPGBackendToken decision matrix: cleartext, MD5, SASL fail-closed,
// AuthenticationOk passthrough.
// ---------------------------------------------------------------------------

// pgFakeServer plays the role of a PG backend during one auth round trip.
// It writes the supplied 'R' message, then reads whatever the proxy sends
// back (the synthesized PasswordMessage), recording it for assertions.
type pgFakeServer struct {
	authMsg  []byte // bytes to write as the Authentication request
	gotReply []byte // what the proxy sent back as PasswordMessage
	err      chan error
}

func newPGFakeServer(authMsg []byte) *pgFakeServer {
	return &pgFakeServer{authMsg: authMsg, err: make(chan error, 1)}
}

func (s *pgFakeServer) run(conn net.Conn) {
	defer conn.Close()
	if _, err := conn.Write(s.authMsg); err != nil {
		s.err <- err
		return
	}
	// Read the PasswordMessage the proxy sends. Header is 1 type + 4 length;
	// length includes itself, so payload = length - 4.
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		s.err <- err
		return
	}
	total := binary.BigEndian.Uint32(header[1:5])
	payload := make([]byte, int(total)-4)
	if len(payload) > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			s.err <- err
			return
		}
	}
	s.gotReply = append(header, payload...)
	s.err <- nil
}

// pgFakeClient sends what a normal libpq client would: a PasswordMessage
// for the proxy to read and discard. We don't care about the content; the
// proxy mints its own based on the IAM token.
type pgFakeClient struct {
	receivedAuth []byte // the 'R' message the proxy forwarded to the client
	err          chan error
}

func newPGFakeClient() *pgFakeClient {
	return &pgFakeClient{err: make(chan error, 1)}
}

func (c *pgFakeClient) run(conn net.Conn) {
	defer conn.Close()
	// Read the Authentication request the proxy forwarded.
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		c.err <- err
		return
	}
	total := binary.BigEndian.Uint32(header[1:5])
	payload := make([]byte, int(total)-4)
	if len(payload) > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			c.err <- err
			return
		}
	}
	c.receivedAuth = append(header, payload...)
	// Send a dummy PasswordMessage for the proxy to discard.
	dummy := buildPGPasswordMessage("client-password-discarded")
	_, _ = conn.Write(dummy)
	c.err <- nil
}

func TestInjectPGBackendToken_Cleartext(t *testing.T) {
	authMsg := buildAuthRequest(t, 3, nil)
	auth := &mockAuthenticator{token: "iam-cleartext-token"}

	clientPipeC, clientPipeP := net.Pipe()
	backendPipeP, backendPipeB := net.Pipe()

	server := newPGFakeServer(authMsg)
	client := newPGFakeClient()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); server.run(backendPipeB) }()
	go func() { defer wg.Done(); client.run(clientPipeC) }()

	if err := injectPGBackendToken(clientPipeP, backendPipeP, auth, "iam_user", "db:5432"); err != nil {
		t.Fatalf("injectPGBackendToken: %v", err)
	}
	_ = clientPipeP.Close()
	_ = backendPipeP.Close()
	wg.Wait()

	if err := <-server.err; err != nil {
		t.Errorf("server side: %v", err)
	}
	if err := <-client.err; err != nil {
		t.Errorf("client side: %v", err)
	}

	// Backend must have received our token, not the client's dummy.
	if !bytes.Contains(server.gotReply, []byte("iam-cleartext-token")) {
		t.Errorf("backend reply does not contain IAM token; got %q", server.gotReply)
	}
	if bytes.Contains(server.gotReply, []byte("client-password-discarded")) {
		t.Error("backend reply contains the CLIENT's password — token rewrite did not happen")
	}
	if auth.calls != 1 {
		t.Errorf("authenticator called %d times, want 1", auth.calls)
	}
	if auth.gotUser != "iam_user" {
		t.Errorf("auth got user = %q, want %q", auth.gotUser, "iam_user")
	}
}

func TestInjectPGBackendToken_MD5(t *testing.T) {
	salt := [4]byte{0xAA, 0xBB, 0xCC, 0xDD}
	authMsg := buildAuthRequest(t, 5, salt[:])
	auth := &mockAuthenticator{token: "iam-md5-token"}

	clientPipeC, clientPipeP := net.Pipe()
	backendPipeP, backendPipeB := net.Pipe()

	server := newPGFakeServer(authMsg)
	client := newPGFakeClient()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); server.run(backendPipeB) }()
	go func() { defer wg.Done(); client.run(clientPipeC) }()

	if err := injectPGBackendToken(clientPipeP, backendPipeP, auth, "iam_user", "db:5432"); err != nil {
		t.Fatalf("injectPGBackendToken: %v", err)
	}
	_ = clientPipeP.Close()
	_ = backendPipeP.Close()
	wg.Wait()

	if err := <-server.err; err != nil {
		t.Errorf("server side: %v", err)
	}

	// Backend must have received an MD5-formatted PasswordMessage.
	expectedHash := pgMD5Password(auth.token, "iam_user", salt)
	if !bytes.Contains(server.gotReply, []byte(expectedHash)) {
		t.Errorf("backend reply does not contain expected MD5 hash %q; got %q", expectedHash, server.gotReply)
	}
	if !strings.HasPrefix(expectedHash, "md5") {
		t.Errorf("computed hash %q must start with 'md5'", expectedHash)
	}
}

func TestInjectPGBackendToken_SASLFailsClosed(t *testing.T) {
	for _, code := range []uint32{10, 11, 12} {
		t.Run(name1(code), func(t *testing.T) {
			authMsg := buildAuthRequest(t, code, []byte("SCRAM-SHA-256\x00\x00"))
			auth := &mockAuthenticator{token: "should-not-be-used"}

			clientPipeC, clientPipeP := net.Pipe()
			defer clientPipeC.Close()
			backendPipeP, backendPipeB := net.Pipe()
			defer backendPipeB.Close()

			// Just feed the auth message; no need for a full client fake
			// because injectPGBackendToken errors out before reading from
			// the client.
			go func() {
				_, _ = backendPipeB.Write(authMsg)
			}()

			err := injectPGBackendToken(clientPipeP, backendPipeP, auth, "iam_user", "db:5432")
			if err == nil {
				t.Fatal("expected SASL error, got nil")
			}
			if !strings.Contains(err.Error(), "SASL") {
				t.Errorf("error does not mention SASL: %q", err.Error())
			}
			if auth.calls != 0 {
				t.Errorf("authenticator was called %d times despite SASL fail; want 0 (no token should be minted)", auth.calls)
			}
			_ = clientPipeP.Close()
			_ = backendPipeP.Close()
		})
	}
}

func TestInjectPGBackendToken_AuthenticationOkPassthrough(t *testing.T) {
	authMsg := buildAuthRequest(t, 0, nil)
	auth := &mockAuthenticator{token: "should-not-be-used"}

	clientPipeC, clientPipeP := net.Pipe()
	backendPipeP, backendPipeB := net.Pipe()

	gotClient := make(chan []byte, 1)
	go func() {
		defer clientPipeC.Close()
		header := make([]byte, 5)
		_, _ = io.ReadFull(clientPipeC, header)
		total := binary.BigEndian.Uint32(header[1:5])
		payload := make([]byte, int(total)-4)
		if len(payload) > 0 {
			_, _ = io.ReadFull(clientPipeC, payload)
		}
		gotClient <- append(header, payload...)
	}()
	go func() {
		defer backendPipeB.Close()
		_, _ = backendPipeB.Write(authMsg)
	}()

	if err := injectPGBackendToken(clientPipeP, backendPipeP, auth, "iam_user", "db:5432"); err != nil {
		t.Fatalf("injectPGBackendToken: %v", err)
	}
	_ = clientPipeP.Close()
	_ = backendPipeP.Close()

	// Client should have received the AuthenticationOk verbatim.
	got := <-gotClient
	if !bytes.Equal(got, authMsg) {
		t.Errorf("client received %x, want %x (AuthenticationOk should be forwarded as-is)", got, authMsg)
	}
	if auth.calls != 0 {
		t.Errorf("authenticator was called %d times despite AuthenticationOk; want 0", auth.calls)
	}
}

func TestInjectPGBackendToken_AuthenticatorErrorPropagates(t *testing.T) {
	authMsg := buildAuthRequest(t, 3, nil) // cleartext
	auth := &mockAuthenticator{err: errMockAuthFailed}

	_, clientPipeP := net.Pipe()
	backendPipeP, backendPipeB := net.Pipe()

	go func() {
		defer backendPipeB.Close()
		_, _ = backendPipeB.Write(authMsg)
	}()

	err := injectPGBackendToken(clientPipeP, backendPipeP, auth, "iam_user", "db:5432")
	if err == nil {
		t.Fatal("expected error from authenticator failure")
	}
	if !strings.Contains(err.Error(), "mint") {
		t.Errorf("error does not mention mint failure: %q", err.Error())
	}
	_ = clientPipeP.Close()
	_ = backendPipeP.Close()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// buildAuthRequest constructs a PostgreSQL 'R' message for the given
// sub-code and extra payload bytes (salt for code=5, mechanism list for
// code=10). The extra is appended after the 4-byte code.
func buildAuthRequest(t *testing.T, code uint32, extra []byte) []byte {
	t.Helper()
	payload := make([]byte, 4+len(extra))
	binary.BigEndian.PutUint32(payload[0:4], code)
	copy(payload[4:], extra)
	// Length field = 4 (itself) + len(payload).
	total := 4 + len(payload)
	out := make([]byte, 5+len(payload))
	out[0] = 'R'
	binary.BigEndian.PutUint32(out[1:5], uint32(total)) //nolint:gosec
	copy(out[5:], payload)
	return out
}

func name1(code uint32) string {
	switch code {
	case 10:
		return "SASL_initial_request"
	case 11:
		return "SASL_continue"
	case 12:
		return "SASL_final"
	}
	return "code"
}

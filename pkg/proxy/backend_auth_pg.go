package proxy

import (
	"context"
	"crypto/md5" //nolint:gosec // MD5 is a fixed protocol-level requirement for PG AuthenticationMD5Password (R=5); it's not used for security here, only to match the backend's expected hash.
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// PG authentication request sub-codes (the first 4 bytes of the 'R'
// message payload).
const (
	pgAuthOk                = 0
	pgAuthCleartextPassword = 3
	pgAuthMD5Password       = 5
	pgAuthSASL              = 10
	pgAuthSASLContinue      = 11
	pgAuthSASLFinal         = 12
)

// injectPGBackendToken implements CDB-3 PG-side IAM-token injection.
//
// Flow (per PostgreSQL protocol-flow documentation):
//
//  1. StartupMessage has already been forwarded to the backend by the
//     caller (parseStartupAndWrapInterceptor).
//  2. Backend responds with an Authentication* request ('R' message).
//     This function reads and parses that message.
//  3. Based on the sub-code:
//       - AuthenticationOk (R=0): server doesn't ask for a password
//         (typical of trust auth or already-validated SSL cert). Forward
//         the 'R' message to the client and return — no token needed.
//       - AuthenticationCleartextPassword (R=3): the backend wants a
//         plain-text password. Forward the 'R' to the client; the client
//         will reply with a PasswordMessage ('p'); we DISCARD that and
//         send our own 'p' message containing the freshly minted token.
//       - AuthenticationMD5Password (R=5): the 'R' payload contains a
//         4-byte salt. We forward 'R' to the client, drain the client's
//         'p' response (we cannot un-hash it, so we don't reuse it), then
//         build a fresh 'p' containing md5("md5" + md5(md5(token + user)
//         + salt)) per the spec.
//       - AuthenticationSASL / SASLContinue / SASLFinal (R=10/11/12):
//         out of scope for CDB-3. Returns a clear error; the caller
//         aborts the connection. Operator-facing message references the
//         future SASL PR (CDB-?).
//
// After this function returns nil, the relay loop takes over for the
// AuthenticationOk → ReadyForQuery sequence and subsequent query traffic.
//
// On error the caller MUST close both conns (no partial-state survival).
// dbUser is needed for the MD5 algorithm (PG hashes md5(password + user)
// as the inner step) and for the QUERYCOP_BACKEND_USER env var on the
// token mint command.
func injectPGBackendToken(clientConn, backendConn net.Conn, auth Authenticator, dbUser, dbHost string) error {
	// 1. Read Authentication request from backend.
	authMsg, err := readPGAuthMessage(backendConn, 10*time.Second)
	if err != nil {
		return fmt.Errorf("read backend auth request: %w", err)
	}
	if authMsg.msgType != 'R' {
		return fmt.Errorf("backend sent %q before authentication (wanted 'R'); likely an error response", authMsg.msgType)
	}
	if len(authMsg.payload) < 4 {
		return errors.New("backend AuthenticationRequest payload < 4 bytes")
	}
	code := binary.BigEndian.Uint32(authMsg.payload[:4])

	switch code {
	case pgAuthOk:
		// Backend doesn't need a password (trust auth, cert auth, etc.).
		// Forward as-is; the operator's token-cmd doesn't get to mint
		// because the backend isn't asking. Cheaper than aborting and
		// signals "your IAM-auth config isn't being exercised" to ops
		// reading the log — no slog here, the relay's normal log fires.
		if _, err := clientConn.Write(authMsg.raw); err != nil {
			return fmt.Errorf("forward AuthenticationOk to client: %w", err)
		}
		return nil

	case pgAuthCleartextPassword:
		token, terr := mintTokenForPG(auth, dbUser, dbHost)
		if terr != nil {
			return terr
		}
		// Forward the cleartext-password request to the client so the
		// client's frontend protocol stays well-formed. The client will
		// send back a 'p' message which we discard.
		if _, err := clientConn.Write(authMsg.raw); err != nil {
			return fmt.Errorf("forward AuthenticationCleartextPassword to client: %w", err)
		}
		if _, err := readPGAuthMessage(clientConn, 30*time.Second); err != nil {
			return fmt.Errorf("drain client PasswordMessage: %w", err)
		}
		// Build our own PasswordMessage with the IAM token.
		if _, err := backendConn.Write(buildPGPasswordMessage(token)); err != nil {
			return fmt.Errorf("forward minted PasswordMessage to backend: %w", err)
		}
		return nil

	case pgAuthMD5Password:
		if len(authMsg.payload) < 8 {
			return errors.New("backend AuthenticationMD5Password missing 4-byte salt")
		}
		var salt [4]byte
		copy(salt[:], authMsg.payload[4:8])

		token, terr := mintTokenForPG(auth, dbUser, dbHost)
		if terr != nil {
			return terr
		}
		// Forward the MD5 challenge to the client to keep its state
		// machine happy. The client computes its own MD5(passwd, user,
		// salt) and sends it; we discard that and compute ours from the
		// IAM token.
		if _, err := clientConn.Write(authMsg.raw); err != nil {
			return fmt.Errorf("forward AuthenticationMD5Password to client: %w", err)
		}
		if _, err := readPGAuthMessage(clientConn, 30*time.Second); err != nil {
			return fmt.Errorf("drain client PasswordMessage: %w", err)
		}
		md5Pwd := pgMD5Password(token, dbUser, salt)
		if _, err := backendConn.Write(buildPGPasswordMessage(md5Pwd)); err != nil {
			return fmt.Errorf("forward minted MD5 PasswordMessage to backend: %w", err)
		}
		return nil

	case pgAuthSASL, pgAuthSASLContinue, pgAuthSASLFinal:
		// CDB-3 deliberately does not support SCRAM. Implementing SCRAM
		// at the proxy means the proxy participates as a SCRAM client
		// using the IAM token as the password — that's a multi-roundtrip
		// state machine (client-first → server-first → client-final →
		// server-final) which is a substantial implementation surface
		// of its own. Split into a future CDB- PR so CDB-3 stays
		// focused on the cleartext / MD5 cases that AWS RDS IAM and
		// Cloud SQL IAM expose by default.
		return fmt.Errorf("backend requested SASL/SCRAM authentication (code %d) — CDB-3 only supports AuthenticationCleartextPassword (3) and AuthenticationMD5Password (5). "+
			"SCRAM support is tracked as a future CDB- PR. Workaround: configure the backend role with MD5 auth, or wait for the SCRAM PR", code)

	default:
		return fmt.Errorf("backend sent unsupported authentication code %d", code)
	}
}

// pgMessage holds a parsed PostgreSQL backend/frontend message.
// raw is the on-the-wire bytes (1 type + 4 length + payload) so the
// caller can forward without re-serialising. payload is the bytes
// AFTER the 5-byte header.
type pgMessage struct {
	msgType byte
	payload []byte
	raw     []byte
}

// readPGAuthMessage reads a single PostgreSQL message from conn with the
// supplied deadline. Caller is responsible for closing conn on error.
//
// Format: 1-byte type, 4-byte big-endian length (length includes the
// length field itself but not the type byte), then `length-4` bytes of
// payload.
func readPGAuthMessage(conn net.Conn, deadline time.Duration) (*pgMessage, error) {
	if err := conn.SetReadDeadline(time.Now().Add(deadline)); err != nil {
		return nil, fmt.Errorf("set read deadline: %w", err)
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	header := make([]byte, 5) // 1 type + 4 length
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("read message header: %w", err)
	}
	msgType := header[0]
	totalLen := binary.BigEndian.Uint32(header[1:5])
	if totalLen < 4 {
		return nil, fmt.Errorf("message length field %d < 4 (malformed)", totalLen)
	}
	// totalLen counts itself but not the type byte. Payload length is
	// totalLen - 4.
	payloadLen := int(totalLen) - 4

	// Sanity cap: a single auth message larger than 16 KiB is suspect;
	// SCRAM messages exchanged before this code runs would be the only
	// genuinely large ones, and we don't get here for SCRAM (we abort).
	const maxAuthMessage = 16 * 1024
	if payloadLen > maxAuthMessage {
		return nil, fmt.Errorf("message payload %d bytes exceeds %d cap", payloadLen, maxAuthMessage)
	}

	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, fmt.Errorf("read message payload: %w", err)
		}
	}

	raw := make([]byte, 0, 5+payloadLen)
	raw = append(raw, header...)
	raw = append(raw, payload...)
	return &pgMessage{msgType: msgType, payload: payload, raw: raw}, nil
}

// buildPGPasswordMessage constructs a 'p' (PasswordMessage) packet
// containing `password` as a NUL-terminated cstring.
//
// On-the-wire layout:
//
//	byte 0:       0x70 ('p')
//	bytes 1-4:    big-endian length = 4 + len(password) + 1 (NUL)
//	bytes 5..N:   password bytes
//	byte N+1:     0x00 (NUL terminator)
func buildPGPasswordMessage(password string) []byte {
	payloadLen := len(password) + 1 // +1 for NUL
	totalLen := payloadLen + 4      // length field counts itself
	out := make([]byte, 5+payloadLen)
	out[0] = 'p'
	binary.BigEndian.PutUint32(out[1:5], uint32(totalLen)) //nolint:gosec // protocol field, bounded by maxAuthMessage upstream
	copy(out[5:], password)
	out[5+len(password)] = 0
	return out
}

// pgMD5Password computes the PostgreSQL MD5 auth response from the
// cleartext password, the connection user, and the server-supplied
// 4-byte salt.
//
// Formula (PG protocol-flow.html):
//
//	"md5" || hex_lower(md5(hex_lower(md5(password || user)) || salt))
//
// Returns the full string the proxy MUST place inside its PasswordMessage
// (including the literal "md5" prefix).
func pgMD5Password(password, user string, salt [4]byte) string {
	inner := md5.Sum([]byte(password + user)) //nolint:gosec // MD5 fixed by PG protocol; not a security boundary at this layer
	innerHex := hex.EncodeToString(inner[:])
	outer := md5.Sum(append([]byte(innerHex), salt[:]...)) //nolint:gosec // see above
	return "md5" + hex.EncodeToString(outer[:])
}

// mintTokenForPG wraps Authenticator.ResolvePassword with a per-connection
// context. Separated so the PG-side and MySQL-side flows share the same
// mint-and-error-wrap contract.
func mintTokenForPG(auth Authenticator, user, host string) (string, error) {
	if auth == nil {
		return "", errors.New("backend token authenticator is nil (CDB-3 wiring bug)")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	token, err := auth.ResolvePassword(ctx, user, host)
	if err != nil {
		return "", fmt.Errorf("mint backend token: %w", err)
	}
	return token, nil
}

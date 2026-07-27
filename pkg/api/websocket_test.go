package api

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/proxy"
)

func TestNewHub(t *testing.T) {
	h := NewHub()
	if h == nil {
		t.Fatal("NewHub returned nil")
	}
	if h.ClientCount() != 0 {
		t.Errorf("expected 0 clients, got %d", h.ClientCount())
	}
}

func TestHub_RegisterUnregister(t *testing.T) {
	h := NewHub()
	c1 := &wsConn{conn: nil}
	c2 := &wsConn{conn: nil}

	h.register(c1)
	if h.ClientCount() != 1 {
		t.Errorf("expected 1 client, got %d", h.ClientCount())
	}

	h.register(c2)
	if h.ClientCount() != 2 {
		t.Errorf("expected 2 clients, got %d", h.ClientCount())
	}

	h.unregister(c1)
	if h.ClientCount() != 1 {
		t.Errorf("expected 1 client after unregister, got %d", h.ClientCount())
	}

	h.unregister(c2)
	if h.ClientCount() != 0 {
		t.Errorf("expected 0 clients after unregister, got %d", h.ClientCount())
	}
}

func TestHub_UnregisterNonExistent(t *testing.T) {
	h := NewHub()
	c := &wsConn{conn: nil}
	// unregister a client that was never registered - should not panic
	h.unregister(c)
	if h.ClientCount() != 0 {
		t.Errorf("expected 0 clients, got %d", h.ClientCount())
	}
}

func TestBuildTextFrame_Short(t *testing.T) {
	payload := []byte("hello")
	frame := buildTextFrame(payload)

	if frame[0] != 0x81 {
		t.Errorf("expected FIN+text opcode 0x81, got 0x%02x", frame[0])
	}
	if frame[1] != 5 {
		t.Errorf("expected length 5, got %d", frame[1])
	}
	if string(frame[2:]) != "hello" {
		t.Errorf("expected payload 'hello', got '%s'", string(frame[2:]))
	}
}

func TestBuildTextFrame_Medium(t *testing.T) {
	// 126 bytes payload
	payload := make([]byte, 300)
	for i := range payload {
		payload[i] = 'A'
	}
	frame := buildTextFrame(payload)

	if frame[0] != 0x81 {
		t.Errorf("expected 0x81, got 0x%02x", frame[0])
	}
	if frame[1] != 126 {
		t.Errorf("expected 126 (extended 16-bit), got %d", frame[1])
	}
	extLen := int(frame[2])<<8 | int(frame[3])
	if extLen != 300 {
		t.Errorf("expected extended length 300, got %d", extLen)
	}
	if len(frame) != 4+300 {
		t.Errorf("expected total frame length %d, got %d", 4+300, len(frame))
	}
}

func TestBuildTextFrame_Large(t *testing.T) {
	// 65536 bytes payload (triggers 64-bit length encoding)
	payload := make([]byte, 65536)
	frame := buildTextFrame(payload)

	if frame[0] != 0x81 {
		t.Errorf("expected 0x81, got 0x%02x", frame[0])
	}
	if frame[1] != 127 {
		t.Errorf("expected 127 (extended 64-bit), got %d", frame[1])
	}
	var extLen uint64
	for i := 0; i < 8; i++ {
		extLen = extLen<<8 | uint64(frame[2+i])
	}
	if extLen != 65536 {
		t.Errorf("expected extended length 65536, got %d", extLen)
	}
	if len(frame) != 10+65536 {
		t.Errorf("expected total frame length %d, got %d", 10+65536, len(frame))
	}
}

func TestBuildTextFrame_Empty(t *testing.T) {
	frame := buildTextFrame([]byte{})
	if frame[0] != 0x81 {
		t.Errorf("expected 0x81, got 0x%02x", frame[0])
	}
	if frame[1] != 0 {
		t.Errorf("expected length 0, got %d", frame[1])
	}
	if len(frame) != 2 {
		t.Errorf("expected total frame length 2, got %d", len(frame))
	}
}

func TestHub_Broadcast(t *testing.T) {
	h := NewHub()

	// net.Pipe で擬似接続を作成
	server1, client1 := net.Pipe()
	server2, client2 := net.Pipe()
	defer client1.Close()
	defer client2.Close()

	ws1 := &wsConn{conn: server1}
	ws2 := &wsConn{conn: server2}
	h.register(ws1)
	h.register(ws2)

	event := Event{Type: "query.blocked", Data: map[string]interface{}{"id": "test123"}}

	var wg sync.WaitGroup
	results := make([]string, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		n, _ := client1.Read(buf)
		if n > 2 {
			results[0] = string(buf[2:n]) // skip frame header
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		n, _ := client2.Read(buf)
		if n > 2 {
			results[1] = string(buf[2:n])
		}
	}()

	h.Broadcast(event)
	wg.Wait()

	for i, r := range results {
		var evt Event
		if err := json.Unmarshal([]byte(r), &evt); err != nil {
			t.Errorf("client %d: failed to unmarshal: %v (raw: %q)", i, err, r)
			continue
		}
		if evt.Type != "query.blocked" {
			t.Errorf("client %d: expected type 'query.blocked', got '%s'", i, evt.Type)
		}
	}

	h.unregister(ws1)
	h.unregister(ws2)
	server1.Close()
	server2.Close()
}

// computeAcceptKey はWebSocketのSec-WebSocket-Acceptキーを計算する。
func computeAcceptKey(key string) string {
	hash := sha1.New()
	hash.Write([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(hash.Sum(nil))
}

func TestHandleWebSocket_MissingUpgrade(t *testing.T) {
	h := NewHub()
	req := httptest.NewRequest("GET", "/ws", nil)
	w := httptest.NewRecorder()
	h.HandleWebSocket(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestHandleWebSocket_MissingKey(t *testing.T) {
	h := NewHub()
	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	h.HandleWebSocket(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestHandleWebSocket_Handshake(t *testing.T) {
	h := NewHub()

	server := httptest.NewServer(http.HandlerFunc(h.HandleWebSocket))
	defer server.Close()

	// httptest.NewServer のアドレスからホスト:ポートを取得
	addr := strings.TrimPrefix(server.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	// WebSocketハンドシェイク送信
	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	handshake := fmt.Sprintf("GET /ws HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", addr, wsKey)
	conn.Write([]byte(handshake))

	// レスポンス読み取り
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("failed to read status line: %v", err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Errorf("expected 101 Switching Protocols, got: %s", strings.TrimSpace(statusLine))
	}

	// ヘッダーを読んでSec-WebSocket-Acceptを検証
	expectedAccept := computeAcceptKey(wsKey)
	foundAccept := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("failed to read header: %v", err)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break // ヘッダー終了
		}
		if strings.HasPrefix(line, "Sec-WebSocket-Accept:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "Sec-WebSocket-Accept:"))
			if val != expectedAccept {
				t.Errorf("expected Accept key %s, got %s", expectedAccept, val)
			}
			foundAccept = true
		}
	}
	if !foundAccept {
		t.Error("Sec-WebSocket-Accept header not found in response")
	}

	// 接続数確認
	time.Sleep(50 * time.Millisecond)
	if h.ClientCount() != 1 {
		t.Errorf("expected 1 client, got %d", h.ClientCount())
	}

	// Broadcastしてデータ受信を確認
	h.Broadcast(Event{Type: "test.event", Data: "hello"})
	buf := make([]byte, 4096)
	n, err := reader.Read(buf)
	if err != nil {
		t.Fatalf("failed to read broadcast: %v", err)
	}

	// WebSocketフレームをパース（FIN+opcode, length, payload）
	if n < 2 {
		t.Fatalf("frame too short: %d bytes", n)
	}
	payloadStart := 2
	payloadLen := int(buf[1] & 0x7F)
	if payloadLen == 126 {
		payloadStart = 4
	}
	payload := buf[payloadStart : payloadStart+payloadLen]

	var evt Event
	if err := json.Unmarshal(payload, &evt); err != nil {
		t.Fatalf("failed to unmarshal event: %v (raw: %q)", err, string(payload))
	}
	if evt.Type != "test.event" {
		t.Errorf("expected event type 'test.event', got '%s'", evt.Type)
	}

	// 切断
	conn.Close()
	time.Sleep(100 * time.Millisecond)
	if h.ClientCount() != 0 {
		t.Errorf("expected 0 clients after disconnect, got %d", h.ClientCount())
	}
}

func TestHub_ConcurrentBroadcast(t *testing.T) {
	h := NewHub()

	// 複数の接続を作成
	const numClients = 5
	servers := make([]net.Conn, numClients)
	clients := make([]net.Conn, numClients)
	for i := 0; i < numClients; i++ {
		s, c := net.Pipe()
		servers[i] = s
		clients[i] = c
		h.register(&wsConn{conn: s})
	}

	// 並行Broadcast
	var wg sync.WaitGroup
	const numBroadcasts = 10

	// 受信側
	for i := 0; i < numClients; i++ {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			buf := make([]byte, 65536)
			received := 0
			for received < numBroadcasts {
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, err := c.Read(buf)
				if err != nil {
					return
				}
				received++
			}
		}(clients[i])
	}

	// 送信側
	for i := 0; i < numBroadcasts; i++ {
		h.Broadcast(Event{Type: "test", Data: i})
	}

	wg.Wait()

	for i := 0; i < numClients; i++ {
		servers[i].Close()
		clients[i].Close()
	}
}

// --- F-06: WebSocket Origin検証テスト ---

func TestWebSocket_OriginRejected(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	handler := NewHandler(interceptor,
		WithWebSocketHub(h),
		WithAllowedOrigin("http://localhost:8080"),
		WithAdminAPIKey("test-key"),
	)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	// Origin mismatch -> 403
	req := httptest.NewRequest("GET", "/ws?token=test-key", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "http://evil.com")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for mismatched origin, got %d", w.Code)
	}
}

func TestWebSocket_OriginAllowed(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	// S-04: 認証未設定で WebSocket を許可するには WithAllowUnauth(true) が必要。
	handler := NewHandler(interceptor,
		WithWebSocketHub(h),
		WithAllowedOrigin("http://localhost:8080"),
		WithAllowUnauth(true),
	)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	// Matching origin -> passes origin check (will fail at WS handshake since httptest.NewRecorder doesn't support Hijack, but should not be 403)
	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "http://localhost:8080")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	// httptest.NewRecorder doesn't support Hijack, so we expect 500 (not 403)
	if w.Code == http.StatusForbidden {
		t.Errorf("origin should have been accepted, but got 403")
	}
}

func TestWebSocket_WildcardOriginAllowsAll(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	// S-04: 認証未設定で WebSocket を許可するには WithAllowUnauth(true) が必要。
	handler := NewHandler(interceptor,
		WithWebSocketHub(h),
		WithAllowedOrigin("*"),
		WithAllowUnauth(true),
	)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "http://any-site.com")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	// Wildcard should not reject any origin (will fail at Hijack, not at origin check)
	if w.Code == http.StatusForbidden {
		t.Errorf("wildcard origin should accept all, but got 403")
	}
}

// --- S-04: WebSocket auth enforcement tests ---

// TestWebSocket_NoAuthConfigured_Rejected は認証も OIDC も未設定で、かつ
// WithAllowUnauth も渡していない場合に WebSocket upgrade が 403 で拒否されることを確認する。
// これにより admin API が誤って公開されたときも WebSocket 経由のイベント漏洩を防ぐ。
func TestWebSocket_NoAuthConfigured_Rejected(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	handler := NewHandler(interceptor, WithWebSocketHub(h))
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 when no auth is configured, got %d", w.Code)
	}
}

// TestWebSocket_AllowUnauthOptIn_Permits は allowUnauth=true の場合、
// 認証未設定でも WebSocket upgrade が 403 にならないことを確認する。
// （実際の Hijack は httptest.NewRecorder では完走しないが、少なくとも 403 にはならない）
func TestWebSocket_AllowUnauthOptIn_Permits(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	handler := NewHandler(interceptor, WithWebSocketHub(h), WithAllowUnauth(true))
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code == http.StatusForbidden {
		t.Errorf("expected not-403 when allowUnauth=true, got %d", w.Code)
	}
}

// TestWebSocket_AllowUnauth_OriginStillEnforced は allowUnauth=true でも
// 明示的に設定された Origin ミスマッチは拒否されることを確認する
// （認証と Origin 検証は直交する）。
func TestWebSocket_AllowUnauth_OriginStillEnforced(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	handler := NewHandler(interceptor,
		WithWebSocketHub(h),
		WithAllowedOrigin("http://trusted.example.com"),
		WithAllowUnauth(true),
	)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "http://evil.example.com")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for origin mismatch even with allowUnauth, got %d", w.Code)
	}
}

// TestWebSocket_AdminAPIKeySet_AllowUnauthIgnored は adminAPIKey が設定されている限り
// allowUnauth=true でも token なしは 403 になることを確認する
// （認証があれば強制する、という既存挙動を維持）。
func TestWebSocket_AdminAPIKeySet_AllowUnauthIgnored(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	handler := NewHandler(interceptor,
		WithWebSocketHub(h),
		WithAdminAPIKey("real-key"),
		WithAllowUnauth(true),
	)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 without token when adminAPIKey is set, got %d", w.Code)
	}
}

func TestWebSocket_NoTokenRejected(t *testing.T) {
	h := NewHub()
	interceptor := proxy.NewApprovalInterceptor(30 * time.Second)
	handler := NewHandler(interceptor,
		WithWebSocketHub(h),
		WithAdminAPIKey("secret-key"),
	)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	// No token when API key set -> 403
	req := httptest.NewRequest("GET", "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 without token, got %d", w.Code)
	}
}

func TestEvent_JSONMarshal(t *testing.T) {
	evt := Event{
		Type: "query.blocked",
		Data: map[string]interface{}{
			"id":    "abc123",
			"query": "DELETE FROM users",
		},
	}

	data, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}

	var decoded Event
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}

	if decoded.Type != "query.blocked" {
		t.Errorf("expected type 'query.blocked', got '%s'", decoded.Type)
	}
}

// --- A-2: WebSocket goroutine リーク / DoS 対策テスト ---

// TestWSConn_Enqueue_NonBlockingUntilFull は bounded send channel が満杯になるまでは
// enqueue が成功し、満杯になると (slow consumer) false を返すことを確認する。
// writeLoop を起動しないので channel は drain されず、buffer 上限がそのまま観測できる。
func TestWSConn_Enqueue_NonBlockingUntilFull(t *testing.T) {
	c := newWSConn(nil) // conn は使わない (writeLoop 未起動)
	frame := buildTextFrame([]byte("x"))

	for i := 0; i < wsSendBuffer; i++ {
		if !c.enqueue(frame) {
			t.Fatalf("enqueue #%d: expected true while buffer has room (cap=%d)", i, wsSendBuffer)
		}
	}
	// バッファ満杯: 次の enqueue は非ブロックで false (DoS にならない)
	if c.enqueue(frame) {
		t.Errorf("enqueue past capacity: expected false (slow consumer), got true")
	}
}

// TestWSConn_Enqueue_AfterClose は close 済みの wsConn への enqueue が false を返し、
// goroutine をブロックしないことを確認する。
func TestWSConn_Enqueue_AfterClose(t *testing.T) {
	c := newWSConn(nil)
	c.close()
	if c.enqueue(buildTextFrame([]byte("x"))) {
		t.Errorf("enqueue after close: expected false, got true")
	}
	// 二重 close で panic しない (closeOnce)
	c.close()
}

// TestHub_Broadcast_DropsSlowConsumer は send buffer が満杯の slow client を
// Broadcast が unregister + close し、かつ Broadcast 自体がブロックしないことを確認する。
func TestHub_Broadcast_DropsSlowConsumer(t *testing.T) {
	h := NewHub()
	// writeLoop を起動しない slow client を登録 (channel が drain されない)。
	slow := newWSConn(nil)
	h.register(slow)

	// バッファを満杯まで埋める。
	frame := buildTextFrame([]byte("y"))
	for i := 0; i < wsSendBuffer; i++ {
		if !slow.enqueue(frame) {
			t.Fatalf("pre-fill enqueue #%d failed", i)
		}
	}

	// 満杯状態で Broadcast → slow client は drop される。
	done := make(chan struct{})
	go func() {
		h.Broadcast(Event{Type: "metrics.update", Data: "z"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Broadcast blocked on slow consumer (DoS path not fixed)")
	}

	if h.ClientCount() != 0 {
		t.Errorf("expected slow consumer to be dropped, ClientCount=%d", h.ClientCount())
	}
	// drop 済み client は done が閉じている。
	select {
	case <-slow.done:
	default:
		t.Error("dropped client's done channel should be closed")
	}
}

// TestHub_Broadcast_WriteLoopDelivers は writeLoop 経路で実際にフレームが
// write deadline 付きで配送されることを確認する (over-drop していないこと)。
func TestHub_Broadcast_WriteLoopDelivers(t *testing.T) {
	h := NewHub()
	server, client := net.Pipe()
	defer client.Close()

	c := newWSConn(server)
	h.register(c)
	go c.writeLoop()

	read := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := client.Read(buf)
		if n > 2 {
			read <- buf[2:n]
		} else {
			read <- nil
		}
	}()

	h.Broadcast(Event{Type: "query.approved", Data: map[string]interface{}{"id": "ok"}})

	select {
	case payload := <-read:
		var evt Event
		if err := json.Unmarshal(payload, &evt); err != nil {
			t.Fatalf("unmarshal delivered frame: %v (raw %q)", err, string(payload))
		}
		if evt.Type != "query.approved" {
			t.Errorf("expected type 'query.approved', got %q", evt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame not delivered via writeLoop")
	}

	c.close()
	h.unregister(c)
}

// TestWSConn_WriteDirect_AppliesDeadline は writeDirect が write deadline を設定し、
// 読み取られない (stalled) net.Pipe への書き込みが無期限ブロックせず
// deadline で error を返すことを確認する (A-2 の核: stalled write の有界化)。
func TestWSConn_WriteDirect_DeadlineUnblocks(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	c := newWSConn(server)

	// net.Pipe は同期。client が読まないので大きめのフレームを書くと deadline まで待つ。
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.writeDirect(buildTextFrame(make([]byte, 4096)))
	}()

	select {
	case err := <-errCh:
		if err == nil {
			t.Error("expected write deadline error on stalled client, got nil")
		}
	case <-time.After(wsWriteTimeout + 3*time.Second):
		t.Fatal("writeDirect did not honor write deadline (blocked indefinitely)")
	}
}

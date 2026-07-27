package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestSanitize(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{"ASCII text", []byte("SELECT 1"), "SELECT 1"},
		{"non-ASCII replaced with dot", []byte{0x00, 0x41, 0x7f, 0x20}, ".A. "},
		{"empty", []byte{}, ""},
		{"mixed", []byte("hello\x00world"), "hello.world"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sanitize(tt.input)
			if got != tt.want {
				t.Errorf("sanitize(%v) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNewProxy(t *testing.T) {
	cfg := Config{
		ListenAddr:  "127.0.0.1:15432",
		BackendAddr: "localhost:5432",
		Interceptor: &LogInterceptor{},
	}
	p := New(cfg)
	if p.config.ListenAddr != cfg.ListenAddr {
		t.Errorf("ListenAddr = %q, want %q", p.config.ListenAddr, cfg.ListenAddr)
	}
	if p.config.BackendAddr != cfg.BackendAddr {
		t.Errorf("BackendAddr = %q, want %q", p.config.BackendAddr, cfg.BackendAddr)
	}
}

func TestLogInterceptor(t *testing.T) {
	interceptor := &LogInterceptor{}

	t.Run("OnClientToServer passes data through", func(t *testing.T) {
		input := []byte("UPDATE users SET name='test'")
		got, err := interceptor.OnClientToServer(input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != string(input) {
			t.Errorf("got %q, want %q", got, input)
		}
	})

	t.Run("OnServerToClient passes data through", func(t *testing.T) {
		input := []byte("OK")
		got, err := interceptor.OnServerToClient(input)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != string(input) {
			t.Errorf("got %q, want %q", got, input)
		}
	})
}

func TestProxyRelay(t *testing.T) {
	// バックエンドとしてエコーサーバーを起動
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start backend listener: %v", err)
	}
	defer backendLn.Close()

	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			conn.Write(buf[:n])
		}
	}()

	// プロキシを起動
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start proxy listener: %v", err)
	}
	defer proxyLn.Close()

	p := &Proxy{
		config: Config{
			BackendAddr: backendLn.Addr().String(),
			Interceptor: nil, // nil interceptor: 純粋なTCPリレーテスト（PG StartupMessageパース不要）
		},
		listener:   proxyLn,
		shutdownCh: make(chan struct{}),
	}

	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		p.handleConnection(conn)
	}()

	// クライアントとしてプロキシに接続
	clientConn, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to proxy: %v", err)
	}
	defer clientConn.Close()

	// データを送信してエコーバックを確認
	msg := []byte("SELECT 1")
	clientConn.Write(msg)

	clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := clientConn.Read(buf)
	if err != nil {
		t.Fatalf("failed to read echo: %v", err)
	}
	if string(buf[:n]) != string(msg) {
		t.Errorf("echo mismatch: got %q, want %q", buf[:n], msg)
	}
}

// buildPGSimpleQuery はテスト用にPG SimpleQueryメッセージを構築する。
func buildPGSimpleQuery(sql string) []byte {
	payloadLen := 4 + len(sql) + 1 // 4バイト長さ + SQL + NUL
	msg := make([]byte, 1+payloadLen)
	msg[0] = 'Q'
	binary.BigEndian.PutUint32(msg[1:5], uint32(payloadLen))
	copy(msg[5:], sql)
	msg[len(msg)-1] = 0
	return msg
}

// F-43: readPGMessage がPGメッセージを正しく読み取ることを検証
func TestReadPGMessage(t *testing.T) {
	sql := "DELETE FROM users WHERE id = 1"
	pgMsg := buildPGSimpleQuery(sql)

	reader := bufio.NewReader(bytes.NewReader(pgMsg))
	msg, err := readPGMessage(reader)
	if err != nil {
		t.Fatalf("readPGMessage failed: %v", err)
	}
	if !bytes.Equal(msg, pgMsg) {
		t.Errorf("readPGMessage returned %d bytes, want %d", len(msg), len(pgMsg))
	}
	if msg[0] != 'Q' {
		t.Errorf("tag = %c, want Q", msg[0])
	}
}

// F-43: 複数のPGメッセージが連結されたストリームを正しく分離する
func TestReadPGMessage_MultipleMessages(t *testing.T) {
	msg1 := buildPGSimpleQuery("SELECT 1")
	msg2 := buildPGSimpleQuery("DELETE FROM users")

	combined := append(msg1, msg2...)
	reader := bufio.NewReader(bytes.NewReader(combined))

	// 1つ目のメッセージ
	got1, err := readPGMessage(reader)
	if err != nil {
		t.Fatalf("readPGMessage #1 failed: %v", err)
	}
	if !bytes.Equal(got1, msg1) {
		t.Errorf("message 1: got %d bytes, want %d", len(got1), len(msg1))
	}

	// 2つ目のメッセージ
	got2, err := readPGMessage(reader)
	if err != nil {
		t.Fatalf("readPGMessage #2 failed: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Errorf("message 2: got %d bytes, want %d", len(got2), len(msg2))
	}
}

// F-43: isPGMessageTag が正しいタグを識別する
func TestIsPGMessageTag(t *testing.T) {
	valid := []byte{'Q', 'P', 'B', 'E', 'D', 'C', 'S', 'H', 'X', 'p', 'd', 'c', 'f'}
	for _, b := range valid {
		if !isPGMessageTag(b) {
			t.Errorf("isPGMessageTag(%c) = false, want true", b)
		}
	}

	invalid := []byte{'A', 'Z', '0', ' ', 0x00, 0xFF}
	for _, b := range invalid {
		if isPGMessageTag(b) {
			t.Errorf("isPGMessageTag(0x%02x) = true, want false", b)
		}
	}
}

// F-43: relayPGMessages がPGメッセージ境界で interceptor に渡すことを検証
func TestRelayPGMessages_FullMessage(t *testing.T) {
	// interceptor が受け取ったメッセージを記録
	var received [][]byte
	var mu sync.Mutex
	interceptor := &testRecordInterceptor{
		onC2S: func(data []byte) ([]byte, error) {
			mu.Lock()
			cp := make([]byte, len(data))
			copy(cp, data)
			received = append(received, cp)
			mu.Unlock()
			return data, nil
		},
	}

	// PGメッセージ2つを送信
	msg1 := buildPGSimpleQuery("SELECT 1")
	msg2 := buildPGSimpleQuery("UPDATE users SET x=1")

	clientConn, serverConn := net.Pipe()
	dstRead, dstConn := net.Pipe()

	p := &Proxy{shutdownCh: make(chan struct{})}

	done := make(chan struct{})
	go func() {
		p.relayPGMessages(serverConn, dstConn, interceptor)
		close(done)
	}()

	// dst側を読み捨てるgoroutine（書き込みブロック防止）
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, err := dstRead.Read(buf); err != nil {
				return
			}
		}
	}()

	// 2メッセージを連結して一気に送信（TCPコアレスシングのシミュレーション）
	combined := append(msg1, msg2...)
	clientConn.Write(combined)
	clientConn.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relayPGMessages did not return")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(received))
	}
	if !bytes.Equal(received[0], msg1) {
		t.Errorf("message 1: got %d bytes, want %d", len(received[0]), len(msg1))
	}
	if !bytes.Equal(received[1], msg2) {
		t.Errorf("message 2: got %d bytes, want %d", len(received[1]), len(msg2))
	}
}

// testRecordInterceptor はテスト用のインターセプタ。
type testRecordInterceptor struct {
	onC2S func(data []byte) ([]byte, error)
}

func (t *testRecordInterceptor) OnClientToServer(data []byte) ([]byte, error) {
	if t.onC2S != nil {
		return t.onC2S(data)
	}
	return data, nil
}

func (t *testRecordInterceptor) OnServerToClient(data []byte) ([]byte, error) {
	return data, nil
}

// --- T-06: connection leak verification tests ---

// waitGoroutineDelta は before の goroutine 数からの差分を、最大 timeout まで polling で待つ。
// 正数であれば >= delta、負数であれば <= delta になるまで待つ。
// timeout 超過時は最後に観測した値を返す。
func waitGoroutineDelta(before int, targetMax int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		runtime.GC()
		cur := runtime.NumGoroutine()
		diff := cur - before
		if diff <= targetMax {
			return diff
		}
		time.Sleep(50 * time.Millisecond)
	}
	runtime.GC()
	return runtime.NumGoroutine() - before
}

// TestProxy_LeakOnBackendUnreachable はバックエンド接続失敗時の goroutine リーク検証。
// backend が存在しないポートなら net.DialTimeout がエラー → handleConnection が return。
// goroutine 数が元に戻ること。
func TestProxy_LeakOnBackendUnreachable(t *testing.T) {
	// 使われていないポートを捕まえる
	// 実装は非到達ポート 127.0.0.1:1 へ 10s timeout で dial するが、
	// Windows の Loopback では即座に RST が返るため実用上すぐ完了する。
	runtime.GC()
	before := runtime.NumGoroutine()

	for i := 0; i < 5; i++ {
		p := &Proxy{
			config: Config{
				BackendAddr: "127.0.0.1:1", // unreachable
				DBType:      "postgresql",
				Interceptor: &LogInterceptor{}, // ensure auth parsing path is taken
			},
			shutdownCh: make(chan struct{}),
		}

		// client pipe: handleConnection に渡す
		clientSide, proxySide := net.Pipe()
		done := make(chan struct{})
		go func() {
			p.handleConnection(proxySide)
			close(done)
		}()
		// client 側は即座に閉じる
		clientSide.Close()

		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("handleConnection did not return after backend unreachable")
		}
	}

	delta := waitGoroutineDelta(before, 2, 3*time.Second)
	if delta > 2 {
		t.Errorf("goroutine leak: %d goroutines remain after backend-unreachable scenarios", delta)
	}
}

// TestProxy_LeakOnStartupDeadline は StartupMessage が来ない場合に
// readPGStartupMessage の deadline で抜けて goroutine が漏れないことを検証する。
//
// NOTE: readPGStartupMessage は現在 30s の deadline を使っているため、
// test は bakcend_addr を到達可能な stub に差し替え、clientConn からは StartupMessage を
// 一切送らずに close する。
func TestProxy_LeakOnStartupDeadline(t *testing.T) {
	// backend stub listener
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backend.Close()
	// accept and discard
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				io.Copy(io.Discard, c)
				c.Close()
			}(c)
		}
	}()

	runtime.GC()
	before := runtime.NumGoroutine()

	// クライアント: 接続するが何も送らずに close する
	// 直接 handleConnection を呼び、deadline を実時間で待つのは時間がかかるので、
	// client pipe を使い、 deadline ではなく close で抜けるパターンを検証する。
	p := &Proxy{
		config: Config{
			BackendAddr: backend.Addr().String(),
			DBType:      "postgresql",
			Interceptor: NewApprovalInterceptor(1 * time.Second),
		},
		shutdownCh: make(chan struct{}),
	}

	// TCP client を使う（SetDeadline が正しく動作するため）
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()

	done := make(chan struct{})
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			close(done)
			return
		}
		p.handleConnection(conn)
		close(done)
	}()

	clientConn, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	// 何も送らずに即 close
	clientConn.Close()

	select {
	case <-done:
	case <-time.After(35 * time.Second):
		t.Fatal("handleConnection did not return on close-without-startup")
	}

	delta := waitGoroutineDelta(before, 2, 3*time.Second)
	if delta > 2 {
		t.Errorf("goroutine leak: %d goroutines remain after startup-deadline scenarios", delta)
	}
}

// TestProxy_LeakOnMySQLOversizedPacket は MySQL を触るため proxy_mysql_test.go
// (//go:build pro) へ移設 (OSS-SPLIT S1 PR3)。

// TestProxy_LeakOnTLSHandshakeFailure は TLS handshake 失敗時のリークを検証する。
// client が SSLRequest を送った後、TLS handshake で不正なデータを送ると
// handshake が失敗し、handleConnection が return するはず。
func TestProxy_LeakOnTLSHandshakeFailure(t *testing.T) {
	// 自己署名 TLS 設定
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generateTestCert: %v", err)
	}

	// backend stub
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				io.Copy(io.Discard, c)
				c.Close()
			}(c)
		}
	}()

	runtime.GC()
	before := runtime.NumGoroutine()

	p := &Proxy{
		config: Config{
			BackendAddr: backend.Addr().String(),
			DBType:      "postgresql",
			Interceptor: NewApprovalInterceptor(1 * time.Second),
			TLSConfig:   &tls.Config{Certificates: []tls.Certificate{cert}},
		},
		shutdownCh: make(chan struct{}),
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()

	done := make(chan struct{})
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			close(done)
			return
		}
		p.handleConnection(conn)
		close(done)
	}()

	clientConn, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	// SSLRequest: 8 bytes: length=8, code=80877103
	sslReq := make([]byte, 8)
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], sslRequestCode)
	clientConn.Write(sslReq)

	// proxy から 'S' (SSL accepted) を受け取る
	resp := make([]byte, 1)
	clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(clientConn, resp); err != nil {
		t.Fatalf("read SSL accept: %v", err)
	}
	if resp[0] != 'S' {
		t.Fatalf("expected 'S', got %c", resp[0])
	}

	// 不正な TLS data を送りつけて handshake を失敗させる
	clientConn.Write(bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 16))
	clientConn.Close()

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("handleConnection did not return on TLS handshake failure")
	}

	delta := waitGoroutineDelta(before, 2, 3*time.Second)
	if delta > 2 {
		t.Errorf("goroutine leak: %d goroutines remain after TLS handshake failure", delta)
	}
}

// TestProxy_ConnClosedOnError は各エラーパスで clientConn / backendConn が
// きちんと close されていることを検証する。SetDeadline でちょっとした read を試み、
// net.ErrClosed になれば close されている。
func TestProxy_ConnClosedOnError(t *testing.T) {
	// backend がすぐ close するシナリオ
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backend.Close()

	acceptedCh := make(chan net.Conn, 1)
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		acceptedCh <- c
	}()

	p := &Proxy{
		config: Config{
			BackendAddr: backend.Addr().String(),
			DBType:      "postgresql",
			Interceptor: NewApprovalInterceptor(1 * time.Second),
		},
		shutdownCh: make(chan struct{}),
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()

	handleDone := make(chan struct{})
	var proxyClientConn net.Conn
	go func() {
		conn, _ := proxyLn.Accept()
		proxyClientConn = conn
		p.handleConnection(conn)
		close(handleDone)
	}()

	clientConn, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	// backend accept を待つ
	var backendConn net.Conn
	select {
	case backendConn = <-acceptedCh:
	case <-time.After(3 * time.Second):
		clientConn.Close()
		t.Fatal("backend did not accept")
	}

	// backend 側を突然 close → proxy の backendRead が EOF → relay 終了 → handleConnection 終了
	backendConn.Close()
	clientConn.Close()

	select {
	case <-handleDone:
	case <-time.After(10 * time.Second):
		t.Fatal("handleConnection did not return")
	}

	// handleConnection が終了していれば defer clientConn.Close() が呼ばれているはず
	// proxyClientConn を再 Read しても net.ErrClosed のはず
	if proxyClientConn != nil {
		proxyClientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, 1)
		_, err := proxyClientConn.Read(buf)
		if err == nil {
			t.Error("expected error reading from closed conn, got nil")
		}
	}
}

// --- Helpers ---

// generateTestCert は自己署名の ECDSA P-256 証明書を動的に生成する。
// 外部ライブラリゼロで crypto/ecdsa + crypto/x509 + crypto/rand + encoding/pem 使用。
func generateTestCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

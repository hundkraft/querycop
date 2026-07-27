package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/hundkraft/querycop/pkg/ratelimit"
)

// Interceptor はクライアント↔PostgreSQL間を流れるバイトデータを
// 検査・変換するためのインターフェース。
// 将来的にSQLパースやアクセス制御をここに差し込む。
type Interceptor interface {
	// OnClientToServer はクライアントからサーバーへ向かうデータを処理する。
	// 戻り値のバイト列が実際にサーバーへ送られる。
	OnClientToServer(data []byte) ([]byte, error)

	// OnServerToClient はサーバーからクライアントへ向かうデータを処理する。
	// 戻り値のバイト列が実際にクライアントへ送られる。
	OnServerToClient(data []byte) ([]byte, error)
}

// Config はプロキシの設定を保持する。
type Config struct {
	ListenAddr  string             // リッスンするアドレス (例: ":15432")
	BackendAddr string             // バックエンドPostgreSQLのアドレス (例: "localhost:5432")
	Interceptor Interceptor        // nil の場合はインターセプトしない
	Metrics     MetricsSink        // nil の場合はメトリクス無効 (OSS-SPLIT PR4a: seam interface。*metrics.Collector が満たす)
	RateLimiter *ratelimit.Limiter // nil の場合はレートリミット無効
	DBType      string             // "postgresql" or "mysql" (デフォルト: "postgresql")
	TLSConfig   *tls.Config        // nil の場合はプロキシ TLS 無効（SSLRequest を 'N' で拒否）

	// CDB-1: proxy→backend TLS for PostgreSQL. nil preserves pre-CDB-1
	// behavior (plain TCP backend dial; no SSLRequest sent to backend).
	// Bootstrap populates this from GATEKEEPER_BACKEND_TLS_* env vars;
	// library embedders that want backend TLS must set it explicitly.
	// MySQL handshake is structurally different and is handled by CDB-2.
	BackendTLS *BackendTLSConfig

	// CDB-3: IAM-token / ephemeral-credential authenticator. When set,
	// the proxy MINTS a fresh backend password per connection via the
	// configured command (typically `aws rds generate-db-auth-token`,
	// `gcloud sql generate-login-token`, or operator-supplied helper)
	// and substitutes it into the backend auth exchange — PG side
	// rewrites the PasswordMessage; MySQL side rewrites the
	// mysql_clear_password auth-response in the Handshake Response.
	//
	// nil preserves pre-CDB-3 behavior (client's actual password is
	// forwarded unchanged). Bootstrap populates this from
	// GATEKEEPER_BACKEND_TOKEN_CMD and enforces the "TLS must be
	// require/verify-*" safety guard so tokens never leave the proxy
	// over a plaintext-fallback path.
	BackendAuth Authenticator

	// CDB-4: backend pooler topology hint. Observability-only; the
	// proxy does NOT parse client SQL to enforce pool-mode constraints.
	// Zero value (PoolerNone) preserves pre-CDB-4 behavior. Bootstrap
	// populates this from GATEKEEPER_BACKEND_POOLER and emits a single
	// startup log line describing the topology when non-empty. See
	// internal documentation for the design pin.
	BackendPooler PoolerMode
}

// Proxy はTCPプロキシ本体。
type Proxy struct {
	config      Config
	listener    net.Listener
	activeConns sync.WaitGroup
	shutdownCh  chan struct{}
	connsMu     sync.Mutex
	conns       []net.Conn // アクティブ接続のトラッキング（graceful shutdown用）
}

// New は新しい Proxy を生成する。
func New(cfg Config) *Proxy {
	// Normalize a typed-nil Config.Metrics (e.g. Config{Metrics:
	// (*metrics.Collector)(nil)}) so the hot path's `if p.config.Metrics
	// != nil` guards see a genuine nil rather than a non-nil interface
	// wrapping a nil pointer (same trap the With* setters guard against).
	if nilish(cfg.Metrics) {
		cfg.Metrics = nil
	}
	return &Proxy{config: cfg, shutdownCh: make(chan struct{})}
}

// Start はリッスンを開始し、接続を受け付けるループに入る。
// ブロッキング呼び出し。
func (p *Proxy) Start() error {
	ln, err := net.Listen("tcp", p.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", p.config.ListenAddr, err)
	}
	p.listener = ln
	slog.Info("Querycop listening",
		slog.String("listen", p.config.ListenAddr),
		slog.String("backend", p.config.BackendAddr))
	if p.config.TLSConfig != nil {
		slog.Info("proxy TLS termination enabled")
	} else {
		slog.Warn("proxy TLS not configured. Client connections are plaintext. Set GATEKEEPER_PROXY_TLS_CERT/KEY or use a TLS-terminating load balancer.")
	}

	for {
		clientConn, err := ln.Accept()
		if err != nil {
			// リスナーが閉じられた場合はループを抜ける
			if errors.Is(err, net.ErrClosed) {
				slog.Info("listener closed, stopping accept loop")
				return nil
			}
			slog.Error("accept error", slog.String("error", err.Error()))
			continue
		}
		go p.handleConnection(clientConn)
	}
}

// ListenAddr はプロキシがリッスンしているアドレスを返す。
// まだリッスンしていない場合は空文字を返す。
func (p *Proxy) ListenAddr() string {
	if p.listener != nil {
		return p.listener.Addr().String()
	}
	return ""
}

// Stop はリスナーを閉じてプロキシを停止する。
// アクティブ接続にデッドラインを設定し、最大30秒待機する。
// R-03: ApprovalInterceptor が設定されている場合、その baseCtx も cancel して
// 進行中の Redis state store 呼び出しを中断する。
func (p *Proxy) Stop() error {
	if p.listener != nil {
		p.listener.Close()
	}

	// R-03: interceptor の lifecycle context を cancel
	if ai, ok := p.config.Interceptor.(*ApprovalInterceptor); ok {
		ai.Shutdown()
	}

	// アクティブ接続にデッドラインを設定して Read をアンブロック
	deadline := time.Now().Add(10 * time.Second)
	p.connsMu.Lock()
	for _, conn := range p.conns {
		conn.SetDeadline(deadline)
	}
	p.connsMu.Unlock()

	// 実行中のコネクションが完了するまで最大30秒待機
	done := make(chan struct{})
	go func() {
		p.activeConns.Wait()
		close(done)
	}()
	select {
	case <-done:
		slog.Info("all connections drained")
	case <-time.After(30 * time.Second):
		slog.Warn("shutdown timeout, forcing close")
	}
	return nil
}

// trackConn はアクティブ接続を追跡リストに追加する。
func (p *Proxy) trackConn(conn net.Conn) {
	p.connsMu.Lock()
	p.conns = append(p.conns, conn)
	p.connsMu.Unlock()
}

// untrackConn はアクティブ接続を追跡リストから除去する。
func (p *Proxy) untrackConn(conn net.Conn) {
	p.connsMu.Lock()
	for i, c := range p.conns {
		if c == conn {
			p.conns = append(p.conns[:i], p.conns[i+1:]...)
			break
		}
	}
	p.connsMu.Unlock()
}

// handleConnection は1つのクライアント接続を処理する。
func (p *Proxy) handleConnection(clientConn net.Conn) {
	p.activeConns.Add(1)
	defer p.activeConns.Done()
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic recovered in handleConnection", slog.Any("panic", r))
		}
	}()
	p.trackConn(clientConn)
	defer p.untrackConn(clientConn)
	defer clientConn.Close()

	// TCP Keep-Alive設定（LB/NATのアイドルタイムアウト防止）
	if tc, ok := clientConn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(1 * time.Minute)
	}

	clientAddr := clientConn.RemoteAddr().String()

	// レートリミット判定
	if p.config.RateLimiter != nil {
		host, _, _ := net.SplitHostPort(clientAddr)
		if !p.config.RateLimiter.Allow(host) {
			slog.Warn("rate limited", slog.String("client", clientAddr))
			return
		}
	}

	slog.Info("new connection", slog.String("client", clientAddr))

	if p.config.Metrics != nil {
		p.config.Metrics.IncConnectionsActive()
		defer p.config.Metrics.DecConnectionsActive()
	}

	backendConn, err := net.DialTimeout("tcp", p.config.BackendAddr, 10*time.Second)
	if err != nil {
		slog.Error("failed to connect to backend",
			slog.String("backend", p.config.BackendAddr),
			slog.String("error", err.Error()))
		return
	}
	// CDB-1 P2 review fix: close via closure so the deferred call resolves
	// `backendConn` at function exit, not at defer-statement time. After
	// `backendConn = upgraded` below, this defer needs to close the
	// tls.Conn (which sends TLS close_notify and then closes the TCP
	// socket), not the original *net.TCPConn — the latter would skip
	// close_notify and leak the tls.Conn until GC.
	defer func() { _ = backendConn.Close() }()

	// TCP Keep-Alive設定（LB/NATのアイドルタイムアウト防止）
	//
	// CDB-1: KeepAlive must be set on the *TCP* conn before any TLS wrapping;
	// once tls.Client wraps the socket the underlying *net.TCPConn is no longer
	// directly addressable. The TLS layer doesn't override the kernel-level
	// keep-alive setting we apply here.
	if tc, ok := backendConn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(1 * time.Minute)
	}

	// CDB-1: optional proxy→backend TLS upgrade for PostgreSQL.
	// Only runs for DBType=postgresql AND when Config.BackendTLS is set
	// (bootstrap populates it from env vars; library embedders opt in).
	// MySQL is intentionally untouched until CDB-2 — its handshake shape
	// doesn't admit the same SSLRequest/'N'-fallback contract.
	if p.config.DBType != "mysql" && p.config.BackendTLS != nil {
		upgraded, terr := negotiateBackendTLS(backendConn, p.config.BackendTLS, p.config.BackendAddr)
		if terr != nil {
			slog.Error("backend TLS negotiation failed",
				slog.String("backend", p.config.BackendAddr),
				slog.String("error", terr.Error()))
			return
		}
		// The closure-style defer above (line ~180) will now close
		// `upgraded` (a *tls.Conn) instead of the original TCP conn,
		// so TLS close_notify is sent before the socket goes down.
		backendConn = upgraded
	}

	slog.Info("connected to backend",
		slog.String("backend", p.config.BackendAddr),
		slog.String("client", clientAddr))

	// プロトコル別のハンドシェイク処理。
	// WIRING-2: PostgreSQL の SSLRequest 経由で TLS upgrade した場合、後段の
	// relay は **TLS 接続** に対して行わなければならない。元バージョンは
	// parseStartupAndWrapInterceptor 内のローカル変数だけを差し替えていたので
	// 平文 TCP のまま relay を開始していた (= TLS の意味なし)。返り値で
	// 差し替え後の net.Conn を受け取り、上書きする。
	interceptor := p.config.Interceptor
	if p.config.DBType == "mysql" {
		// OSS-SPLIT S1 PR3: the MySQL handshake (CDB-2 backend TLS + CDB-3
		// token injection + interceptor context attach) lives behind the
		// handleMySQLHandshake seam — the Pro implementation is in
		// proxy_mysql.go, the Community stub (fail-closed) in
		// proxy_community.go. Behavior is unchanged: the seam threads the
		// possibly-updated backendConn + interceptor back through return
		// values exactly as the previous inline branch mutated the locals.
		newBackend, newInterceptor, herr := p.handleMySQLHandshake(clientConn, backendConn, interceptor, clientAddr)
		if herr != nil {
			slog.Error("mysql handshake failed",
				slog.String("backend", p.config.BackendAddr),
				slog.String("error", herr.Error()))
			return
		}
		backendConn = newBackend
		interceptor = newInterceptor
	} else {
		// PostgreSQL: client-first startup message (SSLRequest を含む).
		// CDB-3: the handshake function ALSO has to run when BackendAuth
		// is configured so the proxy can intercept the auth exchange
		// after StartupMessage — relying on the relay-loop pass-through
		// in that case would mean the proxy never sees the
		// Authentication request, and the token never gets minted. This
		// mirrors the CDB-2 P1#1 fix: protocol-aware operations must
		// not be gated on interceptor != nil.
		if interceptor != nil || p.config.BackendAuth != nil {
			newConn, newInterceptor, err := p.parseStartupAndWrapInterceptor(clientConn, backendConn, interceptor, clientAddr)
			if err != nil {
				slog.Error("pg startup/auth handshake failed",
					slog.String("backend", p.config.BackendAddr),
					slog.String("error", err.Error()))
				return
			}
			clientConn = newConn
			interceptor = newInterceptor
		}
	}

	// セッション記録の終了をdefer登録
	if ci, ok := interceptor.(*connectionInterceptor); ok {
		defer ci.EndSession()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	if p.config.DBType == "mysql" {
		// OSS-SPLIT S1 PR3: MySQL relay startup is behind the
		// startMySQLRelay seam (Pro: proxy_mysql.go raw chunk relay with
		// COM_QUERY detection; Community: fail-closed stub that just
		// releases the two wg tokens). wg.Add(2) above pairs with the two
		// wg.Done() either implementation performs.
		p.startMySQLRelay(&wg, clientConn, backendConn, interceptor)
	} else {
		// PostgreSQL: PG message framing
		go func() {
			defer wg.Done()
			p.relayWith(clientConn, backendConn, dirClientToServer, interceptor)
		}()
		go func() {
			defer wg.Done()
			p.relayWith(backendConn, clientConn, dirServerToClient, interceptor)
		}()
	}

	wg.Wait()
	slog.Info("connection closed", slog.String("client", clientAddr))
}

// parseStartupAndWrapInterceptor は PostgreSQL の SSLRequest / StartupMessage
// を処理し、(差し替え後の clientConn, 接続コンテキスト付きの interceptor) を返す。
//
// WIRING-2: 旧版は SSLRequest -> TLS upgrade 後の tlsConn をローカル変数だけに
// 代入していたため、handleConnection は元の TCP 接続で relay を開始してしまい、
// TLS の意味がなかった。今は新 conn を返り値で渡す。
//
// エラー時は (nil, nil) を返す ⇒ 呼び出し側はコネクションを諦める。
// CDB-3 review fix: returns explicit error instead of using (nil, nil) as
// a failure sentinel. The function ALSO runs when BackendAuth is set even
// if interceptor is nil — token injection must not be gated on the
// presence of an ApprovalInterceptor.
func (p *Proxy) parseStartupAndWrapInterceptor(clientConn, backendConn net.Conn, interceptor Interceptor, clientAddr string) (net.Conn, Interceptor, error) {
	// PostgreSQL StartupMessage を長さフィールドに基づいて完全に読む
	data, err := readPGStartupMessage(clientConn, 30*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("read startup message: %w", err)
	}

	// SSLRequest の処理
	info, parseErr := ParseStartupMessage(data)
	if parseErr == nil && info.IsSSL {
		if p.config.TLSConfig != nil {
			// TLS 設定あり: SSL を受け入れて TLS upgrade
			if _, err := clientConn.Write([]byte("S")); err != nil {
				return nil, nil, fmt.Errorf("send SSL acceptance: %w", err)
			}
			tlsConn := tls.Server(clientConn, p.config.TLSConfig)
			if err := tlsConn.Handshake(); err != nil {
				return nil, nil, fmt.Errorf("client TLS handshake: %w", err)
			}
			clientConn = tlsConn
			slog.Info("client TLS connection established")
		} else {
			// TLS 未設定: SSL を拒否
			slog.Warn("SSL/TLS connection requested but proxy TLS not configured. Rejecting with 'N'. Set GATEKEEPER_PROXY_TLS_CERT/KEY or use a TLS-terminating load balancer.")
			if _, err := clientConn.Write([]byte("N")); err != nil {
				return nil, nil, fmt.Errorf("send SSL rejection: %w", err)
			}
		}

		// 次のパケット（実際のStartupMessage）を読む
		data, err = readPGStartupMessage(clientConn, 30*time.Second)
		if err != nil {
			return nil, nil, fmt.Errorf("read startup message after SSL handshake: %w", err)
		}
		info, parseErr = ParseStartupMessage(data)
	}

	// StartupMessage をバックエンドに転送
	if _, err := backendConn.Write(data); err != nil {
		return nil, nil, fmt.Errorf("forward startup message to backend: %w", err)
	}

	if parseErr != nil {
		slog.Warn("failed to parse startup message (continuing without user context)", slog.String("error", parseErr.Error()))
		// CDB-3: BackendAuth needs the user name; if we couldn't parse
		// the StartupMessage we have no user to pass to the mint command,
		// so we can't safely inject. Bail out — the operator will see
		// the parse failure in the log and can investigate.
		if p.config.BackendAuth != nil {
			return nil, nil, fmt.Errorf("BackendAuth configured but could not parse StartupMessage for user name: %w", parseErr)
		}
		return clientConn, interceptor, nil
	}

	slog.Info("PostgreSQL connection",
		slog.String("user", info.User),
		slog.String("database", info.Database))

	// コネクションメトリクスを記録
	if p.config.Metrics != nil {
		p.config.Metrics.IncConnectionsTotal(map[string]string{"user": info.User})
	}

	// CDB-3: inject IAM token into the backend auth exchange. Reads the
	// server's Authentication request, sends our token in a synthesized
	// PasswordMessage (cleartext or MD5-hashed per server response).
	// On SASL/SCRAM, returns a clear error (CDB-3 scope). Connection
	// aborts; no plaintext fallback.
	if p.config.BackendAuth != nil {
		if err := injectPGBackendToken(clientConn, backendConn, p.config.BackendAuth, info.User, p.config.BackendAddr); err != nil {
			return nil, nil, fmt.Errorf("inject pg backend token: %w", err)
		}
	}

	// ApprovalInterceptor の場合はコネクション固有のラッパーを作成
	if ai, ok := interceptor.(*ApprovalInterceptor); ok {
		ctx := ConnectionContext{
			DBUser:     info.User,
			Database:   info.Database,
			ClientAddr: clientAddr,
			DBType:     p.config.DBType, // "postgresql" / "" — PG masking 経路を有効化
		}
		return clientConn, ai.WithConnection(ctx), nil
	}

	return clientConn, interceptor, nil
}

// readPGStartupMessage はPostgreSQLのStartupMessage/SSLRequestを
// 長さフィールドに基づいて完全に読み取る。
// StartupMessage形式: [4バイト長さ][4バイトプロトコルバージョン][パラメータ...]
// SSLRequest形式: [4バイト長さ=8][4バイトSSLコード]
func readPGStartupMessage(conn net.Conn, timeout time.Duration) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})

	// 先頭4バイト（メッセージ長）を読む
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, fmt.Errorf("failed to read message length: %w", err)
	}

	msgLen := int(lenBuf[0])<<24 | int(lenBuf[1])<<16 | int(lenBuf[2])<<8 | int(lenBuf[3])
	if msgLen < 8 || msgLen > 65536 {
		return nil, fmt.Errorf("invalid startup message length: %d", msgLen)
	}

	// 残りを読む
	data := make([]byte, msgLen)
	copy(data[:4], lenBuf)
	if _, err := io.ReadFull(conn, data[4:]); err != nil {
		return nil, fmt.Errorf("failed to read startup message body: %w", err)
	}

	return data, nil
}

type direction int

const (
	dirClientToServer direction = iota
	dirServerToClient
)

// relay はデータを src から dst へコピーする。
// Interceptor が設定されている場合は各チャンクをインターセプトする。
func (p *Proxy) relay(src, dst net.Conn, dir direction) {
	p.relayWith(src, dst, dir, p.config.Interceptor)
}

// relayWith は指定された Interceptor を使ってデータを src から dst へコピーする。
// Client→Server 方向では PG メッセージ境界に沿って完全なメッセージ単位で interceptor に渡す。
// Server→Client 方向では raw chunks をそのまま渡す（パフォーマンス優先）。
func (p *Proxy) relayWith(src, dst net.Conn, dir direction, interceptor Interceptor) {
	// SEC 監査 R2 (P-07): relay は子 goroutine で走るため handleConnection の
	// recover では捕捉できない。インターセプタ/マスキング由来の panic を 1 接続に
	// 封じ込め (ログ + 接続切断)、プロキシ全体のクラッシュ (= リモート DoS) を防ぐ。
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic recovered in relayWith", slog.Any("panic", r), slog.Any("dir", dir))
		}
	}()
	// 全ての終了パスで相手側を確実に閉じ、もう片方のrelayをunblockする
	defer closeWrite(dst)
	defer src.Close()

	if interceptor == nil {
		if _, err := io.Copy(dst, src); err != nil {
			slog.Debug("copy error", slog.String("error", err.Error()))
		}
		return
	}

	// Client→Server: PG メッセージフレーミングで interceptor に渡す
	if dir == dirClientToServer {
		p.relayPGMessages(src, dst, interceptor)
		return
	}

	// Server→Client: PG メッセージフレーミングで interceptor に渡す
	// masking pipeline が RowDescription/DataRow のメッセージ境界に依存するため、
	// raw chunk relay ではなく message 単位で処理する。
	p.relayPGMessagesS2C(src, dst, interceptor)
}

// relayPGMessages はPostgreSQLプロトコルのメッセージ境界に沿って
// 完全なメッセージ単位で interceptor.OnClientToServer に渡す。
// PGメッセージ形式: [1バイトタグ][4バイト長さ(自身含む)][payload]
// SimpleQuery ('Q'), Parse ('P'), Execute ('E') 等を正しく扱う。
func (p *Proxy) relayPGMessages(src, dst net.Conn, interceptor Interceptor) {
	reader := bufio.NewReaderSize(src, 64*1024)

	for {
		// 先頭1バイト（メッセージタグ）を覗き見
		peek, err := reader.Peek(1)
		if err != nil {
			if err != io.EOF {
				slog.Debug("pg read error", slog.String("error", err.Error()))
			}
			return
		}

		// PGメッセージかどうかの簡易チェック
		// 通常のPGメッセージタグ: 'Q'(SimpleQuery), 'P'(Parse), 'B'(Bind),
		// 'E'(Execute), 'D'(Describe), 'C'(Close), 'S'(Sync), 'H'(Flush),
		// 'X'(Terminate), 'p'(password), 'd'(CopyData), 'c'(CopyDone), 'f'(CopyFail)
		tag := peek[0]
		if isPGMessageTag(tag) {
			msg, err := readPGMessage(reader)
			if err != nil {
				if err != io.EOF {
					slog.Debug("pg message read error", slog.String("error", err.Error()))
				}
				return
			}

			processed, procErr := interceptor.OnClientToServer(msg)
			if procErr != nil {
				slog.Debug("interceptor error", slog.String("error", procErr.Error()))
				// P-1 (対称化): C→S の interceptor が将来 fail-closed で
				// (errResp, err) を返す場合に備え、processed が非 nil なら
				// 切断前に dst (= backend) へ届ける。現状の OnClientToServer は
				// deny 時に (nil, err) を返すため通常はこの分岐に入らないが、
				// S2C 側と挙動を揃えて意図しない errResp 握り潰しを防ぐ。
				if len(processed) > 0 {
					if _, writeErr := dst.Write(processed); writeErr != nil {
						slog.Debug("c2s fail-closed errResp write error", slog.String("error", writeErr.Error()))
					}
				}
				return
			}
			if _, writeErr := dst.Write(processed); writeErr != nil {
				slog.Debug("write error", slog.String("error", writeErr.Error()))
				return
			}
		} else {
			// PGメッセージでないデータ（認証レスポンス等）はチャンク単位で転送
			buf := make([]byte, 32*1024)
			n, readErr := reader.Read(buf)
			if n > 0 {
				processed, procErr := interceptor.OnClientToServer(buf[:n])
				if procErr != nil {
					slog.Debug("interceptor error", slog.String("error", procErr.Error()))
					// P-1 (対称化): fail-closed の errResp があれば握り潰さず転送。
					if len(processed) > 0 {
						if _, writeErr := dst.Write(processed); writeErr != nil {
							slog.Debug("c2s fail-closed errResp write error", slog.String("error", writeErr.Error()))
						}
					}
					return
				}
				if _, writeErr := dst.Write(processed); writeErr != nil {
					slog.Debug("write error", slog.String("error", writeErr.Error()))
					return
				}
			}
			if readErr != nil {
				if readErr != io.EOF {
					slog.Debug("read error", slog.String("error", readErr.Error()))
				}
				return
			}
		}
	}
}

// isPGMessageTag はバイトがPostgreSQLフロントエンドメッセージのタグかを判定する。
func isPGMessageTag(b byte) bool {
	switch b {
	case 'Q', // SimpleQuery
		'P', // Parse
		'B', // Bind
		'E', // Execute
		'D', // Describe
		'C', // Close
		'S', // Sync
		'H', // Flush
		'X', // Terminate
		'p', // Password / GSSResponse / SASLInitialResponse
		'd', // CopyData
		'c', // CopyDone
		'f': // CopyFail
		return true
	}
	return false
}

// readPGMessage はbufio.Readerから完全な1つのPGメッセージを読み取る。
// 形式: [1バイトタグ][4バイト長さ(自身含む)][payload]
// 返却値はタグ+長さ+payloadの完全なバイト列。
func readPGMessage(reader *bufio.Reader) ([]byte, error) {
	// ヘッダ5バイト（タグ1 + 長さ4）を読む
	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}

	msgLen := int(binary.BigEndian.Uint32(header[1:5])) // 長さフィールド（自身の4バイト含む）
	// 長さは自身の 4 byte を含むので最小 4。SEC 監査 R2 (P-03): 旧実装は不正長で
	// 「ヘッダ 5 byte だけ返す」フォールバックをしていたが、これは残り payload を
	// バッファに残したまま次ループでタグとして再解釈させ、ストリーム desync
	// (検査スキップ + フレーム破壊) を招く。プロトコル違反は fail-closed でエラーを
	// 返し relay を終了させる (両呼び出し側は err で接続を閉じる)。
	if msgLen < 4 || msgLen > 256*1024*1024 { // sanity check: 4B 〜 256MB
		return nil, fmt.Errorf("invalid PG message length %d (protocol violation)", msgLen)
	}

	totalLen := 1 + msgLen // タグ1バイト + 長さフィールドが示すサイズ
	msg := make([]byte, totalLen)
	copy(msg[:5], header)

	if totalLen > 5 {
		if _, err := io.ReadFull(reader, msg[5:]); err != nil {
			return nil, err
		}
	}

	return msg, nil
}

// relayPGMessagesS2C は Server→Client 方向の PG メッセージ relay。
// Backend messages は全て [1byte tag][4byte length][payload] 形式。
// RowDescription / DataRow を完全なメッセージ単位で interceptor に渡す。
func (p *Proxy) relayPGMessagesS2C(src, dst net.Conn, interceptor Interceptor) {
	reader := bufio.NewReaderSize(src, 64*1024)

	for {
		// Backend message: tag(1) + length(4) + payload
		msg, err := readPGMessage(reader)
		if err != nil {
			if err != io.EOF {
				slog.Debug("s2c pg read error", slog.String("error", err.Error()))
			}
			return
		}

		processed, procErr := interceptor.OnServerToClient(msg)
		if procErr != nil {
			slog.Debug("s2c interceptor error", slog.String("error", procErr.Error()))
			// P-1: fail-closed の OnServerToClient (masking overflow /
			// DataGuard 違反) は (errResp, err) を返す設計。errResp が非 nil なら
			// **接続を切る前にクライアントへ届ける**。これがないと PostgreSQL
			// クライアントは「サーバが理由なく切断した」状態になり、masking が
			// 平文を遮断した fail-closed だと運用者が判別できない。書き込み後に
			// return することで fail-closed (= 平文を透過しない) は維持される。
			if len(processed) > 0 {
				if _, writeErr := dst.Write(processed); writeErr != nil {
					slog.Debug("s2c fail-closed errResp write error", slog.String("error", writeErr.Error()))
				}
			}
			return
		}
		if _, writeErr := dst.Write(processed); writeErr != nil {
			slog.Debug("s2c write error", slog.String("error", writeErr.Error()))
			return
		}
	}
}

// closeWrite は TCP 接続の書き込み側を閉じる (half-close)。
func closeWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}

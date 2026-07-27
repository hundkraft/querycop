package api

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-5AB5FE44F713"

// WebSocket チューニング定数 (A-2: goroutine リーク / DoS 対策)。
const (
	// wsWriteTimeout は1フレーム書き込みの上限。stalled client への conn.Write が
	// 無期限ブロックして goroutine が累積するのを防ぐ fail-safe。
	wsWriteTimeout = 5 * time.Second
	// wsSendBuffer は per-client の送信キュー長。満杯 = client が遅すぎるので
	// fan-out 全体を守るため当該 client を drop/close する (slow-consumer 隔離)。
	wsSendBuffer = 64
)

// Event はWebSocketで送信するイベント。
type Event struct {
	Type string      `json:"type"` // "query.blocked", "query.approved", "query.rejected", "audit.new", "jit.update", "metrics.update"
	Data interface{} `json:"data"`
}

// Hub はWebSocket接続を管理するハブ。
type Hub struct {
	mu      sync.RWMutex
	clients map[*wsConn]struct{}
}

// NewHub は新しい Hub を生成する。
func NewHub() *Hub {
	return &Hub{clients: make(map[*wsConn]struct{})}
}

// Broadcast は全クライアントにイベントを送信する。
//
// A-2: 旧実装はクライアント数 × イベント数ぶんの goroutine を write deadline 無しで
// 無制限に spawn し、stalled client への conn.Write が無期限ブロックして goroutine が
// 累積する DoS 経路だった。現在は per-client の bounded send channel に非ブロックで
// enqueue するだけ。キューが満杯 (= slow consumer) の client は drop して close し、
// 遅いクライアントが全体を巻き込まないようにする (fail-safe)。
func (h *Hub) Broadcast(event Event) {
	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	frame := buildTextFrame(data)

	// ロック保持中の I/O を避けるため対象を snapshot してから enqueue する。
	h.mu.RLock()
	targets := make([]*wsConn, 0, len(h.clients))
	for c := range h.clients {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	var slow []*wsConn
	for _, c := range targets {
		if !c.enqueue(frame) {
			slow = append(slow, c)
		}
	}
	// slow consumer は隔離: unregister + close (writer/ping goroutine も done 経由で停止)。
	for _, c := range slow {
		h.unregister(c)
		c.close()
		slog.Warn("websocket client dropped (send buffer full)", slog.Int("remaining", h.ClientCount()))
	}
}

func (h *Hub) register(c *wsConn) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *Hub) unregister(c *wsConn) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
}

// ClientCount は接続中のクライアント数を返す。
func (h *Hub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// wsConn はWebSocket接続を表す。
type wsConn struct {
	conn     net.Conn
	mu       sync.Mutex // conn への書き込み (本文/ping/close frame) を直列化する
	lastPong time.Time

	send      chan []byte   // bounded fan-out キュー (A-2)
	done      chan struct{} // read-loop 終了で close。writer/ping goroutine の停止シグナル
	closeOnce sync.Once
}

// newWSConn は送信キューと done チャネルを初期化した wsConn を生成する。
func newWSConn(conn net.Conn) *wsConn {
	return &wsConn{
		conn:     conn,
		lastPong: time.Now(),
		send:     make(chan []byte, wsSendBuffer),
		done:     make(chan struct{}),
	}
}

// enqueue はフレームを送信キューに非ブロックで投入する。
// キューが満杯 (slow consumer) or 既に閉鎖済みなら false を返す。
func (c *wsConn) enqueue(frame []byte) bool {
	if c.send == nil {
		// テスト等で newWSConn を経由せず生成された wsConn への後方互換:
		// writeLoop が無いので同期書き込みにフォールバックする。
		return c.writeDirect(frame) == nil
	}
	// done を先に確定的にチェックする。done と send を同一 select に入れると
	// 両方 ready なとき Go が無作為に選ぶため、close 済みでも send に積めてしまう
	// (close 後の enqueue は false であるべき)。
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.send <- frame:
		return true
	default:
		// 満杯 (slow consumer) もしくは close と競合した。いずれも drop 扱い。
		return false
	}
}

// writeLoop は送信キューを drain し、write deadline 付きで conn へ書き込む。
// 書き込みエラー or done で終了する。終了時に conn を閉じて読み取りループ側も解放する。
func (c *wsConn) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case frame := <-c.send:
			if err := c.writeDirect(frame); err != nil {
				c.close()
				return
			}
		}
	}
}

// writeDirect は write deadline 付きで1フレームを conn に書き込む。
// 本文 (writeLoop) と ping/close フレームの送信を mu で直列化する。
func (c *wsConn) writeDirect(frame []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout)); err != nil {
		return err
	}
	_, err := c.conn.Write(frame)
	return err
}

// close は conn を閉じ done を一度だけ close する (writer/ping goroutine を停止)。
func (c *wsConn) close() {
	c.closeOnce.Do(func() {
		if c.done != nil {
			close(c.done)
		}
		if c.conn != nil {
			c.conn.Close()
		}
	})
}

// buildTextFrame はWebSocketテキストフレームを構築する。
func buildTextFrame(payload []byte) []byte {
	length := len(payload)
	var frame []byte
	frame = append(frame, 0x81) // FIN + text opcode
	if length <= 125 {
		frame = append(frame, byte(length))
	} else if length <= 65535 {
		frame = append(frame, 126, byte(length>>8), byte(length))
	} else {
		frame = append(frame, 127)
		for i := 7; i >= 0; i-- {
			frame = append(frame, byte(length>>(i*8)))
		}
	}
	frame = append(frame, payload...)
	return frame
}

// HandleWebSocket はWebSocketハンドシェイクを処理する。
func (h *Hub) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	// WebSocketハンドシェイク検証
	if r.Header.Get("Upgrade") != "websocket" {
		http.Error(w, "expected websocket", http.StatusBadRequest)
		return
	}

	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}

	// Accept keyの計算
	hash := sha1.New()
	hash.Write([]byte(key + websocketGUID))
	acceptKey := base64.StdEncoding.EncodeToString(hash.Sum(nil))

	// Hijack
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "server doesn't support hijacking", http.StatusInternalServerError)
		return
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "websocket upgrade failed", http.StatusInternalServerError)
		return
	}

	// ハンドシェイクレスポンス
	response := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", acceptKey)
	bufrw.WriteString(response)
	bufrw.Flush()

	client := newWSConn(conn)
	h.register(client)
	slog.Info("websocket client connected", slog.Int("total", h.ClientCount()))

	// 書き込み goroutine: 送信キューを drain (write deadline 付き)。done で停止。
	go client.writeLoop()

	// Ping/Pong goroutine。read-loop 終了 (done close) で確実に停止する (A-3)。
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		pingFrame := []byte{0x89, 0x00} // FIN + Ping, 0 length
		for {
			select {
			case <-client.done:
				return
			case <-ticker.C:
				// Pingフレーム送信 (write deadline 付き)
				if err := client.writeDirect(pingFrame); err != nil {
					h.unregister(client)
					client.close()
					return
				}
				// 90秒以上Pongなしならclose
				client.mu.Lock()
				elapsed := time.Since(client.lastPong)
				client.mu.Unlock()
				if elapsed > 90*time.Second {
					h.unregister(client)
					client.close()
					return
				}
			}
		}
	}()

	// 読み取りループ（切断検知 + Pongフレーム検知 + Closeフレーム処理）
	go func() {
		defer func() {
			h.unregister(client)
			client.close() // done を閉じて writer/ping goroutine を停止
			slog.Info("websocket client disconnected", slog.Int("remaining", h.ClientCount()))
		}()
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			opcode := buf[0] & 0x0F
			switch opcode {
			case 0x0A: // Pong
				client.mu.Lock()
				client.lastPong = time.Now()
				client.mu.Unlock()
			case 0x08: // Close
				// RFC 6455: Closeフレームを返して接続を終了 (write deadline 付き)
				closeFrame := []byte{0x88, 0x00} // FIN + Close, 0 length
				client.writeDirect(closeFrame)
				return
			}
		}
	}()
}

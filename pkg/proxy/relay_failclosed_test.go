package proxy

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// failClosedInterceptor は OnServerToClient / OnClientToServer が fail-closed で
// (errResp, err) を返す挙動を再現するテスト用インターセプタ。
// masking overflow / DataGuard 違反の OnServerToClient が PG ErrorResponse を
// 返しつつ err を返す設計を模す。
type failClosedInterceptor struct {
	errResp   []byte
	failS2C   bool
	failC2S   bool
	mu        sync.Mutex
	s2cCalled bool
}

func (f *failClosedInterceptor) OnClientToServer(data []byte) ([]byte, error) {
	if f.failC2S {
		return f.errResp, fmt.Errorf("c2s fail-closed")
	}
	return data, nil
}

func (f *failClosedInterceptor) OnServerToClient(data []byte) ([]byte, error) {
	f.mu.Lock()
	f.s2cCalled = true
	f.mu.Unlock()
	if f.failS2C {
		return f.errResp, fmt.Errorf("s2c fail-closed")
	}
	return data, nil
}

func (f *failClosedInterceptor) wasS2CCalled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.s2cCalled
}

// drainPipe は r から「最大 maxBytes / 相手 close まで」読み取り、収集したバイトを
// done 経由で返す。net.Pipe は同期 (unbuffered) なので relay の dst 書き込みを
// 並行に消費するために使う。
func drainPipe(r net.Conn, out *bytes.Buffer, done chan struct{}) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err != nil {
			close(done)
			return
		}
	}
}

// TestRelayS2C_P1_FailClosedDeliversErrResp は P-1 の回帰テスト。
// OnServerToClient が fail-closed で (errResp, err) を返したとき、relayPGMessagesS2C
// が接続を切る前に errResp をクライアント (dst) へ書き込むことを検証する。
// これがないと PostgreSQL クライアントは理由不明の切断を受けるだけで、
// masking が平文を遮断したのか普通の障害なのか判別できない。
func TestRelayS2C_P1_FailClosedDeliversErrResp(t *testing.T) {
	errResp := buildPGErrorResponse("FATAL", "55000", "Querycop: masking failed (oversized row)")
	interceptor := &failClosedInterceptor{errResp: errResp, failS2C: true}

	srcRead, srcWrite := net.Pipe() // backend(=src) → proxy
	dstRead, dstWrite := net.Pipe() // proxy → client(=dst)

	p := &Proxy{shutdownCh: make(chan struct{})}

	// client 側を並行に読み取る (unbuffered pipe の write をブロックさせないため)。
	var clientGot bytes.Buffer
	readDone := make(chan struct{})
	go drainPipe(dstRead, &clientGot, readDone)

	relayDone := make(chan struct{})
	go func() {
		p.relayPGMessagesS2C(srcRead, dstWrite, interceptor)
		close(relayDone)
	}()

	// backend が 1 つの DataRow を送る → interceptor が fail-closed する。
	dataRow := buildTestDataRow([]string{"secret@example.com"})
	go func() {
		srcWrite.Write(dataRow)
		srcWrite.Close()
	}()

	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relayPGMessagesS2C did not return")
	}
	// relay 終了後、dstWrite を閉じて reader に EOF を渡す
	// (closeWrite は net.Pipe では no-op のためテスト側で明示 close)。
	dstWrite.Close()
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("client reader did not finish")
	}

	if !interceptor.wasS2CCalled() {
		t.Fatal("OnServerToClient was never called")
	}
	if !bytes.Equal(clientGot.Bytes(), errResp) {
		t.Errorf("client did not receive the fail-closed errResp.\n got = %q\nwant = %q", clientGot.Bytes(), errResp)
	}
	// 平文 PII は決して届いてはならない (fail-closed の本旨)。
	if bytes.Contains(clientGot.Bytes(), []byte("secret@example.com")) {
		t.Errorf("plaintext PII leaked to client despite fail-closed: %q", clientGot.Bytes())
	}
}

// TestRelayS2C_P1_NormalPassthroughUnchanged は、fail-closed でない通常時は
// processed がそのまま転送される (回帰防止) ことを確認する。
func TestRelayS2C_P1_NormalPassthroughUnchanged(t *testing.T) {
	interceptor := &failClosedInterceptor{failS2C: false}

	srcRead, srcWrite := net.Pipe()
	dstRead, dstWrite := net.Pipe()

	p := &Proxy{shutdownCh: make(chan struct{})}

	var clientGot bytes.Buffer
	readDone := make(chan struct{})
	go drainPipe(dstRead, &clientGot, readDone)

	relayDone := make(chan struct{})
	go func() {
		p.relayPGMessagesS2C(srcRead, dstWrite, interceptor)
		close(relayDone)
	}()

	msg := buildTestDataRow([]string{"1", "alice"})
	go func() {
		srcWrite.Write(msg)
		srcWrite.Close()
	}()

	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not return")
	}
	dstWrite.Close()
	<-readDone

	if !bytes.Equal(clientGot.Bytes(), msg) {
		t.Errorf("normal passthrough altered bytes.\n got = %q\nwant = %q", clientGot.Bytes(), msg)
	}
}

// TestRelayC2S_P1_FailClosedDeliversErrResp は C→S 側 (対称化) の回帰テスト。
// OnClientToServer が fail-closed で (errResp, err) を返したとき、relayPGMessages が
// 切断前に errResp を dst (= backend 方向の pipe) へ書き込むことを検証する。
func TestRelayC2S_P1_FailClosedDeliversErrResp(t *testing.T) {
	errResp := buildPGErrorResponse("FATAL", "57014", "Querycop: blocked")
	interceptor := &failClosedInterceptor{errResp: errResp, failC2S: true}

	srcRead, srcWrite := net.Pipe()
	dstRead, dstWrite := net.Pipe()

	p := &Proxy{shutdownCh: make(chan struct{})}

	var dstGot bytes.Buffer
	readDone := make(chan struct{})
	go drainPipe(dstRead, &dstGot, readDone)

	relayDone := make(chan struct{})
	go func() {
		p.relayPGMessages(srcRead, dstWrite, interceptor)
		close(relayDone)
	}()

	query := buildPGSimpleQuery("DELETE FROM users")
	go func() {
		srcWrite.Write(query)
		srcWrite.Close()
	}()

	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relayPGMessages did not return")
	}
	dstWrite.Close()
	<-readDone

	if !bytes.Equal(dstGot.Bytes(), errResp) {
		t.Errorf("c2s fail-closed errResp not delivered.\n got = %q\nwant = %q", dstGot.Bytes(), errResp)
	}
}

package proxy

// H4 回帰テスト: DataGuard per-query exfil 上限のリセット回避。
//
// 監査で確認された HIGH バグ: OnClientToServer が無条件に ResetQuery() を
// 呼んでいたため、攻撃者は大量 SELECT 応答の受信中に安価な client メッセージ
// (空 Sync 'S' / Flush 'H' 等) を連投して per-query カウンタを 0 に戻し、
// MaxResponseBytes を実質無制限に回避できた。
//
// 修正後は Simple Query('Q') / Execute('E') の受信時のみリセットし、Sync/Flush 等
// ではリセットしない (startsNewQueryExecution)。本テストは、間に安価な client
// メッセージを挟んでも per-query 上限でブロックされる (リセット回避できない) ことを
// assert する。

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/guard"
)

// pgSync は空の PostgreSQL Sync メッセージ ('S' + length 4)。実クエリ実行を起こさない。
func pgSync() []byte {
	msg := make([]byte, 5)
	msg[0] = 'S'
	binary.BigEndian.PutUint32(msg[1:5], 4)
	return msg
}

// pgFlush は空の PostgreSQL Flush メッセージ ('H' + length 4)。
func pgFlush() []byte {
	msg := make([]byte, 5)
	msg[0] = 'H'
	binary.BigEndian.PutUint32(msg[1:5], 4)
	return msg
}

// pgSimpleQuery は Simple Query ('Q') メッセージを組み立てる。
func pgSimpleQuery(sql string) []byte {
	payload := append([]byte(sql), 0) // NUL 終端
	msg := make([]byte, 5+len(payload))
	msg[0] = 'Q'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

// pgDataChunk は server→client の応答チャンクを模した DataRow を返す (size バイト程度)。
func pgDataChunk(size int) []byte {
	if size < 7 {
		size = 7
	}
	msg := make([]byte, size)
	msg[0] = 'D' // DataRow tag (TrackResponse は len(data) だけ見るので payload は問わない)
	binary.BigEndian.PutUint32(msg[1:5], uint32(size-1))
	return msg
}

// newDataGuardConn は per-query 上限 maxResp の DataGuard 付き connectionInterceptor を作る。
func newDataGuardConn(t *testing.T, maxResp int64) *connectionInterceptor {
	t.Helper()
	interceptor := NewApprovalInterceptor(5 * time.Second)
	tracker := guard.NewSessionTracker(guard.Config{
		MaxResponseBytes:  maxResp,
		MaxBytesPerWindow: 0, // ウィンドウ制限は無効にして per-query だけを検証
	})
	return &connectionInterceptor{
		parent:      interceptor,
		ctx:         ConnectionContext{DBUser: "attacker"},
		dataTracker: tracker,
	}
}

// TestDataGuard_H4_SyncFloodCannotResetPerQueryCounter は核心の回帰テスト。
// 1 クエリ ('Q') を実行 → 大きな応答を細切れに受信 → 各チャンクの合間に Sync を
// 連投。Sync はリセットしないので per-query カウンタは積み上がり、上限超過で
// ブロックされなければならない。
func TestDataGuard_H4_SyncFloodCannotResetPerQueryCounter(t *testing.T) {
	const maxResp = 1000
	ci := newDataGuardConn(t, maxResp)

	// 1 回の Simple Query を実行 (カウンタを開ける唯一の正当なリセット契機)。
	if _, err := ci.OnClientToServer(pgSimpleQuery("SELECT * FROM huge_table")); err != nil {
		t.Fatalf("simple query: %v", err)
	}

	// 応答チャンク (各 300B) を受信しつつ、合間に Sync/Flush を連投する。
	const chunk = 300
	var lastErr error
	delivered := 0
	for i := 0; i < 10; i++ {
		_, err := ci.OnServerToClient(pgDataChunk(chunk))
		delivered += chunk
		if err != nil {
			lastErr = err
			break
		}
		// 攻撃者が安価な client メッセージを連投してリセットを試みる。
		if _, err := ci.OnClientToServer(pgSync()); err != nil {
			t.Fatalf("sync injection unexpectedly errored: %v", err)
		}
		if _, err := ci.OnClientToServer(pgFlush()); err != nil {
			t.Fatalf("flush injection unexpectedly errored: %v", err)
		}
	}

	if lastErr == nil {
		cur, _, violated := ci.dataTracker.Stats()
		t.Fatalf("H4 BYPASS: per-query limit (%d) was never enforced after Sync/Flush flood; delivered=%d currentBytes=%d violated=%v",
			maxResp, delivered, cur, violated)
	}

	// 一度違反したら以降の応答も恒久ブロックされること (既存設計の維持)。
	if _, err := ci.OnServerToClient(pgDataChunk(chunk)); err == nil {
		t.Fatalf("expected permanent block after violation, got nil error")
	}
}

// TestDataGuard_H4_NewSimpleQueryResetsCounter は、正当な新クエリ ('Q') では
// per-query カウンタがリセットされ、上限内なら通ることを保証する (over-block 回帰防止)。
func TestDataGuard_H4_NewSimpleQueryResetsCounter(t *testing.T) {
	const maxResp = 1000
	ci := newDataGuardConn(t, maxResp)

	// クエリ1: 800B 受信 (上限内)。
	if _, err := ci.OnClientToServer(pgSimpleQuery("SELECT 1")); err != nil {
		t.Fatalf("query1: %v", err)
	}
	if _, err := ci.OnServerToClient(pgDataChunk(800)); err != nil {
		t.Fatalf("query1 response: %v", err)
	}

	// クエリ2: 新しい Simple Query でカウンタがリセットされ、再び 800B が通る。
	if _, err := ci.OnClientToServer(pgSimpleQuery("SELECT 2")); err != nil {
		t.Fatalf("query2: %v", err)
	}
	if _, err := ci.OnServerToClient(pgDataChunk(800)); err != nil {
		t.Fatalf("H4 OVER-BLOCK: new query should reset per-query counter, but 800B was blocked: %v", err)
	}

	cur, _, _ := ci.dataTracker.Stats()
	if cur != 800 {
		t.Errorf("after new-query reset, currentBytes=%d, want 800", cur)
	}
}

// TestDataGuard_H4_ExecuteResetsCounter は extended-query の Execute('E') が
// リセット契機になることを確認する。
func TestDataGuard_H4_ExecuteResetsCounter(t *testing.T) {
	const maxResp = 1000
	ci := newDataGuardConn(t, maxResp)

	// Execute メッセージ ('E' + length + portal(NUL) + maxRows(4))。
	execMsg := func() []byte {
		payload := []byte{0}                  // 空 portal name (NUL)
		payload = append(payload, 0, 0, 0, 0) // maxRows = 0
		msg := make([]byte, 5+len(payload))
		msg[0] = 'E'
		binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
		copy(msg[5:], payload)
		return msg
	}

	if _, err := ci.OnClientToServer(execMsg()); err != nil {
		t.Fatalf("execute1: %v", err)
	}
	if _, err := ci.OnServerToClient(pgDataChunk(900)); err != nil {
		t.Fatalf("execute1 response: %v", err)
	}
	// 新しい Execute でリセットされる。
	if _, err := ci.OnClientToServer(execMsg()); err != nil {
		t.Fatalf("execute2: %v", err)
	}
	if _, err := ci.OnServerToClient(pgDataChunk(900)); err != nil {
		t.Fatalf("Execute should reset per-query counter, but 900B was blocked: %v", err)
	}
}

// TestStartsNewQueryExecution は判定ヘルパの単体テスト。
func TestStartsNewQueryExecution(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"simple_query", pgSimpleQuery("SELECT 1"), true},
		{"sync", pgSync(), false},
		{"flush", pgFlush(), false},
		{"bind_framed", framedPG('B'), false},
		{"parse_framed", framedPG('P'), false},
		{"describe_framed", framedPG('D'), false},
		{"close_framed", framedPG('C'), false},
		{"terminate_framed", framedPG('X'), false},
		{"mysql_raw_select", []byte("SELECT * FROM t"), true},
		{"mysql_raw_update", []byte("UPDATE t SET x=1"), true},
		{"empty", []byte{}, true}, // 非 framed → 実行扱い (fail toward enforce)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := startsNewQueryExecution(tt.data); got != tt.want {
				t.Errorf("startsNewQueryExecution(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

// framedPG は payload 空の framed PG 制御メッセージを作る。
func framedPG(tag byte) []byte {
	msg := make([]byte, 5)
	msg[0] = tag
	binary.BigEndian.PutUint32(msg[1:5], 4)
	return msg
}

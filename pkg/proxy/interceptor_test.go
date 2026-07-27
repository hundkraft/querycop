package proxy

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestApprovalInterceptor_SelectPassesThrough(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	got, err := interceptor.OnClientToServer([]byte("SELECT * FROM users"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != "SELECT * FROM users" {
		t.Errorf("got %q, want %q", string(got), "SELECT * FROM users")
	}
}

func TestApprovalInterceptor_InsertPassesThrough(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "INSERT INTO users VALUES (1, 'test')"
	got, err := interceptor.OnClientToServer([]byte(query))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != query {
		t.Errorf("got %q, want %q", string(got), query)
	}
}

func TestApprovalInterceptor_UpdateApproved(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "UPDATE users SET name='test'"

	done := make(chan struct{})
	var got []byte
	var gotErr error

	go func() {
		got, gotErr = interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	// 承認待ちリクエストが登録されるのを待つ
	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	if err := interceptor.Approve(pending[0].ID); err != nil {
		t.Fatalf("approve failed: %v", err)
	}

	<-done
	if gotErr != nil {
		t.Fatalf("unexpected error: %v", gotErr)
	}
	if string(got) != query {
		t.Errorf("got %q, want %q", string(got), query)
	}
}

func TestApprovalInterceptor_UpdateRejected(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "UPDATE users SET name='test'"

	done := make(chan struct{})
	var gotErr error

	go func() {
		_, gotErr = interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	if err := interceptor.Reject(pending[0].ID); err != nil {
		t.Fatalf("reject failed: %v", err)
	}

	<-done
	if gotErr == nil {
		t.Fatal("expected error but got nil")
	}
	if !strings.Contains(gotErr.Error(), "rejected") {
		t.Errorf("error %q does not contain 'rejected'", gotErr.Error())
	}
}

func TestApprovalInterceptor_DeleteApproved(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "DELETE FROM users WHERE id=1"

	done := make(chan struct{})
	var got []byte
	var gotErr error

	go func() {
		got, gotErr = interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	if err := interceptor.Approve(pending[0].ID); err != nil {
		t.Fatalf("approve failed: %v", err)
	}

	<-done
	if gotErr != nil {
		t.Fatalf("unexpected error: %v", gotErr)
	}
	if string(got) != query {
		t.Errorf("got %q, want %q", string(got), query)
	}
}

func TestApprovalInterceptor_Timeout(t *testing.T) {
	interceptor := NewApprovalInterceptor(100 * time.Millisecond)
	query := "DELETE FROM users"

	_, err := interceptor.OnClientToServer([]byte(query))
	if err == nil {
		t.Fatal("expected timeout error but got nil")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("error %q does not contain 'timed out'", err.Error())
	}
}

func TestApprovalInterceptor_LowercaseDetection(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)

	for _, query := range []string{
		"update users set name='test'",
		"delete from users",
		"Update users set name='test'",
		"Delete from users where id=1",
	} {
		t.Run(query, func(t *testing.T) {
			done := make(chan struct{})
			var gotErr error

			go func() {
				_, gotErr = interceptor.OnClientToServer([]byte(query))
				close(done)
			}()

			var pending []*PendingRequest
			for i := 0; i < 50; i++ {
				pending = interceptor.ListPending()
				if len(pending) > 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if len(pending) == 0 {
				t.Fatal("no pending request found - destructive query not detected")
			}

			if err := interceptor.Approve(pending[0].ID); err != nil {
				t.Fatalf("approve failed: %v", err)
			}

			<-done
			if gotErr != nil {
				t.Fatalf("unexpected error: %v", gotErr)
			}
		})
	}
}

func TestApprovalInterceptor_ApproveNonExistentID(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	err := interceptor.Approve("nonexistent")
	if err == nil {
		t.Fatal("expected error but got nil")
	}
}

func TestApprovalInterceptor_RejectNonExistentID(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	err := interceptor.Reject("nonexistent")
	if err == nil {
		t.Fatal("expected error but got nil")
	}
}

func TestApprovalInterceptor_CleanupAfterApproval(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "UPDATE users SET name='test'"

	done := make(chan struct{})
	go func() {
		interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	id := pending[0].ID
	interceptor.Approve(id)
	<-done

	// After completion, pending map should be cleaned up
	remaining := interceptor.ListPending()
	if len(remaining) != 0 {
		t.Errorf("expected 0 pending requests after approval, got %d", len(remaining))
	}
}

func TestApprovalInterceptor_OnServerToClient(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "normal response passes through",
			data: []byte("OK"),
			want: "OK",
		},
		{
			name: "binary data passes through",
			data: []byte{0x00, 0x01, 0x02, 0xff},
			want: string([]byte{0x00, 0x01, 0x02, 0xff}),
		},
		{
			name: "empty data passes through",
			data: []byte{},
			want: "",
		},
		{
			name: "large response passes through",
			data: bytes.Repeat([]byte("row data; "), 1000),
			want: string(bytes.Repeat([]byte("row data; "), 1000)),
		},
	}

	interceptor := NewApprovalInterceptor(5 * time.Second)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := interceptor.OnServerToClient(tt.data)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("got %q, want %q", string(got), tt.want)
			}
		})
	}
}

// F-37: CAS状態遷移 - Approve後のRejectが拒否されること
func TestApprovalInterceptor_DoubleApproveReject(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "DELETE FROM users WHERE id=1"

	done := make(chan struct{})
	go func() {
		interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	id := pending[0].ID

	// 1回目のApproveは成功
	err := interceptor.Approve(id)
	if err != nil {
		t.Fatalf("first Approve failed: %v", err)
	}

	// 2回目のRejectはCASで拒否される
	err = interceptor.Reject(id)
	if err == nil {
		t.Fatal("second Reject should fail due to CAS")
	}
	if !strings.Contains(err.Error(), "already resolved") {
		t.Errorf("expected 'already resolved' error, got: %v", err)
	}

	<-done
}

// F-37: 並行Approve/Rejectで1つだけが成功することを検証
func TestApprovalInterceptor_ConcurrentApproveReject(t *testing.T) {
	interceptor := NewApprovalInterceptor(5 * time.Second)
	query := "DELETE FROM users"

	done := make(chan struct{})
	go func() {
		interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	id := pending[0].ID
	var successCount atomic.Int32
	var wg sync.WaitGroup

	// 10 goroutines が同時に Approve/Reject を試みる
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				err = interceptor.Approve(id)
			} else {
				err = interceptor.Reject(id)
			}
			if err == nil {
				successCount.Add(1)
			}
		}(i)
	}

	wg.Wait()

	// CASにより1つだけが成功する
	if successCount.Load() != 1 {
		t.Errorf("expected exactly 1 successful transition, got %d", successCount.Load())
	}

	<-done
}

// F-37: タイムアウト直前にApproveした場合、Approveが優先される
func TestApprovalInterceptor_ApproveBeforeTimeout(t *testing.T) {
	// 200ms timeout
	interceptor := NewApprovalInterceptor(200 * time.Millisecond)
	query := "UPDATE users SET x=1"

	done := make(chan struct{})
	var gotErr error
	var gotData []byte

	go func() {
		gotData, gotErr = interceptor.OnClientToServer([]byte(query))
		close(done)
	}()

	var pending []*PendingRequest
	for i := 0; i < 50; i++ {
		pending = interceptor.ListPending()
		if len(pending) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) == 0 {
		t.Fatal("no pending request found")
	}

	// タイムアウト直前にApprove（150ms待ってからApprove）
	time.Sleep(150 * time.Millisecond)
	err := interceptor.Approve(pending[0].ID)
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}

	<-done

	// Approveが先に遷移しているので、クエリは成功するはず
	if gotErr != nil {
		t.Fatalf("expected query to be approved, got error: %v", gotErr)
	}
	if string(gotData) != query {
		t.Errorf("got %q, want %q", string(gotData), query)
	}
}

// --- DataRow masking tests ---

func buildTestDataRow(fields []string) []byte {
	var payload []byte
	numBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(numBuf, uint16(len(fields)))
	payload = append(payload, numBuf...)

	for _, f := range fields {
		if f == "" {
			// NULL
			payload = append(payload, 0xff, 0xff, 0xff, 0xff)
		} else {
			lenBuf := make([]byte, 4)
			binary.BigEndian.PutUint32(lenBuf, uint32(len(f)))
			payload = append(payload, lenBuf...)
			payload = append(payload, []byte(f)...)
		}
	}

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'D'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func TestApplyDataRowMasking_NoMask(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		columnMeta: []ColumnMeta{
			{Name: "id", FormatCode: 0},
		},
		maskTypes: []MaskKind{maskNone},
	}

	dataRow := buildTestDataRow([]string{"42"})
	result := ci.applyDataRowMasking(dataRow)
	if result != nil {
		t.Error("expected nil (no masking needed)")
	}
}

// --- Extended Query state tracking tests ---

func TestTrackExtendedQuery_ParseBindExecute(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// Parse: stmt1 -> "SELECT email FROM users WHERE id = $1"
	parseMsg := buildParseMessage("stmt1", "SELECT email FROM users WHERE id = $1")
	ci.trackExtendedQuery(parseMsg)

	if sql := ci.GetPreparedSQL("stmt1"); sql != "SELECT email FROM users WHERE id = $1" {
		t.Errorf("prepared SQL = %q", sql)
	}

	// Bind: portal1 -> stmt1
	bindMsg := buildBindMessage("portal1", "stmt1")
	ci.trackExtendedQuery(bindMsg)

	if sql := ci.GetPortalSQL("portal1"); sql != "SELECT email FROM users WHERE id = $1" {
		t.Errorf("portal SQL = %q", sql)
	}
}

func TestTrackExtendedQuery_UnnamedStatement(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// Unnamed statement (empty string key)
	parseMsg := buildParseMessage("", "DELETE FROM users WHERE id = $1")
	ci.trackExtendedQuery(parseMsg)

	if sql := ci.GetPreparedSQL(""); sql != "DELETE FROM users WHERE id = $1" {
		t.Errorf("unnamed prepared SQL = %q", sql)
	}

	// Unnamed portal -> unnamed stmt
	bindMsg := buildBindMessage("", "")
	ci.trackExtendedQuery(bindMsg)

	if sql := ci.GetPortalSQL(""); sql != "DELETE FROM users WHERE id = $1" {
		t.Errorf("unnamed portal SQL = %q", sql)
	}
}

func TestTrackExtendedQuery_StatementOverwrite(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	ci.trackExtendedQuery(buildParseMessage("s1", "SELECT 1"))
	ci.trackExtendedQuery(buildParseMessage("s1", "SELECT 2"))

	if sql := ci.GetPreparedSQL("s1"); sql != "SELECT 2" {
		t.Errorf("overwritten SQL = %q, want 'SELECT 2'", sql)
	}
}

func TestTrackExtendedQuery_NotFound(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	if sql := ci.GetPreparedSQL("nonexistent"); sql != "" {
		t.Errorf("expected empty, got %q", sql)
	}
	if sql := ci.GetPortalSQL("nonexistent"); sql != "" {
		t.Errorf("expected empty, got %q", sql)
	}
}

// --- BUG-02 regression tests ---
// 悪意ある backend が不正 DataRow (fieldLen が -1 以外の負値) を送ると
// `payload[offset : offset+fieldLen]` で slice bounds out of range で panic し、
// proxy DoS となる。修正後は fail-closed で nil を返してカラーパニックを防ぐ。

// buildDataRowWithRawFieldLen は numFields=1 の DataRow を、
// 任意の int32 fieldLen (負値含む) で構築する。
// fieldData は付けない (攻撃シナリオ: 不完全なパケット)。
func buildDataRowWithRawFieldLen(fieldLen int32) []byte {
	var payload []byte
	numBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(numBuf, 1) // numFields = 1
	payload = append(payload, numBuf...)

	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(fieldLen)) // 負値は two's complement で格納
	payload = append(payload, lenBuf...)

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'D'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		name string
		s    string
		max  int
		want string
	}{
		{name: "empty", s: "", max: 10, want: ""},
		{name: "zero max", s: "abc", max: 0, want: ""},
		{name: "negative max", s: "abc", max: -1, want: ""},
		{name: "shorter ascii", s: "abc", max: 10, want: "abc"},
		{name: "equal ascii", s: "abcdef", max: 6, want: "abcdef"},
		{name: "longer ascii", s: "abcdefghij", max: 5, want: "abcde…"},
		{name: "multibyte within max runes", s: "こんにちは", max: 10, want: "こんにちは"},
		{name: "multibyte truncated", s: "こんにちは世界", max: 5, want: "こんにちは…"},
		{name: "emoji truncated", s: "abc👍def👎ghi", max: 5, want: "abc👍d…"},
		{name: "boundary not split", s: "あいう", max: 2, want: "あい…"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := truncate(tc.s, tc.max)
			if got != tc.want {
				t.Errorf("truncate(%q, %d) = %q, want %q", tc.s, tc.max, got, tc.want)
			}
			// UTF-8 整合性の追加検証: 必ず valid UTF-8 であること
			if !utf8.ValidString(got) {
				t.Errorf("truncate output is not valid UTF-8: %q", got)
			}
		})
	}
}

// --- T-05: applyDataRowMasking boundary / edge case tests ---

// buildDataRowRaw は fieldLen と payload を直接指定してテスト用 DataRow を生成する。
// 不正・短縮・境界条件を再現するためのローレベルヘルパー。
// fieldLens に -1 を指定すると NULL field (0xff*4)、負の他値はそのまま big-endian int32 で埋め込む。
// fieldPayloads の長さが fieldLens と合わない場合はできる範囲で埋め込み、以降は切り詰める。
func buildDataRowRaw(numFields uint16, fieldLens []int32, fieldPayloads [][]byte) []byte {
	var payload []byte
	numBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(numBuf, numFields)
	payload = append(payload, numBuf...)

	for i, fl := range fieldLens {
		lenBuf := make([]byte, 4)
		binary.BigEndian.PutUint32(lenBuf, uint32(fl)) // int32 -> uint32 bit cast
		payload = append(payload, lenBuf...)
		if fl >= 0 && i < len(fieldPayloads) && fieldPayloads[i] != nil {
			payload = append(payload, fieldPayloads[i]...)
		}
	}

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'D'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func TestApplyDataRowMasking_NilInterceptor(t *testing.T) {
	// columnMeta と maskTypes が nil の状態で呼んでも panic しないこと
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
	}
	result := ci.applyDataRowMasking(buildTestDataRow([]string{"x"}))
	// numFields(1) != len(maskTypes)(0) なので nil が返る
	if result != nil {
		t.Errorf("expected nil when maskTypes is nil, got %d bytes", len(result))
	}
}

// --- LOW-3: DataRow length uint32 overflow fail-closed guard ---

// TestExceedsWireUint32 は、PG wire の 4byte length 上限判定が正しいことを
// 巨大バッファを実 alloc せずに検証する (64-bit int で閾値を表現)。
func TestExceedsWireUint32(t *testing.T) {
	cases := []struct {
		n    int
		want bool
	}{
		{0, false},
		{1, false},
		{1 << 20, false},
		{math.MaxUint32 - 1, false},
		{math.MaxUint32, false},    // ちょうど上限は収まる
		{math.MaxUint32 + 1, true}, // 1 超過で fail-closed
		{math.MaxUint32 * 2, true},
	}
	for _, c := range cases {
		if got := exceedsWireUint32(c.n); got != c.want {
			t.Errorf("exceedsWireUint32(%d) = %v, want %v", c.n, got, c.want)
		}
	}
}

// TestApplyDataRowMaskingResult_BenignSkip_NotFailClosed は、正常な skip ケース
// (DataRow でない / numFields 不一致) が failClosed=false で返ること
// (= 元データ透過は OK) を確認する。fail-closed と benign skip の取り違えを防ぐ。
func TestApplyDataRowMaskingResult_BenignSkip_NotFailClosed(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
	}
	// not a DataRow
	out, fc := ci.applyDataRowMaskingResult([]byte("not a data row"))
	if out != nil || fc {
		t.Errorf("non-DataRow: got (out=%v, failClosed=%v), want (nil,false)", out, fc)
	}
	// numFields 不一致 (maskTypes nil)
	out, fc = ci.applyDataRowMaskingResult(buildTestDataRow([]string{"x"}))
	if out != nil || fc {
		t.Errorf("numFields mismatch: got (out=%v, failClosed=%v), want (nil,false)", out, fc)
	}
}

func TestTrackExtendedQuery_Malformed_ParseTruncated(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// 切り詰められた Parse: tag + length だけで本体がない
	truncated := []byte{'P', 0, 0, 0, 4}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on truncated Parse: %v", r)
		}
	}()
	ci.trackExtendedQuery(truncated)

	// preparedStmts は空のままでなければならない
	if len(ci.preparedStmts) != 0 {
		t.Errorf("expected empty preparedStmts, got %d entries", len(ci.preparedStmts))
	}
}

func TestTrackExtendedQuery_Malformed_ParseUnterminatedStmt(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// stmt name に NUL がなく終端していない
	// 'P' + length + "noNulHere..."
	body := []byte("noNulHere")
	msg := make([]byte, 5+len(body))
	msg[0] = 'P'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on unterminated stmt name: %v", r)
		}
	}()
	ci.trackExtendedQuery(msg)
	if len(ci.preparedStmts) != 0 {
		t.Errorf("expected empty preparedStmts on malformed input, got %d", len(ci.preparedStmts))
	}
}

func TestTrackExtendedQuery_Malformed_ParseUnterminatedQuery(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// stmt name は正常に NUL 終端するが、query 部分が NUL 終端しない
	body := []byte("stmt1\x00SELECT 1-no-nul")
	msg := make([]byte, 5+len(body))
	msg[0] = 'P'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on unterminated query: %v", r)
		}
	}()
	ci.trackExtendedQuery(msg)
	if sql := ci.GetPreparedSQL("stmt1"); sql != "" {
		t.Errorf("expected stmt1 NOT registered on malformed Parse, got %q", sql)
	}
}

func TestTrackExtendedQuery_Malformed_BindUnterminated(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// portal name の NUL が無い Bind
	body := []byte("portal-no-nul")
	msg := make([]byte, 5+len(body))
	msg[0] = 'B'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on unterminated Bind: %v", r)
		}
	}()
	ci.trackExtendedQuery(msg)
	if len(ci.portalStmts) != 0 {
		t.Errorf("expected empty portalStmts, got %d", len(ci.portalStmts))
	}
}

// --- 2. Close non-existent name ---

func TestTrackExtendedQuery_CloseNonexistentStatement(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// 'C' + length + 'S' + "nonexistent\x00"
	body := append([]byte{'S'}, []byte("nonexistent")...)
	body = append(body, 0)
	msg := make([]byte, 5+len(body))
	msg[0] = 'C'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on Close non-existent stmt: %v", r)
		}
	}()
	ci.trackExtendedQuery(msg)
	// no-op: map 変更なし
}

func TestTrackExtendedQuery_CloseNonexistentPortal(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// 'C' + length + 'P' + "nonexistent\x00"
	body := append([]byte{'P'}, []byte("nonexistent")...)
	body = append(body, 0)
	msg := make([]byte, 5+len(body))
	msg[0] = 'C'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on Close non-existent portal: %v", r)
		}
	}()
	ci.trackExtendedQuery(msg)
}

// --- 3. Close with unknown sub-type ---

func TestTrackExtendedQuery_CloseUnknownType(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// まず何か登録
	ci.trackExtendedQuery(buildParseMessage("s1", "SELECT 1"))
	ci.trackExtendedQuery(buildBindMessage("p1", "s1"))

	// 'C' + length + 'X' (未知) + "s1\x00"
	body := append([]byte{'X'}, []byte("s1")...)
	body = append(body, 0)
	msg := make([]byte, 5+len(body))
	msg[0] = 'C'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on unknown Close type: %v", r)
		}
	}()
	ci.trackExtendedQuery(msg)

	// s1 / p1 は残っているはず（X は S でも P でもないので no-op）
	if sql := ci.GetPreparedSQL("s1"); sql != "SELECT 1" {
		t.Errorf("s1 should still exist after unknown Close type, got %q", sql)
	}
	if _, ok := ci.portalStmts["p1"]; !ok {
		t.Error("p1 portal should still exist after unknown Close type")
	}
}

// --- 4. Portal referencing non-existent statement ---

func TestTrackExtendedQuery_PortalReferencesMissingStatement(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	// stmt 登録せずに Bind だけ先に来る不正シーケンス
	ci.trackExtendedQuery(buildBindMessage("portal1", "missing-stmt"))

	// portal は登録されるが、stmt が無いので GetPortalSQL は "" を返す
	if _, ok := ci.portalStmts["portal1"]; !ok {
		t.Error("portal1 should be registered")
	}
	if sql := ci.GetPortalSQL("portal1"); sql != "" {
		t.Errorf("GetPortalSQL for missing stmt should return empty, got %q", sql)
	}
}

// --- 5. preparedStmts growth without Close (DoS surface) ---
//
// Close を送らずに Parse を繰り返すと preparedStmts が無制限に成長する。
// 現状の実装には上限なし。これは DoS リスクだが、接続毎に独立した connectionInterceptor
// なので 1 接続あたりの脅威は限定的。ここではリーク自体は観測できることを記録する。

func TestTrackExtendedQuery_PreparedStmtsGrowWithoutClose(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	const N = 1000
	for i := 0; i < N; i++ {
		name := "s" + string(rune('0'+(i%10))) + string(rune('a'+((i/10)%26)))
		// 各 iteration でユニークな key にするため数値で埋める
		name = name + "_" + strings.Repeat("x", i%5+1)
		ci.trackExtendedQuery(buildParseMessage(name, "SELECT "+name))
	}

	// 1000 回 Parse した結果、preparedStmts に少なからぬ件数が残っている
	if len(ci.preparedStmts) < 10 {
		// ユニークキー生成ロジックの都合で衝突があるため厳密に 1000 ではないが
		// 10 以上は最低限残るはず
		t.Errorf("expected preparedStmts to accumulate, got %d", len(ci.preparedStmts))
	}

	// T-13 FINDING(低): preparedStmts / portalStmts に上限がない。
	// 悪意あるクライアントが Close を送らずに Parse を連打すると
	// connectionInterceptor のメモリが無制限に膨らむ可能性がある。
	// ただし接続切断時に GC される。
	// TODO: S-08/S-09 のような max-size 制限を別PRで検討。
	t.Logf("preparedStmts size after %d Parses without Close: %d (no upper bound enforced)", N, len(ci.preparedStmts))
}

// --- 6. Parse -> Close('S') -> GetPreparedSQL should return empty ---

func TestTrackExtendedQuery_ParseThenCloseStatement(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	ci.trackExtendedQuery(buildParseMessage("s1", "SELECT 1"))
	if sql := ci.GetPreparedSQL("s1"); sql != "SELECT 1" {
		t.Fatalf("pre-close: expected SELECT 1, got %q", sql)
	}

	// Close('S', "s1")
	body := append([]byte{'S'}, []byte("s1")...)
	body = append(body, 0)
	msg := make([]byte, 5+len(body))
	msg[0] = 'C'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)
	ci.trackExtendedQuery(msg)

	if sql := ci.GetPreparedSQL("s1"); sql != "" {
		t.Errorf("post-close: expected empty, got %q", sql)
	}
}

// --- 7. Bind -> Close('P') should remove portal but keep statement ---

func TestTrackExtendedQuery_BindThenClosePortal_KeepsStatement(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}

	ci.trackExtendedQuery(buildParseMessage("s1", "SELECT email FROM users"))
	ci.trackExtendedQuery(buildBindMessage("p1", "s1"))

	// Close('P', "p1")
	body := append([]byte{'P'}, []byte("p1")...)
	body = append(body, 0)
	msg := make([]byte, 5+len(body))
	msg[0] = 'C'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(body)))
	copy(msg[5:], body)
	ci.trackExtendedQuery(msg)

	if _, ok := ci.portalStmts["p1"]; ok {
		t.Error("p1 portal should be removed after Close('P')")
	}
	if sql := ci.GetPreparedSQL("s1"); sql != "SELECT email FROM users" {
		t.Errorf("statement s1 should remain after portal close, got %q", sql)
	}
}

// --- 8. Non-Parse/Bind/Close bytes don't touch state ---

func TestTrackExtendedQuery_UnknownTag_NoOp(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}
	ci.trackExtendedQuery(buildParseMessage("s1", "SELECT 1"))
	initialSize := len(ci.preparedStmts)

	// 未知のタグ 'Z' のメッセージ
	unknown := []byte{'Z', 0, 0, 0, 4}
	ci.trackExtendedQuery(unknown)

	if len(ci.preparedStmts) != initialSize {
		t.Errorf("unknown tag should not change preparedStmts size, was %d now %d",
			initialSize, len(ci.preparedStmts))
	}
}

// --- 9. Empty / too-short data ---

func TestTrackExtendedQuery_EmptyData(t *testing.T) {
	ci := &connectionInterceptor{
		parent: NewApprovalInterceptor(5 * time.Second),
		ctx:    ConnectionContext{DBUser: "testuser"},
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("trackExtendedQuery panicked on empty data: %v", r)
		}
	}()
	ci.trackExtendedQuery(nil)
	ci.trackExtendedQuery([]byte{})
	ci.trackExtendedQuery([]byte{'P'}) // 1 byte only
}

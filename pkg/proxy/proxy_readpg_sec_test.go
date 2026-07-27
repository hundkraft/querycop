package proxy

import (
	"bufio"
	"bytes"
	"testing"
)

// TestReadPGMessage_P03_InvalidLengthFailsClosed は SEC 監査 R2 (P-03) の回帰テスト。
// 不正なメッセージ長 (<4 / >256MB) は「ヘッダだけ返すフォールバック」ではなく
// エラーを返す。これがないと残り payload がバッファに残り、次ループでタグとして
// 再解釈されてストリーム desync (検査スキップ + フレーム破壊) を招く。両呼び出し側
// (relayPGMessages / relayPGMessagesS2C) は err で接続を閉じる = fail-closed。
func TestReadPGMessage_P03_InvalidLengthFailsClosed(t *testing.T) {
	// 長さ 0xFFFFFFFF (>256MB) + 余分なバイト → エラー。
	bad := []byte{'Q', 0xFF, 0xFF, 0xFF, 0xFF, 'D', 'R', 'O', 'P'}
	if _, err := readPGMessage(bufio.NewReader(bytes.NewReader(bad))); err == nil {
		t.Fatal("P-03: invalid (oversized) PG message length must return error (fail-closed), got nil")
	}

	// 長さ < 4 もプロトコル違反 → エラー。
	short := []byte{'Q', 0x00, 0x00, 0x00, 0x02, 'x', 'y'}
	if _, err := readPGMessage(bufio.NewReader(bytes.NewReader(short))); err == nil {
		t.Fatal("P-03: msgLen<4 must return error, got nil")
	}

	// 正常メッセージは従来通り読める (回帰防止)。
	// 形式: tag('Q') + length(=8, 自身の4byte含む) + 4byte payload = 全 9 byte。
	good := []byte{'Q', 0x00, 0x00, 0x00, 0x08, 'S', 'E', 'L', 0x00}
	msg, err := readPGMessage(bufio.NewReader(bytes.NewReader(good)))
	if err != nil {
		t.Fatalf("valid message must parse: %v", err)
	}
	if len(msg) != 9 {
		t.Fatalf("expected 9-byte message (1 tag + 8 len-field), got %d", len(msg))
	}
}

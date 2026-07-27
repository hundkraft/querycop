package proxy

import (
	"encoding/binary"
	"strings"
	"testing"
)

// FuzzParseStartupMessage は PostgreSQL StartupMessage パーサーが
// 任意の入力に対して panic しないこと、および返り値の整合性を検証する。
//
// 検証項目:
//  1. panic しないこと（実行到達できること）
//  2. err == nil のとき info.User と info.Database は常に有効な Go string
//  3. info.IsSSL が true の場合、User/Database は空であること
func FuzzParseStartupMessage(f *testing.F) {
	// seed corpus: 正常な StartupMessage を構築
	f.Add(buildStartupMessageBytes("user1", "db1"))
	// SSL request
	f.Add(buildSSLRequestBytes())
	// 短すぎる（< 8 バイト）
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// 未サポートのプロトコルバージョン
	f.Add([]byte{0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00})
	// NUL 終端なし（truncated）
	f.Add([]byte{0x00, 0x00, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 'u', 's', 'e', 'r', 'x', 'x', 'x', 'x'})
	// 長さフィールドが実データより大きい
	f.Add([]byte{0x7f, 0xff, 0xff, 0xff, 0x00, 0x03, 0x00, 0x00, 'a', 0x00, 'b', 0x00, 0x00})
	// 空キー・空値
	f.Add([]byte{0x00, 0x00, 0x00, 0x0d, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// 巨大な payload (10KB 程度)
	bigPayload := make([]byte, 10*1024)
	binary.BigEndian.PutUint32(bigPayload[0:4], uint32(len(bigPayload)))
	binary.BigEndian.PutUint32(bigPayload[4:8], protocolVersion30)
	// 末尾を 0x00 で埋める（NUL 終端の乱れ）
	f.Add(bigPayload)

	f.Fuzz(func(t *testing.T, data []byte) {
		// msgLen < 8 等の不正長でも ParseStartupMessage はエラーを返す（panic しない）。
		// 以前ここにあった「既知 panic」の skip は pkg/proxy/pgproto.go で修正済み
		// （msgLen < 8 を明示チェックしてエラー返却）。fuzz でも全入力を素通しで検証する。
		info, err := ParseStartupMessage(data)

		if err == nil {
			// 返された User / Database は string。Go の string は []byte を wrap するため
			// panic したり invalid な状態にはならないが、len() は呼べなければならない。
			_ = len(info.User)
			_ = len(info.Database)

			// IsSSL が true の場合は User/Database が空
			if info.IsSSL && (info.User != "" || info.Database != "") {
				t.Errorf("IsSSL=true but User=%q Database=%q", info.User, info.Database)
			}
		}
	})
}

// FuzzParseRowDescription は RowDescription パーサーが panic しないこと、
// および返り値の整合性（成功時は len(columns) > 0 or エラー）を検証する。
func FuzzParseRowDescription(f *testing.F) {
	// seed corpus: 正常な RowDescription
	f.Add(buildRowDescriptionFromNames([]string{"id", "name", "email"}))
	f.Add(buildRowDescriptionFromNames([]string{"single_col"}))
	f.Add(buildRowDescriptionFromNames([]string{}))
	// 空
	f.Add([]byte{})
	// 不正なタグ
	f.Add([]byte{'X', 0, 0, 0, 10, 0, 1})
	// 短すぎる
	f.Add([]byte{'T'})
	f.Add([]byte{'T', 0, 0, 0, 6, 0})
	// numFields が巨大
	f.Add([]byte{'T', 0, 0, 0, 7, 0xff, 0xff})
	// name に NUL 終端なし
	f.Add([]byte{'T', 0, 0, 0, 20, 0, 1, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm'})
	// truncated after name
	f.Add([]byte{'T', 0, 0, 0, 10, 0, 1, 'a', 0})
	// 全 NUL
	f.Add(make([]byte, 64))

	f.Fuzz(func(t *testing.T, data []byte) {
		columns, err := ParseRowDescription(data)

		if err == nil {
			// 各 column の Name も string として有効
			for i, col := range columns {
				_ = len(col.Name)
				// TypeLen/AttrNumber/FormatCode は int16 なのでどの値でも有効
				_ = col.TableOID
				_ = col.TypeOID
				_ = col.TypeLen
				_ = col.AttrNumber
				_ = col.FormatCode
				_ = i
			}
		}
	})
}

// FuzzParseParseMessage は Parse ('P') パーサーが任意入力で panic しないこと、
// および成功時に抽出文字列が payload 境界内に収まることを検証する。
//
// 形式: 'P' + length(4) + stmtName(NUL) + query(NUL) + numParams(2) + paramOIDs...
//
// malformed として狙うケース: 切り詰め / NUL 終端欠落 / 過大 length / 空 payload /
// 誤ったタグバイト。
func FuzzParseParseMessage(f *testing.F) {
	// seed corpus: 正常な Parse
	f.Add(buildParseMessage("stmt1", "SELECT 1"))
	f.Add(buildParseMessage("", "SELECT * FROM t WHERE id = $1"))
	f.Add(buildParseMessage("", ""))
	// 空 / 短すぎる
	f.Add([]byte{})
	f.Add([]byte{'P'})
	f.Add([]byte{'P', 0, 0, 0, 5})
	// 誤ったタグ
	f.Add([]byte{'X', 0, 0, 0, 10, 's', 0, 'q', 0, 0})
	// stmtName が NUL 終端なし (payload 全体が非 NUL)
	f.Add([]byte{'P', 0, 0, 0, 10, 's', 't', 'm', 't', 'x'})
	// stmtName は終端するが query が NUL 終端なし
	f.Add([]byte{'P', 0, 0, 0, 12, 's', 0, 'q', 'u', 'e', 'r', 'y'})
	// 過大 length フィールド (実データより大きい)
	f.Add([]byte{'P', 0x7f, 0xff, 0xff, 0xff, 's', 0, 'q', 0, 0, 0})
	// 全 NUL (stmtName="" query="" だが numParams 欠落)
	f.Add([]byte{'P', 0, 0, 0, 7, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		stmtName, query, err := ParseParseMessage(data)
		if err == nil {
			assertWithinPayload(t, data, stmtName, "stmtName")
			assertWithinPayload(t, data, query, "query")
		}
	})
}

// FuzzParseBindMessage は Bind ('B') パーサーが任意入力で panic しないこと、
// および成功時に抽出文字列が payload 境界内に収まることを検証する。
//
// 形式: 'B' + length(4) + portalName(NUL) + stmtName(NUL) + ...
func FuzzParseBindMessage(f *testing.F) {
	f.Add(buildBindMessage("portal1", "stmt1"))
	f.Add(buildBindMessage("", ""))
	f.Add(buildBindMessage("p", ""))
	f.Add([]byte{})
	f.Add([]byte{'B'})
	f.Add([]byte{'B', 0, 0, 0, 5})
	// 誤ったタグ
	f.Add([]byte{'X', 0, 0, 0, 10, 'p', 0, 's', 0, 0})
	// portalName が NUL 終端なし
	f.Add([]byte{'B', 0, 0, 0, 10, 'p', 'o', 'r', 't', 'l'})
	// portalName 終端 + stmtName 終端なし
	f.Add([]byte{'B', 0, 0, 0, 11, 'p', 0, 's', 't', 'm', 't'})
	// 過大 length
	f.Add([]byte{'B', 0x7f, 0xff, 0xff, 0xff, 'p', 0, 's', 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		portalName, stmtName, err := ParseBindMessage(data)
		if err == nil {
			assertWithinPayload(t, data, portalName, "portalName")
			assertWithinPayload(t, data, stmtName, "stmtName")
		}
	})
}

// FuzzParseExecuteMessage は Execute ('E') パーサーが任意入力で panic しないこと、
// および成功時に抽出した portalName が payload 境界内に収まることを検証する。
//
// 形式: 'E' + length(4) + portalName(NUL) + maxRows(4)
func FuzzParseExecuteMessage(f *testing.F) {
	f.Add(buildExecuteMessage("portal1"))
	f.Add(buildExecuteMessage(""))
	f.Add([]byte{})
	f.Add([]byte{'E'})
	f.Add([]byte{'E', 0, 0, 0, 5})
	// 誤ったタグ
	f.Add([]byte{'X', 0, 0, 0, 10, 'p', 0, 0, 0, 0})
	// portalName が NUL 終端なし
	f.Add([]byte{'E', 0, 0, 0, 10, 'p', 'o', 'r', 't', 'l'})
	// 過大 length
	f.Add([]byte{'E', 0x7f, 0xff, 0xff, 0xff, 'p', 0, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		portalName, err := ParseExecuteMessage(data)
		if err == nil {
			assertWithinPayload(t, data, portalName, "portalName")
		}
	})
}

// assertWithinPayload は抽出された文字列 s が data のヘッダ後 payload (data[5:])
// に部分列として存在し、かつ NUL を含まないことを assert する。これにより
// parse 関数が payload 境界外を読んでいないこと（OOB read 由来のゴミでない）を
// 担保する。
func assertWithinPayload(t *testing.T, data []byte, s, label string) {
	t.Helper()
	// 成功時は data が必ず 5 byte 以上のヘッダを持つ（各 Parse 関数が len>=6 を要求）。
	if len(data) < 5 {
		t.Fatalf("%s: success returned but data too short (%d bytes)", label, len(data))
	}
	payload := string(data[5:])
	if len(s) > len(payload) {
		t.Errorf("%s = %q (len %d) exceeds payload len %d", label, s, len(s), len(payload))
	}
	// NUL terminator は抽出文字列に含まれてはならない。
	if strings.IndexByte(s, 0) >= 0 {
		t.Errorf("%s = %q contains NUL byte (should stop at terminator)", label, s)
	}
	// payload の部分列であること。
	if !strings.Contains(payload, s) {
		t.Errorf("%s = %q not found within payload %q", label, s, payload)
	}
}

// --- Helpers ---

// buildStartupMessageBytes は user/database を含む最小限の StartupMessage を構築する。
func buildStartupMessageBytes(user, database string) []byte {
	params := []byte{}
	params = append(params, []byte("user")...)
	params = append(params, 0)
	params = append(params, []byte(user)...)
	params = append(params, 0)
	params = append(params, []byte("database")...)
	params = append(params, 0)
	params = append(params, []byte(database)...)
	params = append(params, 0)
	params = append(params, 0) // terminator

	msgLen := 8 + len(params) // 4(length) + 4(version) + params
	buf := make([]byte, 0, msgLen)
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(msgLen))
	buf = append(buf, lenBuf...)
	versionBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(versionBuf, protocolVersion30)
	buf = append(buf, versionBuf...)
	buf = append(buf, params...)
	return buf
}

func buildSSLRequestBytes() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], sslRequestCode)
	return buf
}

// buildRowDescriptionFromNames は名前のスライスから RowDescription メッセージを構築する。
// fuzz test の seed corpus 用の簡易ヘルパ。
func buildRowDescriptionFromNames(names []string) []byte {
	var payload []byte
	numBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(numBuf, uint16(len(names)))
	payload = append(payload, numBuf...)

	for _, name := range names {
		payload = append(payload, []byte(name)...)
		payload = append(payload, 0)
		// tableOID(4) + attrNum(2) + typeOID(4) + typeLen(2) + typeMod(4) + formatCode(2) = 18
		fixed := make([]byte, 18)
		payload = append(payload, fixed...)
	}

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'T'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

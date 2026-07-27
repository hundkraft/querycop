package proxy

import (
	"encoding/binary"
	"testing"
)

func buildStartupMessage(params map[string]string) []byte {
	// Build parameter section
	var paramBytes []byte
	for k, v := range params {
		paramBytes = append(paramBytes, []byte(k)...)
		paramBytes = append(paramBytes, 0)
		paramBytes = append(paramBytes, []byte(v)...)
		paramBytes = append(paramBytes, 0)
	}
	paramBytes = append(paramBytes, 0) // trailing null

	msgLen := 4 + 4 + len(paramBytes) // length + version + params
	buf := make([]byte, msgLen)
	binary.BigEndian.PutUint32(buf[0:4], uint32(msgLen))
	binary.BigEndian.PutUint32(buf[4:8], protocolVersion30)
	copy(buf[8:], paramBytes)
	return buf
}

func TestParseStartupMessage_Normal(t *testing.T) {
	data := buildStartupMessage(map[string]string{
		"user":     "postgres",
		"database": "mydb",
	})

	info, err := ParseStartupMessage(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.IsSSL {
		t.Error("expected IsSSL=false")
	}
	if info.User != "postgres" {
		t.Errorf("expected user=postgres, got %q", info.User)
	}
	if info.Database != "mydb" {
		t.Errorf("expected database=mydb, got %q", info.Database)
	}
}

func TestParseStartupMessage_SSLRequest(t *testing.T) {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], sslRequestCode)

	info, err := ParseStartupMessage(buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !info.IsSSL {
		t.Error("expected IsSSL=true")
	}
}

func TestParseStartupMessage_TooShort(t *testing.T) {
	_, err := ParseStartupMessage([]byte{0, 0, 0})
	if err == nil {
		t.Fatal("expected error for short message")
	}
}

func TestParseStartupMessage_UnsupportedVersion(t *testing.T) {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], 999999)

	_, err := ParseStartupMessage(buf)
	if err == nil {
		t.Fatal("expected error for unsupported version")
	}
}

func TestParseStartupMessage_UserOnly(t *testing.T) {
	data := buildStartupMessage(map[string]string{
		"user": "testuser",
	})

	info, err := ParseStartupMessage(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.User != "testuser" {
		t.Errorf("expected user=testuser, got %q", info.User)
	}
	if info.Database != "" {
		t.Errorf("expected empty database, got %q", info.Database)
	}
}

// --- QA追加テスト: エッジケース ---

func TestParseStartupMessage_EmptyData(t *testing.T) {
	_, err := ParseStartupMessage([]byte{})
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestParseStartupMessage_NilData(t *testing.T) {
	_, err := ParseStartupMessage(nil)
	if err == nil {
		t.Fatal("expected error for nil data")
	}
}

func TestParseStartupMessage_ExactlyEightBytes(t *testing.T) {
	// 8バイトちょうどでバージョン3.0 -> パラメータなし
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 8) // length = 8
	binary.BigEndian.PutUint32(buf[4:8], protocolVersion30)

	info, err := ParseStartupMessage(buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.User != "" {
		t.Errorf("expected empty user, got %q", info.User)
	}
	if info.Database != "" {
		t.Errorf("expected empty database, got %q", info.Database)
	}
}

func TestParseStartupMessage_SevenBytes(t *testing.T) {
	// 7バイト（8バイト未満）はエラー
	_, err := ParseStartupMessage([]byte{0, 0, 0, 0, 0, 0, 0})
	if err == nil {
		t.Fatal("expected error for 7-byte data")
	}
}

func TestParseStartupMessage_Version2(t *testing.T) {
	// PostgreSQL 2.0 (0x00020000 = 131072) はサポート外
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], 131072)

	_, err := ParseStartupMessage(buf)
	if err == nil {
		t.Fatal("expected error for version 2.0")
	}
}

func TestParseStartupMessage_MultipleParams(t *testing.T) {
	// user, database以外のパラメータも含むStartupMessage
	data := buildStartupMessage(map[string]string{
		"user":            "pguser",
		"database":        "testdb",
		"client_encoding": "UTF8",
	})

	info, err := ParseStartupMessage(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.User != "pguser" {
		t.Errorf("expected user=pguser, got %q", info.User)
	}
	if info.Database != "testdb" {
		t.Errorf("expected database=testdb, got %q", info.Database)
	}
}

func TestParseStartupMessage_LongUsername(t *testing.T) {
	// 長いユーザー名でもパースできること
	longUser := ""
	for i := 0; i < 200; i++ {
		longUser += "a"
	}
	data := buildStartupMessage(map[string]string{
		"user":     longUser,
		"database": "db",
	})

	info, err := ParseStartupMessage(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.User != longUser {
		t.Errorf("expected user length=%d, got length=%d", len(longUser), len(info.User))
	}
}

func TestParseStartupMessage_TruncatedMessage(t *testing.T) {
	// 正常なメッセージの途中で切断されたデータ
	data := buildStartupMessage(map[string]string{
		"user":     "testuser",
		"database": "mydb",
	})

	// パラメータ部分を途中でカット (length field は元のまま)
	truncated := data[:12]

	// パニックしないことを確認（エラーが返るか、部分結果が返るかはどちらでもよい）
	info, err := ParseStartupMessage(truncated)
	// パニックしなければテスト成功
	_ = info
	_ = err
}

func TestParseStartupMessage_CancelRequest(t *testing.T) {
	// CancelRequest (code=80877102) の場合はサポート外
	buf := make([]byte, 16)
	binary.BigEndian.PutUint32(buf[0:4], 16)
	binary.BigEndian.PutUint32(buf[4:8], 80877102) // CancelRequest code

	_, err := ParseStartupMessage(buf)
	if err == nil {
		t.Fatal("expected error for CancelRequest")
	}
}

func TestBuildStartupMessage_Roundtrip(t *testing.T) {
	// buildStartupMessage で構築したバイト列がParseStartupMessageで正しくパースできること
	params := map[string]string{
		"user":     "roundtrip_user",
		"database": "roundtrip_db",
	}
	data := buildStartupMessage(params)

	info, err := ParseStartupMessage(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.User != "roundtrip_user" {
		t.Errorf("expected user=roundtrip_user, got %q", info.User)
	}
	if info.Database != "roundtrip_db" {
		t.Errorf("expected database=roundtrip_db, got %q", info.Database)
	}
}

// --- RowDescription / DataRow tests ---

// buildRowDescription は RowDescription メッセージを構築する。
func buildRowDescription(columns []struct {
	Name       string
	TableOID   uint32
	AttrNum    int16
	TypeOID    uint32
	TypeLen    int16
	FormatCode int16
}) []byte {
	var payload []byte
	// numFields
	numBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(numBuf, uint16(len(columns)))
	payload = append(payload, numBuf...)

	for _, col := range columns {
		// name + NUL
		payload = append(payload, []byte(col.Name)...)
		payload = append(payload, 0)
		// tableOID(4) + attrNum(2) + typeOID(4) + typeLen(2) + typeMod(4) + formatCode(2)
		buf := make([]byte, 18)
		binary.BigEndian.PutUint32(buf[0:4], col.TableOID)
		binary.BigEndian.PutUint16(buf[4:6], uint16(col.AttrNum))
		binary.BigEndian.PutUint32(buf[6:10], col.TypeOID)
		binary.BigEndian.PutUint16(buf[10:12], uint16(col.TypeLen))
		binary.BigEndian.PutUint32(buf[12:16], 0) // typeMod
		binary.BigEndian.PutUint16(buf[16:18], uint16(col.FormatCode))
		payload = append(payload, buf...)
	}

	// Build message: 'T' + length + payload
	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'T'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func TestParseRowDescription_SingleColumn(t *testing.T) {
	msg := buildRowDescription([]struct {
		Name       string
		TableOID   uint32
		AttrNum    int16
		TypeOID    uint32
		TypeLen    int16
		FormatCode int16
	}{
		{"email", 16384, 2, 25, -1, 0},
	})

	cols, err := ParseRowDescription(msg)
	if err != nil {
		t.Fatalf("ParseRowDescription: %v", err)
	}
	if len(cols) != 1 {
		t.Fatalf("expected 1 column, got %d", len(cols))
	}
	if cols[0].Name != "email" {
		t.Errorf("Name = %q", cols[0].Name)
	}
	if cols[0].TableOID != 16384 {
		t.Errorf("TableOID = %d", cols[0].TableOID)
	}
	if cols[0].FormatCode != 0 {
		t.Errorf("FormatCode = %d", cols[0].FormatCode)
	}
}

func TestParseRowDescription_MultiColumn(t *testing.T) {
	msg := buildRowDescription([]struct {
		Name       string
		TableOID   uint32
		AttrNum    int16
		TypeOID    uint32
		TypeLen    int16
		FormatCode int16
	}{
		{"id", 16384, 1, 23, 4, 0},
		{"name", 16384, 2, 25, -1, 0},
		{"email", 16384, 3, 25, -1, 0},
	})

	cols, err := ParseRowDescription(msg)
	if err != nil {
		t.Fatalf("ParseRowDescription: %v", err)
	}
	if len(cols) != 3 {
		t.Fatalf("expected 3 columns, got %d", len(cols))
	}
	if cols[0].Name != "id" || cols[1].Name != "name" || cols[2].Name != "email" {
		t.Errorf("column names: %s, %s, %s", cols[0].Name, cols[1].Name, cols[2].Name)
	}
}

func TestParseRowDescription_NotTMessage(t *testing.T) {
	_, err := ParseRowDescription([]byte("Dxxxxx"))
	if err == nil {
		t.Error("expected error for non-T message")
	}
}

func TestParseRowDescription_TooShort(t *testing.T) {
	_, err := ParseRowDescription([]byte("T"))
	if err == nil {
		t.Error("expected error for too-short message")
	}
}

func TestIsRowDescription(t *testing.T) {
	msg := buildRowDescription([]struct {
		Name       string
		TableOID   uint32
		AttrNum    int16
		TypeOID    uint32
		TypeLen    int16
		FormatCode int16
	}{
		{"col1", 0, 0, 25, -1, 0},
	})
	if !IsRowDescription(msg) {
		t.Error("expected IsRowDescription = true")
	}
	if IsRowDescription([]byte("D\x00\x00\x00\x06\x00\x01")) {
		t.Error("DataRow should not be RowDescription")
	}
}

func TestIsDataRow(t *testing.T) {
	dr := []byte("D\x00\x00\x00\x06\x00\x01")
	if !IsDataRow(dr) {
		t.Error("expected IsDataRow = true")
	}
	if IsDataRow([]byte("T\x00\x00\x00\x06\x00\x01")) {
		t.Error("RowDescription should not be DataRow")
	}
}

// --- Extended Query Protocol tests ---

func buildParseMessage(stmtName, query string) []byte {
	var payload []byte
	payload = append(payload, []byte(stmtName)...)
	payload = append(payload, 0)
	payload = append(payload, []byte(query)...)
	payload = append(payload, 0)
	payload = append(payload, 0, 0) // numParams = 0

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'P'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func buildBindMessage(portalName, stmtName string) []byte {
	var payload []byte
	payload = append(payload, []byte(portalName)...)
	payload = append(payload, 0)
	payload = append(payload, []byte(stmtName)...)
	payload = append(payload, 0)
	payload = append(payload, 0, 0) // numFormatCodes = 0
	payload = append(payload, 0, 0) // numParams = 0
	payload = append(payload, 0, 0) // numResultFormatCodes = 0

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'B'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func buildExecuteMessage(portalName string) []byte {
	var payload []byte
	payload = append(payload, []byte(portalName)...)
	payload = append(payload, 0)
	payload = append(payload, 0, 0, 0, 0) // maxRows = 0

	msg := make([]byte, 1+4+len(payload))
	msg[0] = 'E'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	return msg
}

func TestParseParseMessage(t *testing.T) {
	msg := buildParseMessage("stmt1", "SELECT * FROM users WHERE id = $1")
	stmtName, query, err := ParseParseMessage(msg)
	if err != nil {
		t.Fatalf("ParseParseMessage: %v", err)
	}
	if stmtName != "stmt1" {
		t.Errorf("stmtName = %q", stmtName)
	}
	if query != "SELECT * FROM users WHERE id = $1" {
		t.Errorf("query = %q", query)
	}
}

func TestParseParseMessage_Unnamed(t *testing.T) {
	msg := buildParseMessage("", "DELETE FROM users")
	stmtName, query, err := ParseParseMessage(msg)
	if err != nil {
		t.Fatalf("ParseParseMessage: %v", err)
	}
	if stmtName != "" {
		t.Errorf("stmtName = %q, want empty (unnamed)", stmtName)
	}
	if query != "DELETE FROM users" {
		t.Errorf("query = %q", query)
	}
}

func TestParseBindMessage(t *testing.T) {
	msg := buildBindMessage("portal1", "stmt1")
	portalName, stmtName, err := ParseBindMessage(msg)
	if err != nil {
		t.Fatalf("ParseBindMessage: %v", err)
	}
	if portalName != "portal1" {
		t.Errorf("portalName = %q", portalName)
	}
	if stmtName != "stmt1" {
		t.Errorf("stmtName = %q", stmtName)
	}
}

func TestParseBindMessage_Unnamed(t *testing.T) {
	msg := buildBindMessage("", "")
	portalName, stmtName, err := ParseBindMessage(msg)
	if err != nil {
		t.Fatalf("ParseBindMessage: %v", err)
	}
	if portalName != "" {
		t.Errorf("portalName = %q, want empty", portalName)
	}
	if stmtName != "" {
		t.Errorf("stmtName = %q, want empty", stmtName)
	}
}

func TestParseExecuteMessage(t *testing.T) {
	msg := buildExecuteMessage("portal1")
	portalName, err := ParseExecuteMessage(msg)
	if err != nil {
		t.Fatalf("ParseExecuteMessage: %v", err)
	}
	if portalName != "portal1" {
		t.Errorf("portalName = %q", portalName)
	}
}

func TestIsParseMessage(t *testing.T) {
	if !IsParseMessage(buildParseMessage("s", "q")) {
		t.Error("expected true")
	}
	if IsParseMessage([]byte("Q\x00\x00\x00\x05")) {
		t.Error("SimpleQuery should not be Parse")
	}
}

func TestIsBindMessage(t *testing.T) {
	if !IsBindMessage(buildBindMessage("p", "s")) {
		t.Error("expected true")
	}
}

func TestIsExecuteMessage(t *testing.T) {
	if !IsExecuteMessage(buildExecuteMessage("p")) {
		t.Error("expected true")
	}
}

// --- BUG-01 regression tests ---
// msgLen < 8 with valid protocolVersion30 used to cause a slice out-of-range panic
// at `data[8:msgLen]`. The fix returns an explicit error instead.

func TestParseStartupMessage_BUG01_MsgLenTooSmall(t *testing.T) {
	// 8 バイト以上の data だが、msgLen フィールドが 4 を示している。
	// 修正前は data[8:4] で panic。
	buf := make([]byte, 16)
	binary.BigEndian.PutUint32(buf[0:4], 4) // msgLen = 4 (invalid; must be >= 8)
	binary.BigEndian.PutUint32(buf[4:8], protocolVersion30)

	// panic しないことを確認しつつ、エラーを期待する
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("BUG-01 regression: ParseStartupMessage panicked with msgLen<8: %v", r)
		}
	}()

	_, err := ParseStartupMessage(buf)
	if err == nil {
		t.Fatal("expected error for msgLen<8 with protocolVersion30")
	}
}

func TestParseStartupMessage_BUG01_MsgLenZero(t *testing.T) {
	// msgLen=0 かつ version=3.0 (退化ケース)
	buf := make([]byte, 16)
	binary.BigEndian.PutUint32(buf[0:4], 0)
	binary.BigEndian.PutUint32(buf[4:8], protocolVersion30)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("BUG-01 regression: panicked with msgLen=0: %v", r)
		}
	}()

	if _, err := ParseStartupMessage(buf); err == nil {
		t.Fatal("expected error for msgLen=0")
	}
}

func TestParseStartupMessage_BUG01_MsgLenSeven(t *testing.T) {
	// msgLen=7 も 8 未満なのでエラー。
	buf := make([]byte, 16)
	binary.BigEndian.PutUint32(buf[0:4], 7)
	binary.BigEndian.PutUint32(buf[4:8], protocolVersion30)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("BUG-01 regression: panicked with msgLen=7: %v", r)
		}
	}()

	if _, err := ParseStartupMessage(buf); err == nil {
		t.Fatal("expected error for msgLen=7")
	}
}

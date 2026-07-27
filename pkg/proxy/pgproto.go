package proxy

import (
	"encoding/binary"
	"fmt"
)

const (
	sslRequestCode    = 80877103
	protocolVersion30 = 196608 // 3.0
)

// StartupInfo はPostgreSQL接続の初期情報。
type StartupInfo struct {
	User     string
	Database string
	IsSSL    bool
}

// ParseStartupMessage はPostgreSQLのStartupMessageからユーザー名等を抽出する。
// SSLRequestの場合は IsSSL=true を返す。
func ParseStartupMessage(data []byte) (StartupInfo, error) {
	if len(data) < 8 {
		return StartupInfo{}, fmt.Errorf("startup message too short: %d bytes", len(data))
	}

	msgLen := int(binary.BigEndian.Uint32(data[0:4]))
	code := binary.BigEndian.Uint32(data[4:8])

	// SSLRequest チェック
	if code == sslRequestCode {
		return StartupInfo{IsSSL: true}, nil
	}

	// プロトコルバージョンチェック
	if code != protocolVersion30 {
		return StartupInfo{}, fmt.Errorf("unsupported protocol version: %d", code)
	}

	// msgLen は length(4) + version(4) 以上でなければならない。
	// 不正値 (例: msgLen=4) で data[8:msgLen] のスライスが panic するのを防ぐ。
	if msgLen < 8 {
		return StartupInfo{}, fmt.Errorf("startup message length too small: %d (must be >= 8)", msgLen)
	}

	if msgLen > len(data) {
		msgLen = len(data) // パーシャルパケット対応
	}

	// キー=値ペアのパース
	info := StartupInfo{}
	params := data[8:msgLen]
	for len(params) > 1 {
		// キーを読む
		keyEnd := 0
		for keyEnd < len(params) && params[keyEnd] != 0 {
			keyEnd++
		}
		if keyEnd >= len(params) {
			break
		}
		key := string(params[:keyEnd])
		params = params[keyEnd+1:]

		// 値を読む
		valEnd := 0
		for valEnd < len(params) && params[valEnd] != 0 {
			valEnd++
		}
		if valEnd >= len(params) {
			break
		}
		val := string(params[:valEnd])
		params = params[valEnd+1:]

		switch key {
		case "user":
			info.User = val
		case "database":
			info.Database = val
		}
	}

	return info, nil
}

// ColumnMeta は RowDescription から抽出した列メタデータ。
type ColumnMeta struct {
	Name       string // 列名
	TableOID   uint32 // テーブル OID (0 = computed column)
	AttrNumber int16  // 列番号 (0 = computed)
	TypeOID    uint32 // データ型 OID
	TypeLen    int16  // 型の長さ
	FormatCode int16  // 0=text, 1=binary
}

// ParseRowDescription は PG RowDescription ('T') メッセージを解析する。
// 形式: 'T' + 4byte length + 2byte numFields + (fieldDesc)...
// fieldDesc: name(NUL) + tableOID(4) + attrNum(2) + typeOID(4) + typeLen(2) + typeMod(4) + formatCode(2)
func ParseRowDescription(data []byte) ([]ColumnMeta, error) {
	// data は完全なメッセージ（tag + length + payload）
	if len(data) < 7 || data[0] != 'T' {
		return nil, fmt.Errorf("not a RowDescription message")
	}

	payload := data[5:] // tag(1) + length(4) をスキップ
	if len(payload) < 2 {
		return nil, fmt.Errorf("RowDescription too short")
	}

	numFields := int(binary.BigEndian.Uint16(payload[:2]))
	offset := 2

	columns := make([]ColumnMeta, 0, numFields)
	for i := 0; i < numFields; i++ {
		if offset >= len(payload) {
			return nil, fmt.Errorf("RowDescription truncated at field %d", i)
		}

		// name (NUL-terminated)
		nameEnd := offset
		for nameEnd < len(payload) && payload[nameEnd] != 0 {
			nameEnd++
		}
		if nameEnd >= len(payload) {
			return nil, fmt.Errorf("RowDescription: field %d name not terminated", i)
		}
		name := string(payload[offset:nameEnd])
		offset = nameEnd + 1 // skip NUL

		// 固定長フィールド: tableOID(4) + attrNum(2) + typeOID(4) + typeLen(2) + typeMod(4) + formatCode(2) = 18 bytes
		if offset+18 > len(payload) {
			return nil, fmt.Errorf("RowDescription: field %d metadata truncated", i)
		}

		col := ColumnMeta{
			Name:       name,
			TableOID:   binary.BigEndian.Uint32(payload[offset : offset+4]),
			AttrNumber: int16(binary.BigEndian.Uint16(payload[offset+4 : offset+6])),
			TypeOID:    binary.BigEndian.Uint32(payload[offset+6 : offset+10]),
			TypeLen:    int16(binary.BigEndian.Uint16(payload[offset+10 : offset+12])),
			// skip typeMod (offset+12 : offset+16)
			FormatCode: int16(binary.BigEndian.Uint16(payload[offset+16 : offset+18])),
		}
		offset += 18
		columns = append(columns, col)
	}

	return columns, nil
}

// IsRowDescription は PG メッセージが RowDescription かを判定する。
func IsRowDescription(data []byte) bool {
	return len(data) >= 5 && data[0] == 'T'
}

// IsDataRow は PG メッセージが DataRow かを判定する。
func IsDataRow(data []byte) bool {
	return len(data) >= 5 && data[0] == 'D'
}

// IsResultSetBoundary は PG メッセージが「現在の結果セットの終端」を示すかを判定する。
// P-3: ここで列メタデータ (columnMeta/maskTypes) の世代をクリアし、後続の別結果セットに
// 古い masking 定義が誤って引き継がれる (under-mask) のを防ぐ。
//   - 'C' CommandComplete   : 1 つのコマンドの結果が出尽くした
//   - 'Z' ReadyForQuery     : サーバが次のクエリ受付可能 (= 直前の結果が完結)
//   - 'I' EmptyQueryResponse : 空クエリ。RowDescription/DataRow を伴わない
func IsResultSetBoundary(data []byte) bool {
	if len(data) < 5 {
		return false
	}
	switch data[0] {
	case 'C', 'Z', 'I':
		return true
	}
	return false
}

// ParseInfo は Parse ('P') メッセージから statement name と SQL を抽出する。
// 形式: 'P' + length + stmtName(NUL) + query(NUL) + numParams(2) + paramOIDs...
func ParseParseMessage(data []byte) (stmtName, query string, err error) {
	if len(data) < 6 || data[0] != 'P' {
		return "", "", fmt.Errorf("not a Parse message")
	}
	payload := data[5:] // skip tag + length

	// statement name (NUL-terminated)
	idx := 0
	for idx < len(payload) && payload[idx] != 0 {
		idx++
	}
	if idx >= len(payload) {
		return "", "", fmt.Errorf("parse: stmt name not terminated")
	}
	stmtName = string(payload[:idx])
	idx++ // skip NUL

	// query (NUL-terminated)
	qStart := idx
	for idx < len(payload) && payload[idx] != 0 {
		idx++
	}
	if idx >= len(payload) {
		return "", "", fmt.Errorf("parse: query not terminated")
	}
	query = string(payload[qStart:idx])

	return stmtName, query, nil
}

// ParseBindMessage は Bind ('B') メッセージから portal name と statement name を抽出する。
// 形式: 'B' + length + portalName(NUL) + stmtName(NUL) + ...
func ParseBindMessage(data []byte) (portalName, stmtName string, err error) {
	if len(data) < 6 || data[0] != 'B' {
		return "", "", fmt.Errorf("not a Bind message")
	}
	payload := data[5:]

	// portal name (NUL-terminated)
	idx := 0
	for idx < len(payload) && payload[idx] != 0 {
		idx++
	}
	if idx >= len(payload) {
		return "", "", fmt.Errorf("bind: portal name not terminated")
	}
	portalName = string(payload[:idx])
	idx++

	// statement name (NUL-terminated)
	sStart := idx
	for idx < len(payload) && payload[idx] != 0 {
		idx++
	}
	if idx >= len(payload) {
		return "", "", fmt.Errorf("bind: stmt name not terminated")
	}
	stmtName = string(payload[sStart:idx])

	return portalName, stmtName, nil
}

// IsParseMesage は Parse message ('P') かを判定する。
func IsParseMessage(data []byte) bool {
	return len(data) >= 5 && data[0] == 'P'
}

// IsBindMessage は Bind message ('B') かを判定する。
func IsBindMessage(data []byte) bool {
	return len(data) >= 5 && data[0] == 'B'
}

// IsExecuteMessage は Execute message ('E') かを判定する。
func IsExecuteMessage(data []byte) bool {
	return len(data) >= 5 && data[0] == 'E'
}

// IsSyncMessage は Sync message ('S') かを判定する。
func IsSyncMessage(data []byte) bool {
	return len(data) == 5 && data[0] == 'S'
}

// IsCloseMessage は Close message ('C') かを判定する。
func IsCloseMessage(data []byte) bool {
	return len(data) >= 5 && data[0] == 'C'
}

// ParseExecuteMessage は Execute ('E') から portal name を抽出する。
// 形式: 'E' + length + portalName(NUL) + maxRows(4)
func ParseExecuteMessage(data []byte) (portalName string, err error) {
	if len(data) < 6 || data[0] != 'E' {
		return "", fmt.Errorf("not an Execute message")
	}
	payload := data[5:]
	idx := 0
	for idx < len(payload) && payload[idx] != 0 {
		idx++
	}
	if idx >= len(payload) {
		return "", fmt.Errorf("execute: portal name not terminated")
	}
	return string(payload[:idx]), nil
}

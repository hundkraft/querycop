// Package sqlparse は Querycop 内で共有される軽量な SQL テキスト解析ユーティリティを提供する。
//
// ここにある関数はフルパーサではなく、
//   - コメントの除去
//   - セミコロンによる文分割（シングルクォート / ドルクォート / コメント内を尊重）
//   - 単純なキーワードベースのアクション分類
//
// といった「十分な近似」を実装する。proxy 層での action 判定と
// review 層でのバッチレビューで共有される。
package sqlparse

import (
	"bytes"
	"strings"

	"github.com/hundkraft/querycop/pkg/auth"
)

// ClassifyAction は proxy メッセージ / 生の SQL 文字列から SQL 操作の種類を判定する。
// PostgreSQL SimpleQuery ヘッダ ('Q' + length) が含まれていれば除去してから解析する。
// セミコロン区切りの stacked queries は個別に分類し、最も破壊的な action を返す。
func ClassifyAction(data []byte) auth.Action {
	sql := string(ExtractSQL(data))

	stmts := SplitStatements(sql)
	if len(stmts) <= 1 {
		return classifySingleStatement([]byte(sql))
	}

	worst := auth.ActionSelect
	for _, stmt := range stmts {
		trimmed := bytes.TrimSpace([]byte(stmt))
		if len(trimmed) == 0 {
			continue
		}
		action := classifySingleStatement(trimmed)
		if actionSeverity(action) > actionSeverity(worst) {
			worst = action
		}
	}
	return worst
}

// ExtractSQL は PG protocol の SimpleQuery ('Q') メッセージから SQL 本文を抽出する。
// SimpleQuery 形式: 'Q' (0x51) + 4 byte length + SQL 文字列 + NUL
// SimpleQuery でない場合は data をそのまま返す (フォールバック)。
func ExtractSQL(data []byte) []byte {
	if len(data) >= 6 && data[0] == 'Q' {
		sql := data[5:]
		if len(sql) > 0 && sql[len(sql)-1] == 0 {
			sql = sql[:len(sql)-1]
		}
		return sql
	}
	return data
}

// SplitStatements は SQL 文をセミコロンで分割する。
//
// 以下のトークンが区切りをスキップする:
//   - シングルクォート文字列 '...'（エスケープ ” 対応、UTF-8 セーフ）
//   - PostgreSQL ドルクォート $$...$$（ネストした文字列リテラル・関数本体対応）
//   - 行コメント -- ...\n
//   - ブロックコメント /* ... */
//
// 空の末尾要素（末尾セミコロンのみ）は返さない。
//
// 実装はバイト単位で走査する (旧 []rune 版から alloc-DoS 対策で書き換え)。
// 検査する区切り文字 (' $ - / * ; \n) はすべて単一バイトの ASCII (< 0x80) であり、
// UTF-8 のリードバイト・継続バイトは必ず >= 0x80 なので、バイト走査が
// マルチバイト文字の途中で誤マッチすることはない。よって出力は []rune 版と
// 完全に一致する (alloc だけが変わる)。
func SplitStatements(sql string) []string {
	var result []string
	var current []byte
	i := 0
	n := len(sql)

	for i < n {
		ch := sql[i]

		switch {
		case ch == '\'':
			// シングルクォート文字列: '' によるエスケープを処理
			current = append(current, ch)
			i++
			for i < n {
				if sql[i] == '\'' {
					current = append(current, sql[i])
					i++
					// '' はエスケープされたクォート (文字列続行)
					if i < n && sql[i] == '\'' {
						current = append(current, sql[i])
						i++
						continue
					}
					break // 文字列終了
				}
				current = append(current, sql[i])
				i++
			}

		case ch == '$':
			// ドルクォート: $tag$ ... $tag$ (タグ無し $$ ... $$ を含む / LOW-3)。
			// dollarQuoteOpener は「有効な形状の opener」($ + タグ規則 + $) であれば
			// その長さを返す。その場合、後続から一致する閉じ $tag$ を探す:
			//   - 閉じが見つかればその領域全体を quoted 扱いし、内側の ; を区切りに数えない。
			//   - 閉じが無ければ末尾まで quoted として畳む (swallow to end。旧 $$ 無閉じ
			//     挙動と同一)。merge した後続文も classify 側の全体キーワード走査で
			//     拾われるので under-classify にはならない (= fail-safe)。
			// 各 $ は高々 1 回しか前方走査されない (見つかれば閉じまで、無ければ末尾まで
			// i を進める) ので全体は O(n)。close 存在を $ ごとに strings.Contains で
			// 確認する実装は敵対的入力 $a$$b$$c$... で O(n^2) DoS になるため採らない。
			// 無効な形状 (タグ規則違反 / タグ直後が $ でない) は $ を通常文字として
			// fall through する。
			if openLen := dollarQuoteOpener(sql, i); openLen > 0 {
				tag := sql[i : i+openLen] // 例 "$$" / "$func$"
				current = append(current, tag...)
				i += openLen
				// 一致する閉じ $tag$ を探す。見つからなければ末尾まで畳む (swallow to end)。
				for i < n {
					if i+openLen <= n && sql[i:i+openLen] == tag {
						current = append(current, tag...)
						i += openLen
						break
					}
					current = append(current, sql[i])
					i++
				}
			} else {
				current = append(current, ch)
				i++
			}

		case ch == '-' && i+1 < n && sql[i+1] == '-':
			// 行コメント: -- ... \n
			for i < n && sql[i] != '\n' {
				current = append(current, sql[i])
				i++
			}

		case ch == '/' && i+1 < n && sql[i+1] == '*':
			// ブロックコメント: /* ... */
			current = append(current, ch, sql[i+1])
			i += 2
			for i+1 < n {
				if sql[i] == '*' && sql[i+1] == '/' {
					current = append(current, sql[i], sql[i+1])
					i += 2
					break
				}
				current = append(current, sql[i])
				i++
			}

		case ch == ';':
			// 文の区切り
			result = append(result, string(current))
			current = current[:0]
			i++

		default:
			current = append(current, ch)
			i++
		}
	}

	// 最後の文 (セミコロンなしで終わる場合)
	if s := string(current); strings.TrimSpace(s) != "" {
		result = append(result, s)
	}

	return result
}

// dollarQuoteOpener は sql[i] から始まる PostgreSQL ドルクォートの opener を解析し、
// 有効な形状 ($ + 任意タグ [A-Za-z_][A-Za-z0-9_]* + $) であれば opener のバイト長
// (>=2) を返す。i が '$' でない / タグ規則違反 / タグ直後が '$' でない場合は 0。
//
// 設計 (LOW-3): ここでは「閉じが存在するか」を確認しない (敵対的入力で O(n^2) に
// なるため。詳細は SplitStatements の $ ケース参照)。閉じの探索は呼び出し側が単一
// 前方走査で行い、見つからなければ末尾まで quoted として畳む (swallow to end)。
// 畳んだ後続文も classify 側の全体キーワード走査で拾われるため under-classify には
// ならない (= fail-safe)。タグ規則違反の $ は呼び出し側が通常文字として fall through。
//
// タグは ASCII のみを認める。PG は識別子に非 ASCII を許すが、区切り検出の用途では
// ASCII 限定で十分かつ安全 (UTF-8 継続バイトを誤ってタグに含めない)。
func dollarQuoteOpener(sql string, i int) int {
	n := len(sql)
	if i >= n || sql[i] != '$' {
		return 0
	}
	// タグ部分を読む: 先頭は [A-Za-z_]、以降は [A-Za-z0-9_]。空タグ ($$) も可。
	j := i + 1
	for j < n {
		c := sql[j]
		if isAlpha(c) || (j > i+1 && c >= '0' && c <= '9') {
			j++
			continue
		}
		break
	}
	// タグ直後は閉じ '$' でなければ有効な opener ではない。
	if j >= n || sql[j] != '$' {
		return 0
	}
	return j - i + 1 // 例: $$ -> 2, $func$ -> 6
}

// StripSQLComments は SQL から行コメント (--) とブロックコメント (/* */) を除去する。
// シングルクォート文字列内のコメントシーケンスは保持する。
// コメントが存在しない入力ではゼロコピーで元スライスを返す (hot path 最適化)。
//
// セキュリティ上の例外 (MySQL executable comments): MySQL は /*! ... */ および
// /*!NNNNN ... */ (version-gated) コメントの本体を「実行する」。これらはサーバから
// 見ればコメントではない。除去すると破壊的な本体 (DROP / DELETE 等) がキーワード
// 走査から隠蔽されてしまうため、開始が /*! のブロックコメントは除去せずバイトを
// そのまま保持する (本体がキーワード走査の対象になる)。PostgreSQL では /*!...*/ は
// 単なるコメントだが、本体を残しても OVER-classify (= fail-safe) になるだけで
// under-classify は起こらないので許容する。
func StripSQLComments(sql []byte) []byte {
	if !hasPotentialComment(sql) {
		return sql
	}

	result := make([]byte, 0, len(sql))
	inQuote := false
	i := 0
	for i < len(sql) {
		ch := sql[i]
		if ch == '\'' {
			inQuote = !inQuote
			result = append(result, ch)
			i++
			continue
		}
		if inQuote {
			result = append(result, ch)
			i++
			continue
		}
		if ch == '-' && i+1 < len(sql) && sql[i+1] == '-' {
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			result = append(result, ' ')
			continue
		}
		if ch == '/' && i+1 < len(sql) && sql[i+1] == '*' {
			// MySQL executable comment (/*! ... */ / /*!NNNNN ... */): 本体を保持する。
			// '!' を含む開始 (/*!) は MySQL がコメントとして扱わず実行するため、
			// キーワード走査に見せるよう除去しない。
			if i+2 < len(sql) && sql[i+2] == '!' {
				result = append(result, ch)
				i++
				continue
			}
			// ネストブロックコメントのクロスプロトコル・トレードオフ (LOW-2):
			// PostgreSQL は /* */ のネストに対応するが、MySQL / MariaDB は非対応で
			// 最初の */ でコメントを閉じる。本関数はプロトコル非依存なので、両方に
			// 対して fail-safe (under-classify を作らない) でなければならない。
			//   /* outer /* inner */ DROP TABLE t */ SELECT 1
			// を nesting-aware に strip すると、MySQL では最初の */ 以降
			// (DROP TABLE t */ ...) が実行コードなのに strip してしまい
			// under-classify (= bypass) になる。よって意図的に「最初の */ で止める」:
			// 上例では DROP が内側 */ と外側 */ の間に露出してコードとして走査され、
			// PG では over-classify (DROP は実際はコメント内 = 誤検知) になるが、
			// MySQL では正しい (DROP は実際に実行される)。over-classify は fail-safe
			// 側であり許容する。挙動を変えないことが正しい (詳細は
			// docs/known-limitations.md "SQL parsing / classification limitations")。
			// 補足: キーワードが「最初の */ より前」(両エンジンで真にコメント内) の場合は
			// そのまま strip され SELECT になる — これは over-classify ですらない正解。
			i += 2
			for i+1 < len(sql) {
				if sql[i] == '*' && sql[i+1] == '/' {
					i += 2
					break
				}
				i++
			}
			result = append(result, ' ')
			continue
		}
		result = append(result, ch)
		i++
	}
	return result
}

// hasPotentialComment は sql に行コメント "--" または ブロックコメント "/*" が
// 含まれる可能性があるかを高速にチェックする。
func hasPotentialComment(sql []byte) bool {
	for i := 0; i < len(sql)-1; i++ {
		if sql[i] == '-' && sql[i+1] == '-' {
			return true
		}
		if sql[i] == '/' && sql[i+1] == '*' {
			return true
		}
	}
	return false
}

// privilegedKeywords は「実行されると破壊・権限変更・OS コマンド実行・ファイル入出力・
// 可用性影響を伴う」文レベルキーワード。旧実装はこれらを分類語彙に持たず、どれも
// fail-OPEN で ActionSelect に落としていた (SEC 監査 R2):
//   - COPY … FROM/TO PROGRAM = postgres OS ユーザでの任意コマンド実行 (RCE) / データ持出
//   - GRANT / REVOKE / REASSIGN = 権限・所有権の自己昇格
//   - CALL / EXECUTE = プロシージャ・prepared 文の実行 (本体が文テキストに現れない)
//   - LOCK / VACUUM / REINDEX / CLUSTER / REFRESH = 可用性 DoS / 重い保守
//   - LOAD / HANDLER / FLUSH / KILL / SHUTDOWN / INSTALL / RENAME = MySQL/PG の管理・低レベル
//
// security classifier の fail-safe 契約 (過小分類しない) を満たすため、単語境界一致で
// 検出し最高 severity の ActionDDL に倒す。識別子衝突 (例: "copy" という名のテーブルを
// 読むだけのクエリ) は over-classify = 安全側に倒れるだけで、既存の DROP/CREATE 走査と
// 同じトレードオフ。
//
// これらは通常の DML 文中にキーワードとして現れないため DML 判定より「前」に走査してよい。
// 一方 DO / SET ROLE / SELECT…INTO は DML 文の一部として現れうる (ON CONFLICT DO /
// UPDATE…SET / INSERT…INTO) ので、それらは DML 判定の「後」で個別に扱う。
//
// 注意: denylist 構造そのものは「語彙に無い未知の動詞は SELECT に落ちる」という
// 残存 fail-open を持つ (docs/known-limitations.md §9 参照)。既知の危険動詞は網羅したが、
// 将来的には「既知 read 動詞の allowlist 以外は要承認」への極性反転が望ましい。ただし
// それは proxy 側で Parse('P') 等の拡張プロトコルメッセージから SQL 本文を抽出する
// 処理の作り直しを要する (現状 classify は raw バイトを受け取り、先頭動詞が取れない)。
var privilegedKeywords = [][]byte{
	[]byte("COPY"),
	[]byte("GRANT"), []byte("REVOKE"), []byte("REASSIGN"),
	[]byte("CALL"), []byte("EXECUTE"),
	[]byte("LOCK"),
	[]byte("VACUUM"), []byte("REINDEX"), []byte("CLUSTER"), []byte("REFRESH"),
	[]byte("IMPORT"), []byte("MERGE"), []byte("SECURITY"),
	[]byte("LOAD"), []byte("HANDLER"),
	[]byte("FLUSH"), []byte("KILL"), []byte("SHUTDOWN"),
	[]byte("INSTALL"), []byte("UNINSTALL"), []byte("RENAME"),
}

// classifySingleStatement は単一 SQL 文からアクション種別を返す。
// コメント除去 → 文字列リテラル内容の空白化 → キーワードマッチの順で判定する
// (F-16 / LOW-1 false positive 対策)。
func classifySingleStatement(data []byte) auth.Action {
	stripped := StripSQLComments(data)
	// LOW-1: シングルクォート文字列リテラルの「内容」を空白に潰してから走査する。
	// リテラル内のキーワード (例 SELECT 'please DROP everything') は DATA であり
	// 実行されないため、これを拾って DDL に誤分類するのを防ぐ。詳細・安全制約は
	// blankStringLiteralContents のコメント参照。
	upper := bytes.ToUpper(bytes.TrimSpace(blankStringLiteralContents(stripped)))

	// DDL: DROP, TRUNCATE, ALTER, CREATE（単語境界で判定）
	if containsWord(upper, []byte("DROP")) ||
		containsWord(upper, []byte("TRUNCATE")) ||
		containsWord(upper, []byte("ALTER")) ||
		containsWord(upper, []byte("CREATE")) {
		return auth.ActionDDL
	}
	// 特権/破壊系の文レベルキーワード (SEC 監査 R2: COPY…PROGRAM=RCE / GRANT=権限昇格 /
	// CALL・EXECUTE・LOCK・VACUUM 等)。DML より前に走査する (詳細は privilegedKeywords)。
	for _, kw := range privilegedKeywords {
		if containsWord(upper, kw) {
			return auth.ActionDDL
		}
	}
	if containsWord(upper, []byte("DELETE")) {
		return auth.ActionDelete
	}
	// INSERT 判定は UPDATE より先に行う (INSERT ... ON CONFLICT ... DO UPDATE を正しく扱う)
	if containsWord(upper, []byte("INSERT")) {
		return auth.ActionInsert
	}
	// UPDATE 判定: ロック句 "FOR UPDATE" / "DO UPDATE" を除外する。
	// 旧実装は最初の "UPDATE" だけを見て 4 byte の lookbehind で判定していたため、
	//   WITH cte AS (SELECT id FROM foo FOR UPDATE) UPDATE foo SET x=1
	// のように先頭の UPDATE がロック句でも後続に本物の修飾 UPDATE がある場合に
	// SELECT と誤分類する (=ファイアウォール bypass) 問題があった。
	// hasRealUpdate は全ての "UPDATE" を走査し、いずれか 1 つでも FOR/DO ロック句
	// でなければ ActionUpdate を返す (= over-classify 側に倒す)。
	if hasRealUpdate(upper) {
		return auth.ActionUpdate
	}

	// 以下は DML 文の一部として現れうるため DML 判定の「後」に置く (over-classify 回避):
	//   DO       : DO $$…$$ 無名ブロック (本体は本文に現れない)。
	//              INSERT … ON CONFLICT DO は上の INSERT で既に拾われている。
	//   SET ROLE / SET SESSION AUTHORIZATION : 権限コンテキスト切替 (RBAC 前提を崩す)。
	//              通常の SET timezone / SET NAMES 等は良性。UPDATE…SET は上で拾われている。
	//   SELECT … INTO <table> : 新規テーブル作成 = 書き込み。REPLACE INTO (MySQL) も含む。
	//              INSERT … INTO は上で拾われている。
	if containsWord(upper, []byte("DO")) {
		return auth.ActionDDL
	}
	if containsWord(upper, []byte("SET")) &&
		(containsWord(upper, []byte("ROLE")) ||
			(containsWord(upper, []byte("SESSION")) && containsWord(upper, []byte("AUTHORIZATION")))) {
		return auth.ActionDDL
	}
	if containsWord(upper, []byte("INTO")) {
		return auth.ActionDDL
	}
	return auth.ActionSelect
}

// blankStringLiteralContents はシングルクォート文字列リテラルの「内容」だけを
// 半角スペースに置換して返す (クォート文字 ' 自体は残す)。リテラル内のバイトは
// 実行される SQL ではなく DATA なので、そこに現れる DROP / DELETE 等のキーワードを
// キーワード走査から隠す (= over-block 誤検知の抑制) ことが目的。
//
// 走査規約は SplitStatements と完全一致させる (PG 流):
//   - ” (連続クォート) はエスケープされたクォート = 文字列続行 (区切りではない)
//   - backslash は通常文字 (PG の standard_conforming_strings 既定に合わせる)
//
// 安全制約 (security classifier として厳守):
//
//	(1) 未終端リテラル (閉じクォートが文末までに無い) は内容を「潰さない」。
//	    残ったキーワードが走査対象に残る = over-classify (fail-safe)。
//	    閉じクォートを推測して潰すと、後続の実行可能キーワードを
//	    隠す (= under-classify / bypass) 危険があるため、絶対に潰さない。
//	(2) ドルクォート ($$ / $tag$) 本体は対象外。`DO $$ ... DELETE ... $$`
//	    のように本体が実行され得るので、キーワードを走査対象に残す。
//	    本関数はシングルクォートのみを追跡し、$ は通常文字として扱う。
//
// 入力にシングルクォートが無ければゼロコピーで元スライスを返す (hot path)。
func blankStringLiteralContents(sql []byte) []byte {
	if bytes.IndexByte(sql, '\'') < 0 {
		return sql
	}
	out := make([]byte, len(sql))
	copy(out, sql)
	i := 0
	n := len(out)
	for i < n {
		if out[i] != '\'' {
			i++
			continue
		}
		// 開きクォート発見。クォート自体は残し、内容の空白化は閉じクォートを
		// 確認できた場合のみ行う (未終端なら原文を残す = 制約 1)。
		i++ // 開きクォートをスキップ
		contentStart := i
		closed := false
		for i < n {
			if out[i] == '\'' {
				// '' はエスケープ (文字列続行)。両クォートとも中身扱いせず継続。
				if i+1 < n && out[i+1] == '\'' {
					i += 2
					continue
				}
				closed = true // 本物の閉じクォート
				break
			}
			i++
		}
		if !closed {
			// 未終端: 内容を潰さず原文のまま (fail-safe over-classify)。
			// i は既に n なのでループ終了。
			break
		}
		// contentStart..i (排他) を空白化。区間内の '' エスケープ由来クォートも
		// データなので空白へ畳む。out[i] (閉じクォート) は残す。
		for k := contentStart; k < i; k++ {
			if out[k] != '\'' {
				out[k] = ' '
			}
		}
		i++ // 閉じクォートをスキップ
	}
	return out
}

// hasRealUpdate は upper (大文字化済み SQL) 中に、ロック句 "FOR UPDATE" /
// "DO UPDATE" ではない「本物の」修飾 UPDATE が 1 つでも存在するかを返す。
//
// 各 "UPDATE" (単語境界) の直前を見て、空白を読み飛ばした直前の「単語」が
// FOR または DO ならロック句とみなす。空白には StripSQLComments が
// /* */ を空白へ畳んだケース (FOR/**/UPDATE → "FOR UPDATE") も含むので、
// FOR UPDATE / FOR\tUPDATE / FOR/**/UPDATE はいずれもロック句として扱う。
// 一方 "... ) UPDATE" のように直前の単語が FOR/DO でないものは本物の UPDATE。
func hasRealUpdate(upper []byte) bool {
	word := []byte("UPDATE")
	from := 0
	for {
		rel := bytes.Index(upper[from:], word)
		if rel < 0 {
			return false
		}
		idx := from + rel
		from = idx + len(word)

		// 単語境界チェック: UPDATE の前後が英字なら別の識別子の一部 (例 NOUPDATE)。
		if idx > 0 && isAlpha(upper[idx-1]) {
			continue
		}
		end := idx + len(word)
		if end < len(upper) && isAlpha(upper[end]) {
			continue
		}

		// 直前の単語を取得する: UPDATE 直前の空白を読み飛ばし、その手前の
		// 英字列 (単語) を切り出して FOR / DO と比較する。
		if !precededByLockKeyword(upper, idx) {
			return true // ロック句でない本物の UPDATE
		}
		// ロック句なので次の UPDATE を探す
	}
}

// precededByLockKeyword は upper[idx] の "UPDATE" の直前の単語が
// ロック句キーワード (FOR / DO) かどうかを返す。
// idx 直前の空白 (ASCII 空白文字。StripSQLComments が畳んだ /* */ 由来の
// スペース含む) を読み飛ばし、その手前の英字列を直前の単語とみなす。
func precededByLockKeyword(upper []byte, idx int) bool {
	j := idx
	// 直前の空白を読み飛ばす
	for j > 0 && isSpace(upper[j-1]) {
		j--
	}
	// 直前の単語 (英字列) の開始位置を探す
	wordEnd := j
	for j > 0 && isAlpha(upper[j-1]) {
		j--
	}
	prev := upper[j:wordEnd]
	return bytes.Equal(prev, []byte("FOR")) || bytes.Equal(prev, []byte("DO"))
}

// isSpace は ASCII 空白文字 (space / tab / newline / CR / vertical tab / form feed)
// かどうかを返す。
func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

// actionSeverity は action の破壊度を返す (大きいほど危険)。
func actionSeverity(a auth.Action) int {
	switch a {
	case auth.ActionDDL:
		return 4
	case auth.ActionDelete:
		return 3
	case auth.ActionUpdate:
		return 2
	case auth.ActionInsert:
		return 1
	default:
		return 0
	}
}

// containsWord はバイトデータ中にキーワードが単語として含まれるか判定する。
// 単語境界は非英字文字またはデータの先頭・末尾とする。
func containsWord(data, word []byte) bool {
	for i := 0; i <= len(data)-len(word); i++ {
		if !bytes.Equal(data[i:i+len(word)], word) {
			continue
		}
		// 前方の境界チェック
		if i > 0 && isAlpha(data[i-1]) {
			continue
		}
		// 後方の境界チェック
		end := i + len(word)
		if end < len(data) && isAlpha(data[end]) {
			continue
		}
		return true
	}
	return false
}

func isAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

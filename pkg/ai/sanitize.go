package ai

import (
	"os"
	"regexp"
	"strings"
	"sync"
)

// S-03: AI プロバイダへの PII 送信抑制。
//
// 設計方針:
//   - external (OpenAI / Anthropic / Gemini) LLM への送信前に SQL 文字列中の PII を
//     placeholder (`[EMAIL]`, `[PHONE]`, `[CC]` 等) に置換する。
//   - リスクスコア判定の品質を保つため、PII を「削除」ではなく「placeholder 化」する。
//     これにより AI は「where email = ... の検索クエリ」という文脈を失わない。
//   - Masking は保守的 (conservative / false positive 許容) に倒す。マスク**漏れ**を
//     作らないことが最優先。多少の誤検出はスコアリングに影響しないが、漏洩は影響する。
//   - `GATEKEEPER_AI_PII_REDACTION=false` で opt-out 可能。デフォルトは有効 (true)。
//   - 既存の `SanitizeSQLForAnalysis` の後ろに連結するラッパーとして動作し、
//     各 provider (openai/anthropic/gemini/ollama) は `SanitizeSQLForAnalysis` を
//     呼んでいるため個別の変更不要。

// piiRedactionEnabled は redaction が有効かを返す。
// 環境変数 GATEKEEPER_AI_PII_REDACTION:
//   - "false" / "0" / "off" / "no" : 無効
//   - それ以外 (空含む)           : 有効 (デフォルト)
//
// sync.Once で一度だけ評価する。テスト時は ResetPIIRedactionForTesting() で初期化可能。
var (
	piiRedactionOnce    sync.Once
	piiRedactionEnabled bool
)

func isPIIRedactionEnabled() bool {
	piiRedactionOnce.Do(func() {
		v := strings.ToLower(strings.TrimSpace(os.Getenv("GATEKEEPER_AI_PII_REDACTION")))
		switch v {
		case "false", "0", "off", "no":
			piiRedactionEnabled = false
		default:
			piiRedactionEnabled = true
		}
	})
	return piiRedactionEnabled
}

// ResetPIIRedactionForTesting はテスト時に再評価を強制する。本番コードから呼ばないこと。
func ResetPIIRedactionForTesting() {
	piiRedactionOnce = sync.Once{}
}

// PII パターン。conservative (過検出気味) に作る。
//
// 優先順序は重要:
//   1. credit_card: 数字列を先に食われる前に取る
//   2. email:       '@' を含む literal
//   3. phone:       数字列 (PHONE) は credit_card よりも短いので後
//   4. (日本語固有は postal code 等を軽く扱う)

var (
	// credit_card: 13-19桁の数字連続 (ハイフン・スペース・**ドット**区切り許容)。
	// 典型: 4111-1111-1111-1111 / 4111 1111 1111 1111 / 4111111111111111
	//       / 4111.1111.1111.1111 (M1-b: ドット区切りバイパス修正)
	// リテラル内での出現 ('...') を想定し、左右境界は \b ベースに相当する非単語文字に限定。
	// 区切り文字クラスは [ .-] で、`-` は末尾配置でリテラル扱い。
	reCreditCard = regexp.MustCompile(`(?i)(?:\d[ .-]?){13,19}\d?`)

	// Email: 基本形 local@domain.tld
	// RFC 5322 完全準拠ではなく、conservative (過検出許容) な検出。
	// M1-b: domain / TLD 部を非ASCII許容にして IDN (例: user@例え.jp,
	// user@münchen.de) のバイパスを塞ぐ。local 部も含め「空白・引用符・@ 以外」を
	// 貪欲に拾う。TLD 末尾はリテラルの閉じ記号 (引用符/カンマ/括弧/セミコロン等) を
	// 除外して切る。誤検出は redaction としては許容 (漏洩ゼロ優先)。
	reEmail = regexp.MustCompile(`[^\s'"@,;()]+@[^\s'"@,;()]+\.[^\s'"@,;():]{2,}`)

	// 電話番号 (国際・日本両対応):
	//   - +81-90-1234-5678 / +1 (555) 123-4567 / 090-1234-5678 / 03-1234-5678
	//   - 7桁以上のハイフン/スペース区切り数字列。
	rePhone = regexp.MustCompile(`(?i)\+?\d{1,3}[\s\-.]?\(?\d{1,4}\)?[\s\-.]?\d{2,4}[\s\-.]?\d{2,4}[\s\-.]?\d{0,4}`)

	// 日本の郵便番号: 〒123-4567 / 123-4567
	// phone 正規表現と競合するため、「〒」記号がある場合のみ [POSTAL] を出す。
	// 単独の `123-4567` は [PHONE] として扱われる (どちらも PII なので OK)。
	reJPPostal = regexp.MustCompile(`〒\s?\d{3}-\d{4}`)

	// マイナンバー風: 12桁数字 (ハイフン許容)
	reMyNumber = regexp.MustCompile(`\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b`)

	// 日本の携帯電話風: 090/080/070 で始まる 11桁 (ハイフン入/無し)
	reJPMobile = regexp.MustCompile(`0[789]0[\s\-]?\d{4}[\s\-]?\d{4}`)

	// SSN (US): 123-45-6789
	reSSN = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)

	// IP address: 簡易 IPv4
	reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

	// M1-b 保守的フォールバック: 区切り文字 (空白/ハイフン/ドット) の有無を問わず
	// 13 桁以上の数字列を一律 [CC] にマスクする。CC 正規表現 (reCreditCard) が
	// 区切りパターンの差で取りこぼした長数字列の保険。
	//
	// このフォールバックは redactPII の最後 (IPv4 置換後) に実行する。先行する
	// 専用パターン (CC/SSN/MyNumber/phone/IPv4) で既に placeholder 化された箇所には
	// 数字が残らないため二重マスクは起きない。電話番号等を CC 扱いする誤マスクは
	// 許容 (漏洩ゼロ優先)。13 桁という閾値は IPv4 (最大12桁) や年月日・金額など
	// 短い数値の巻き込みを避けつつ、CC/口座番号級の長数字を確実に捕捉する。
	reLongDigitRun = regexp.MustCompile(`(?:\d[ .\-]?){12,}\d`)
)

// redactPII は SQL 文字列中の PII を placeholder に置換する。
// 順序 (長い/特異な pattern を先に):
//
//	credit_card → email → ssn → mynumber → jp_mobile → jp_postal → phone → ipv4
//
// `jp_postal` は phone よりも先に評価しないと、`123-4567` が phone として食われる。
func redactPII(sql string) string {
	s := sql
	s = reCreditCard.ReplaceAllStringFunc(s, func(m string) string {
		// 数字だけ取り出してカード番号っぽさを更に確認: 13-19桁の数字数
		digits := 0
		for _, c := range m {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if digits < 13 || digits > 19 {
			return m
		}
		return "[CC]"
	})
	s = reEmail.ReplaceAllString(s, "[EMAIL]")
	s = reSSN.ReplaceAllString(s, "[SSN]")
	s = reMyNumber.ReplaceAllString(s, "[MYNUMBER]")
	s = reJPMobile.ReplaceAllString(s, "[PHONE]")
	// 〒記号付きの郵便番号 (〒123-4567 → [POSTAL]) のみを処理する。
	// 単独の `123-4567` は後続の phone 正規表現で [PHONE] として扱われる。
	s = reJPPostal.ReplaceAllString(s, "[POSTAL]")
	s = rePhone.ReplaceAllStringFunc(s, func(m string) string {
		// 電話番号らしさ: 数字が 7 桁以上かつ 20 桁未満
		digits := 0
		for _, c := range m {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if digits < 7 || digits > 20 {
			return m
		}
		return "[PHONE]"
	})
	s = reIPv4.ReplaceAllString(s, "[IP]")
	// M1-b 保守的フォールバック (最後に実行): 区切りを問わず 13 桁以上の数字列を
	// [CC] にする。先行パターンで取りこぼした長数字 (例: 区切りが混在/特殊) の保険。
	s = reLongDigitRun.ReplaceAllStringFunc(s, func(m string) string {
		digits := 0
		for _, c := range m {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if digits < 13 {
			return m
		}
		return "[CC]"
	})
	return s
}

// redactPIIIfEnabled は feature flag を尊重しつつ PII redaction を適用する。
func redactPIIIfEnabled(sql string) string {
	if !isPIIRedactionEnabled() {
		return sql
	}
	return redactPII(sql)
}

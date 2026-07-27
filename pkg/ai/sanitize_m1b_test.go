package ai

import (
	"strings"
	"testing"
)

// M1-b 回帰テスト: PII redaction バイパスの修正。
//
// 監査で確認されたバイパス:
//  1. ドット区切りクレカ 4111.1111.1111.1111 がマッチしない (区切りが [ -] のみ)
//  2. IDN / 非ASCII ドメイン email がマッチしない
//  3. 区切り混在 / 桁切れの長数字列が未マスク
//
// いずれも over-redact (漏洩ゼロ優先) に倒して修正する。

// M1-b (1): ドット区切りクレジットカード。
func TestRedactPII_M1b_DotSeparatedCreditCard(t *testing.T) {
	cases := []string{
		"INSERT INTO p VALUES ('4111.1111.1111.1111')", // ドット区切り 16桁
		"INSERT INTO p VALUES ('4111.1111-1111 1111')", // 区切り混在 16桁
		"VALUES ('3782.822463.10005')",                 // Amex 15桁 ドット
		"VALUES ('4111111111111111')",                  // 区切り無し 16桁 (既存)
	}
	for _, in := range cases {
		got := redactPII(in)
		if !strings.Contains(got, "[CC]") {
			t.Errorf("redactPII(%q) = %q, expected [CC]", in, got)
		}
		// 元のカード桁が残っていないこと。
		for _, leaked := range []string{"4111", "3782", "822463"} {
			if strings.Contains(got, leaked) {
				t.Errorf("redactPII(%q) = %q, leaked card digits %q", in, got, leaked)
			}
		}
	}
}

// M1-b (2): IDN / 非ASCII ドメインの email。
func TestRedactPII_M1b_IDNEmail(t *testing.T) {
	cases := []struct {
		in     string
		leaked string
	}{
		{"SELECT * FROM u WHERE email = 'user@münchen.de'", "münchen"},
		{"SELECT * FROM u WHERE email = 'victim@例え.jp'", "例え"},
		{"INSERT INTO u VALUES ('管理者@会社.日本')", "会社"},
		{"SELECT 'a.b+tag@sub.example.co.uk'", "example"},
	}
	for _, c := range cases {
		got := redactPII(c.in)
		if !strings.Contains(got, "[EMAIL]") {
			t.Errorf("redactPII(%q) = %q, expected [EMAIL]", c.in, got)
		}
		if strings.Contains(got, c.leaked) {
			t.Errorf("redactPII(%q) = %q, leaked domain fragment %q", c.in, got, c.leaked)
		}
		if strings.Contains(got, "@") {
			t.Errorf("redactPII(%q) = %q, '@' should be gone after redaction", c.in, got)
		}
	}
}

// M1-b (2b): IDN email の SQL 構造 (引用符) は保持される。
func TestRedactPII_M1b_IDNEmailPreservesQuotes(t *testing.T) {
	in := "UPDATE u SET email='victim@münchen.de' WHERE id=1"
	got := redactPII(in)
	if !strings.Contains(got, "='[EMAIL]'") {
		t.Errorf("redactPII(%q) = %q, expected =\\'[EMAIL]\\' (quotes preserved)", in, got)
	}
	for _, kw := range []string{"UPDATE", "WHERE", "id=1"} {
		if !strings.Contains(got, kw) {
			t.Errorf("SQL keyword %q missing after redact: %q", kw, got)
		}
	}
}

// M1-b (3): 区切りを問わず 13桁以上の数字列は [CC] になる (保守的フォールバック)。
func TestRedactPII_M1b_LongDigitRunFallback(t *testing.T) {
	cases := []string{
		"VALUES ('1234567890123')",          // 13桁ベタ
		"VALUES ('12345678901234567')",      // 17桁ベタ
		"VALUES ('1234 5678 9012 3456 78')", // 18桁スペース区切り
		"VALUES ('1234.5678.9012.345')",     // 15桁ドット区切り
	}
	for _, in := range cases {
		got := redactPII(in)
		if !strings.Contains(got, "[CC]") {
			t.Errorf("redactPII(%q) = %q, expected [CC] via long-digit fallback", in, got)
		}
		if strings.Contains(got, "1234567890") || strings.Contains(got, "9012") {
			t.Errorf("redactPII(%q) = %q, long digit run leaked", in, got)
		}
	}
}

// M1-b 誤検出許容の確認: IPv4 (最大12桁) は [CC] に巻き込まれず [IP] のまま。
func TestRedactPII_M1b_IPv4NotSwallowedByLongDigit(t *testing.T) {
	in := "INSERT INTO access_log(ip) VALUES ('192.168.1.42')"
	got := redactPII(in)
	if !strings.Contains(got, "[IP]") {
		t.Errorf("redactPII(%q) = %q, expected [IP] (12 digits max, below 13 CC threshold)", in, got)
	}
	if strings.Contains(got, "[CC]") {
		t.Errorf("redactPII(%q) = %q, IPv4 must NOT become [CC]", in, got)
	}
}

// M1-b 回帰: 短い数値 (id, 価格, 年) は CC フォールバックに巻き込まれない。
func TestRedactPII_M1b_ShortNumbersUntouched(t *testing.T) {
	cases := []string{
		"SELECT id, name FROM products WHERE price > 100",
		"SELECT * FROM orders WHERE year = 2026 AND qty = 1234",
		"UPDATE t SET n = 999999999 WHERE id = 12345678", // 9桁/8桁: 13未満
	}
	for _, in := range cases {
		got := redactPII(in)
		if strings.Contains(got, "[CC]") {
			t.Errorf("redactPII(%q) = %q, short numbers must NOT become [CC]", in, got)
		}
	}
}

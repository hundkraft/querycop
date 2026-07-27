package ai

import (
	"strings"
	"testing"
)

// 個別の PII パターンのユニットテスト。
func TestRedactPII_Email(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"SELECT * FROM users WHERE email = 'victim@example.com'",
			"SELECT * FROM users WHERE email = '[EMAIL]'"},
		{"UPDATE u SET email = 'a@b.co.jp'", "UPDATE u SET email = '[EMAIL]'"},
		{"SELECT 'a+tag@example.org'", "SELECT '[EMAIL]'"},
	}
	for _, c := range cases {
		got := redactPII(c.in)
		if got != c.want {
			t.Errorf("redactPII(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRedactPII_CreditCard(t *testing.T) {
	cases := []struct {
		in   string
		want string // substring that should appear / not appear
	}{
		{"INSERT INTO p VALUES ('4111-1111-1111-1111')", "[CC]"},
		{"INSERT INTO p VALUES ('4111 1111 1111 1111')", "[CC]"},
		{"INSERT INTO p VALUES ('4111111111111111')", "[CC]"},
		{"INSERT INTO p VALUES ('378282246310005')", "[CC]"}, // Amex 15 digits
	}
	for _, c := range cases {
		got := redactPII(c.in)
		if !strings.Contains(got, c.want) {
			t.Errorf("redactPII(%q) = %q, expected to contain %q", c.in, got, c.want)
		}
		// original card number should not appear
		if strings.Contains(got, "4111") || strings.Contains(got, "378282") {
			t.Errorf("redactPII(%q) = %q, original digits leaked", c.in, got)
		}
	}
}

func TestRedactPII_Phone(t *testing.T) {
	cases := []string{
		"SELECT * FROM c WHERE phone = '+81-90-1234-5678'",
		"SELECT * FROM c WHERE phone = '090-1234-5678'",
		"SELECT * FROM c WHERE phone = '03-1234-5678'",
		"SELECT * FROM c WHERE phone = '+1 (555) 123-4567'",
	}
	for _, in := range cases {
		got := redactPII(in)
		if !strings.Contains(got, "[PHONE]") {
			t.Errorf("redactPII(%q) = %q, expected [PHONE]", in, got)
		}
	}
}

func TestRedactPII_SSN(t *testing.T) {
	in := "SELECT 'ssn=123-45-6789' FROM users"
	got := redactPII(in)
	if !strings.Contains(got, "[SSN]") {
		t.Errorf("redactPII(%q) = %q, expected [SSN]", in, got)
	}
	if strings.Contains(got, "123-45-6789") {
		t.Errorf("redactPII(%q) = %q, original SSN leaked", in, got)
	}
}

func TestRedactPII_JapanesePostal(t *testing.T) {
	// 〒付きの場合は [POSTAL] でマスク
	got := redactPII("address='〒123-4567 東京都'")
	if !strings.Contains(got, "[POSTAL]") {
		t.Errorf("redactPII postal (〒 prefix): got %q", got)
	}
	if strings.Contains(got, "123-4567") {
		t.Errorf("redactPII postal: original digits leaked: %q", got)
	}

	// 〒無しの `123-4567` は phone 側で食われる (どちらも PII なので redaction としては OK)
	got2 := redactPII("address='123-4567 東京都'")
	if strings.Contains(got2, "123-4567") {
		t.Errorf("postal without 〒 should still be redacted (via [PHONE]): got %q", got2)
	}
}

func TestRedactPII_MyNumber(t *testing.T) {
	got := redactPII("mynumber='1234 5678 9012'")
	if !strings.Contains(got, "[MYNUMBER]") {
		t.Errorf("redactPII mynumber: got %q", got)
	}
}

func TestRedactPII_IPv4(t *testing.T) {
	got := redactPII("INSERT INTO access_log(ip) VALUES ('192.168.1.42')")
	if !strings.Contains(got, "[IP]") {
		t.Errorf("redactPII ipv4: got %q", got)
	}
}

func TestRedactPII_MultipleInOneQuery(t *testing.T) {
	in := "INSERT INTO u(email, phone, cc) VALUES ('alice@foo.com', '090-1234-5678', '4111-1111-1111-1111')"
	got := redactPII(in)
	for _, placeholder := range []string{"[EMAIL]", "[PHONE]", "[CC]"} {
		if !strings.Contains(got, placeholder) {
			t.Errorf("redactPII should contain %s: got %q", placeholder, got)
		}
	}
	for _, leaked := range []string{"alice@foo.com", "4111-1111-1111-1111"} {
		if strings.Contains(got, leaked) {
			t.Errorf("redactPII leaked %q in %q", leaked, got)
		}
	}
}

func TestRedactPII_NoFalsePositiveOnInnocentQuery(t *testing.T) {
	in := "SELECT id, name FROM products WHERE price > 100"
	got := redactPII(in)
	if got != in {
		t.Errorf("innocent query should not be modified: got %q", got)
	}
}

func TestRedactPII_PreservesSQLStructure(t *testing.T) {
	// 重要: AI のスコアリング品質を保つため、SQL の keyword/structure は保持。
	in := "DELETE FROM users WHERE email = 'victim@example.com' OR 1=1"
	got := redactPII(in)
	// 重要構文 (DELETE, FROM, WHERE, OR 1=1) が保持されていること
	for _, kw := range []string{"DELETE", "FROM", "WHERE", "OR 1=1"} {
		if !strings.Contains(got, kw) {
			t.Errorf("SQL keyword %q missing after redact: got %q", kw, got)
		}
	}
}

// feature flag のテスト: opt-out 時は何も変更しない。
func TestPIIRedaction_OptOut(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "false")
	ResetPIIRedactionForTesting()
	defer ResetPIIRedactionForTesting()

	in := "SELECT * FROM u WHERE email = 'victim@x.com'"
	got := SanitizeSQLForAnalysis(in)
	if !strings.Contains(got, "victim@x.com") {
		t.Errorf("opt-out should preserve email: got %q", got)
	}
	if strings.Contains(got, "[EMAIL]") {
		t.Errorf("opt-out should not redact: got %q", got)
	}
}

// feature flag のテスト: デフォルト (未設定) で redact。
func TestPIIRedaction_DefaultOn(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "")
	ResetPIIRedactionForTesting()
	defer ResetPIIRedactionForTesting()

	in := "SELECT * FROM u WHERE email = 'victim@x.com'"
	got := SanitizeSQLForAnalysis(in)
	if !strings.Contains(got, "[EMAIL]") {
		t.Errorf("default should redact email: got %q", got)
	}
	if strings.Contains(got, "victim@x.com") {
		t.Errorf("default should not leak email: got %q", got)
	}
}

// feature flag の alternate off values
func TestPIIRedaction_OffAliases(t *testing.T) {
	offValues := []string{"false", "0", "off", "no", "FALSE", "Off", "NO"}
	for _, v := range offValues {
		t.Run(v, func(t *testing.T) {
			t.Setenv("GATEKEEPER_AI_PII_REDACTION", v)
			ResetPIIRedactionForTesting()
			got := SanitizeSQLForAnalysis("SELECT 'x@y.com'")
			if strings.Contains(got, "[EMAIL]") {
				t.Errorf("value %q should disable redaction, but got %q", v, got)
			}
		})
	}
	ResetPIIRedactionForTesting()
}

// SanitizeSQLForAnalysis がコメント除去 + PII 置換を正しい順序で行うこと。
func TestSanitizeSQLForAnalysis_CommentsAndPII(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "true")
	ResetPIIRedactionForTesting()
	defer ResetPIIRedactionForTesting()

	in := "SELECT * -- a comment mentioning test@x.com\nFROM u WHERE email='v@x.com'"
	got := SanitizeSQLForAnalysis(in)
	// コメント内の email はコメント除去で消える。literal 内の email は placeholder 化。
	if strings.Contains(got, "test@x.com") {
		t.Errorf("email in comment should be removed: %q", got)
	}
	if strings.Contains(got, "v@x.com") {
		t.Errorf("email in literal should be redacted: %q", got)
	}
	if !strings.Contains(got, "[EMAIL]") {
		t.Errorf("expected [EMAIL] placeholder: %q", got)
	}
}

package main

import "testing"

// TestGetEnvInt は getEnvInt の厳格パースを検証する回帰テスト。
//
// 旧実装は fmt.Sscanf(v, "%d", &n) を使っており "100x"→100 / "0xFF"→0 /
// 負値 を無警告で受理していた。getEnvInt の全呼び出し元は port / buffer /
// TTL / rate limit など「正の整数」を期待するため、strconv.Atoi で全体一致を
// 強制し、不正値・非正値（<=0）は fallback に倒す（fail-safe）。
func TestGetEnvInt(t *testing.T) {
	const key = "QUERYCOP_TEST_GETENVINT"
	const fallback = 42

	tests := []struct {
		name  string
		set   bool
		value string
		want  int
	}{
		// 未設定 → fallback
		{"unset", false, "", fallback},

		// 正常系
		{"valid_positive", true, "100", 100},
		{"valid_with_surrounding_space", true, "  7  ", 7},

		// 部分パース拒否（旧実装は 100 を受理していた）
		{"trailing_garbage", true, "100x", fallback},
		{"hex_prefix_zero", true, "0xFF", fallback},
		{"leading_garbage", true, "x100", fallback},
		{"float", true, "3.14", fallback},
		{"empty_string", true, "", fallback},
		{"whitespace_only", true, "   ", fallback},
		{"non_numeric", true, "abc", fallback},

		// 非正値拒否（port/size/ttl は正でなければならない）
		{"zero", true, "0", fallback},
		{"negative", true, "-5", fallback},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// tt.set==false のケースは env を設定しない。t.Setenv は unset を
			// 直接サポートしないが、この key をこのプロセスで一度も設定しない
			// ことで未設定状態を担保する。
			if tt.set {
				t.Setenv(key, tt.value)
			}
			got := getEnvInt(key, fallback)
			if got != tt.want {
				t.Errorf("getEnvInt(%q=%q) = %d, want %d", key, tt.value, got, tt.want)
			}
		})
	}
}

package main

import "testing"

// TestIsLoopbackListenAddr は S-10 の TLS 警告判定に使う helper をテストする。
// loopback でない listen address で TLS 未設定の場合に CRITICAL 警告を出すため、
// loopback/非 loopback の判定が正確であることが重要。
func TestIsLoopbackListenAddr(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"localhost", true},
		{"::1", true},
		{"[::1]", true},
		{"", true}, // 利便性のため空文字も loopback 扱い
		{"0.0.0.0", false},
		{"10.0.0.5", false},
		{"192.168.1.10", false},
		{"172.16.1.1", false},
		{"example.com", false},
		{"::", false},
	}
	for _, tt := range tests {
		if got := isLoopbackListenAddr(tt.addr); got != tt.want {
			t.Errorf("isLoopbackListenAddr(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

// S-01: isExternallyReachable は ADMIN_API_KEY 未設定 + GATEKEEPER_ADMIN_ALLOW_UNAUTH=1 時の
// バインドアドレス検証に使われる。外部到達可能と判定されたら起動を停止する。
func TestIsExternallyReachable(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want bool
	}{
		// loopback / localhost: 外部到達不可
		{"loopback-ipv4", "127.0.0.1", false},
		{"loopback-ipv4-other", "127.0.0.53", false},
		{"loopback-ipv6", "::1", false},
		{"localhost-literal", "localhost", false},
		{"localhost-uppercase", "LOCALHOST", false},

		// ワイルドカード / 未指定: 外部到達扱い
		{"ipv4-unspecified", "0.0.0.0", true},
		{"ipv6-unspecified", "::", true},
		{"ipv6-unspecified-bracket", "[::]", true},
		{"empty-string", "", true},

		// 具体的な外部 IP: 外部到達扱い
		{"private-lan", "192.168.1.10", true},
		{"public-ipv4", "8.8.8.8", true},
		{"rfc1918-10", "10.0.0.5", true},
		{"rfc1918-172", "172.16.0.1", true},
		{"link-local", "169.254.0.1", true},

		// 解決できないホスト名 → 安全側で外部扱い
		{"unknown-hostname", "db.internal.example.com", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isExternallyReachable(tc.addr)
			if got != tc.want {
				t.Errorf("isExternallyReachable(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

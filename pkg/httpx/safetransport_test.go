package httpx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIsPrivateAddress(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		// Loopback / wildcards
		{"127.0.0.1", true},
		{"localhost", true},
		{"::1", true},
		{"[::1]", true},
		{"0.0.0.0", true},

		// RFC1918
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.1.1", true},
		{"192.168.255.255", true},

		// Link-local (AWS IMDS lives here)
		{"169.254.0.1", true},
		{"169.254.169.254", true}, // classic IMDS

		// IPv6 ULA + link-local
		{"fc00::1", true},
		{"fd00::dead:beef", true},
		{"fe80::1", true},

		// Carrier-Grade NAT (保守的にブロック)
		{"100.64.0.1", true},
		{"100.127.255.255", true},

		// Public (should be allowed)
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"192.0.2.1", false}, // TEST-NET-1: routable for docs, treat as public for SSRF perspective
		{"2001:db8::1", false},
	}
	for _, tt := range tests {
		if got := IsPrivateAddress(tt.addr); got != tt.want {
			t.Errorf("IsPrivateAddress(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestSafeTransport_BlocksLoopback(t *testing.T) {
	// 実際にローカルで listener を立て、ホスト名 localhost に GET をかけると SafeTransport が拒否する
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("should never reach"))
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 3 * time.Second, Transport: SafeTransport(2 * time.Second)}

	// httptest URL は http://127.0.0.1:port の形
	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatalf("expected SafeTransport to block 127.0.0.1, got nil error")
	}
	if !strings.Contains(err.Error(), "ssrf:") {
		t.Errorf("expected ssrf-prefixed error, got %v", err)
	}
}

func TestSafeTransport_BlocksIMDS(t *testing.T) {
	// IMDS 169.254.169.254 は DNS 解決せず IP literal で指定されてもブロックされる
	client := &http.Client{Timeout: 2 * time.Second, Transport: SafeTransport(1 * time.Second)}
	_, err := client.Get("http://169.254.169.254/latest/meta-data/")
	if err == nil {
		t.Fatalf("expected IMDS to be blocked")
	}
	if !strings.Contains(err.Error(), "ssrf:") {
		t.Errorf("expected ssrf-prefixed error, got %v", err)
	}
}

func TestSafeTransport_AllowsPublicAddr(t *testing.T) {
	// 実際のネットワークを叩きたくないので、public IP にみえるダミーサーバを
	// 直接 dial する（dial 先 IP が public のふりをするには偽装できないため、
	// ここでは dial が走ったかどうかまでを確認する）。
	// 代わりに net.Dialer をフォールバックさせずに、SafeTransport が public IP
	// を「解決だけ通す」ことをユニットで確認するのは困難なので、代替として
	// isPrivateIP の net.IP 判定を直接チェックする。
	pubIP := net.ParseIP("8.8.8.8")
	if isPrivateIP(pubIP) {
		t.Errorf("expected 8.8.8.8 to be public, but isPrivateIP=true")
	}
}

func TestSafeTransport_InvalidAddress(t *testing.T) {
	client := &http.Client{Timeout: 2 * time.Second, Transport: SafeTransport(1 * time.Second)}
	_, err := client.Get("http://does-not-exist-for-sure-12345.invalid/")
	if err == nil {
		t.Errorf("expected error for unresolvable host")
	}
}

func TestSafeClient(t *testing.T) {
	c := SafeClient(5*time.Second, 2*time.Second)
	if c.Timeout != 5*time.Second {
		t.Errorf("Timeout = %v, want 5s", c.Timeout)
	}
	if c.Transport == nil {
		t.Errorf("expected SafeTransport to be set")
	}
}

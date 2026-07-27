// Package httpx は Querycop 全体で共有する HTTP client ユーティリティ。
//
// 中核は SSRF 防御付き http.Transport (SafeTransport) で、
//   - webhook: 外部通知
//   - sso:     OIDC discovery / token endpoint / JWKS
//
// といった「ユーザー制御の URL へ出ていく HTTP クライアント」の共通基盤として使う。
//
// 防御対象:
//   - RFC1918 private IPv4 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
//   - Link-local (169.254.0.0/16 — AWS/Azure/GCP IMDS 169.254.169.254 を含む)
//   - Loopback (127.0.0.0/8, ::1)
//   - IPv6 ULA (fc00::/7), IPv6 link-local (fe80::/10)
//   - Unspecified / multicast / wildcard
//
// DNS rebinding を防ぐため「DNS 解決結果の IP で直接接続」する
// (dialer.DialContext に入れるのは resolved IP, network=tcp の tuple)。
package httpx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// IsPrivateAddress は文字列で与えられた host (hostname or IP literal) が
// プライベート/ローカルアドレス相当かを判定する。
//
// ホスト名が渡された場合、DNS を引いて IP に解決してから判定する
// (net.LookupIP の失敗時は false=public 扱い)。
// この挙動は従来の webhook.IsPrivateAddress と互換。
func IsPrivateAddress(host string) bool {
	// 生文字ベースの早期判定
	switch host {
	case "localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]":
		return true
	}

	ip := net.ParseIP(host)
	if ip == nil {
		// ホスト名 → IP 解決
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return false
		}
		ip = ips[0]
	}
	return isPrivateIP(ip)
}

// isPrivateIP は net.IP が private / loopback / link-local / reserved のいずれかか判定する。
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// IsPrivate は RFC1918 + ULA (fc00::/7) をカバー
	if ip.IsPrivate() {
		return true
	}
	// 100.64.0.0/10 Carrier-Grade NAT (意図しない到達経路になりうる) も保守的にブロック
	_, cgNat, _ := net.ParseCIDR("100.64.0.0/10")
	if cgNat != nil && cgNat.Contains(ip) {
		return true
	}
	return false
}

// SafeTransport は SSRF 防御付きの http.Transport を返す。
//
//   - DialContext で DNS 解決し、解決先 IP が private ならブロック
//   - 解決済み IP で接続することで DNS rebinding を防止
//   - TLS は標準ライブラリのデフォルト設定を使う (http.Transport が内蔵)
//
// timeout は個別の dial 試行タイムアウトで、使い手側の http.Client.Timeout とは別。
func SafeTransport(timeout time.Duration) *http.Transport {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("ssrf: invalid address %q: %w", addr, err)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("ssrf: DNS resolution failed for %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("ssrf: no IP found for %q", host)
			}
			for _, ip := range ips {
				if isPrivateIP(ip.IP) {
					return nil, fmt.Errorf("ssrf: host %q resolves to private address %s", host, ip.IP)
				}
			}
			// Rebinding 防止: ファーストの解決 IP に直接接続
			resolved := net.JoinHostPort(ips[0].IP.String(), port)
			return dialer.DialContext(ctx, network, resolved)
		},
	}
}

// SafeClient は SafeTransport を組み込んだ http.Client を返す。
// timeout は overall deadline (クライアント全体)、dialTimeout は接続試行単位。
// dialTimeout <= 0 なら timeout を使う。
func SafeClient(timeout, dialTimeout time.Duration) *http.Client {
	if dialTimeout <= 0 {
		dialTimeout = timeout
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: SafeTransport(dialTimeout),
	}
}

// LoopbackTransport は loopback / private アドレスへの接続を「許容する」
// http.Transport を返す。SafeTransport と違い private-IP ブロックは行わない。
//
// 用途は厳密に「正規に localhost/loopback へ出ていく必要があるクライアント」
// (例: Ollama のローカル推論サーバ http://localhost:11434) に限定する。
// SSRF 防御を意図的に外しているので、ユーザー制御 URL を任意に許す外部 provider
// 向けには絶対に使わないこと — そちらは SafeTransport を使う。
//
// なお redirect 追従の禁止は Transport ではなく http.Client.CheckRedirect で
// 行う (BlockRedirects を参照)。本 Transport を使う場合も redirect は別途
// BlockRedirects で塞ぐこと。
func LoopbackTransport(timeout time.Duration) *http.Transport {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Transport{
		DialContext: dialer.DialContext,
	}
}

// BlockRedirects は http.Client.CheckRedirect に渡す関数で、HTTP リダイレクト
// 追従を一切禁止する (最初のレスポンスをそのまま返す)。
//
// SSRF 観点で重要: SafeTransport は「dial 先 IP」を検証するが、正規または侵害
// された endpoint が 302 で内部アドレスへ誘導するケースでは、追従自体が attack
// surface になる (default の Client は最大10回追従する)。外部・ローカルいずれの
// AI provider もリダイレクト追従を必要としないので一律で塞ぐ。
//
// http.ErrUseLastResponse を返すと http.Client は追従せず直近のレスポンスを
// 呼び出し側へ返す。呼び出し側は通常 StatusCode != 200 として弾く。
func BlockRedirects(req *http.Request, via []*http.Request) error {
	return http.ErrUseLastResponse
}

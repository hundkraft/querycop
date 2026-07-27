package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hundkraft/querycop/pkg/license"
)

// WIRING-1: license token / public key 解決ロジック。
// LIC-5 で querycop-cli が trial token を OS user-config dir に保存するように
// なったが、本体側 (querycop) は env QUERYGUARD_LICENSE_KEY しか読んで
// いなかったため、CLI 経由で trial を取っても本体に反映されない wiring 漏れ。
// ここで env → file → user-config dir の順に fallback して解決する。

// embeddedLicensePublicKey は同梱の Querycop license server の Ed25519 公開鍵。
// 公式リリースでは GoReleaser の ldflags で本物に差し替わる想定。
//
// 開発ビルドでは空文字。空のままだと NewValidator が失敗するので
// validateLicense は Community fallback を返す = 既存挙動と同じ。
//
//nolint:gochecknoglobals // 公開鍵のグローバル定数は Wowza-style activation の常套手段
var embeddedLicensePublicKey = ""

// resolveLicenseKey は license token を以下の優先順位で取得して返す:
//  1. QUERYGUARD_LICENSE_KEY (env)
//  2. GATEKEEPER_LICENSE_FILE が指すファイル
//  3. <os.UserConfigDir>/querycop/license.token (querycop-cli trial の default)
//  4. $HOME/.querycop/license.token (UserConfigDir が解決できない環境向け)
//
// 戻り値は前後空白を trim 済み。読み込み失敗は warn ログを出して空文字を返す。
func resolveLicenseKey() string {
	if v := strings.TrimSpace(getEnv("QUERYGUARD_LICENSE_KEY", "")); v != "" {
		return v
	}

	candidates := []string{
		strings.TrimSpace(getEnv("GATEKEEPER_LICENSE_FILE", "")),
	}
	if dir, err := os.UserConfigDir(); err == nil {
		candidates = append(candidates, filepath.Join(dir, "querycop", "license.token"))
	}
	if home := getEnv("HOME", ""); home != "" {
		candidates = append(candidates, filepath.Join(home, ".querycop", "license.token"))
	}

	for _, path := range candidates {
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				slog.Warn("license token file unreadable",
					slog.String("path", path),
					slog.String("error", err.Error()))
			}
			continue
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			continue
		}
		slog.Info("license token loaded from file", slog.String("path", path))
		return token
	}
	return ""
}

// resolveLicensePublicKey は public key を以下の優先順位で取得して返す:
//  1. QUERYGUARD_LICENSE_PUBLIC_KEY (env)
//  2. GATEKEEPER_LICENSE_PUBLIC_KEY_FILE が指すファイル
//  3. embeddedLicensePublicKey (公式リリースでは GoReleaser ldflags で差し替え)
//
// 空文字を返した場合 validateLicense は Community fallback を返す
// (既存挙動と同じ)。
func resolveLicensePublicKey() string {
	if v := strings.TrimSpace(getEnv("QUERYGUARD_LICENSE_PUBLIC_KEY", "")); v != "" {
		return v
	}
	if path := strings.TrimSpace(getEnv("GATEKEEPER_LICENSE_PUBLIC_KEY_FILE", "")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			slog.Warn("license public key file unreadable",
				slog.String("path", path),
				slog.String("error", err.Error()))
		} else if v := strings.TrimSpace(string(data)); v != "" {
			return v
		}
	}
	if embeddedLicensePublicKey != "" {
		return embeddedLicensePublicKey
	}
	return ""
}

// defaultPaidHeartbeatURL is where paid Pro licenses phone home when the
// operator has not configured GATEKEEPER_LICENSE_HEARTBEAT_URL.
const defaultPaidHeartbeatURL = "https://api.querycop.com/v1/license/heartbeat"

// heartbeatEndpoint resolves the heartbeat URL and whether to start the
// client at all.
//
// MONETIZE-1: paid Pro is a phone-home tier — revocation (refund, payment
// lapse) only reaches a running proxy through the heartbeat, so it defaults
// ON for paid (non-trial) Pro licenses. Everything else keeps the
// historical opt-in behavior: trials are already bounded by machine binding
// and a 30-day expiry, and offline/air-gapped operation is an Enterprise
// feature.
//
// GATEKEEPER_LICENSE_HEARTBEAT_URL=off (also "disabled" / "none") forces
// the heartbeat off. This escape hatch is load-bearing: without it a paid
// Pro deployment in a restricted network would exhaust the offline grace
// (default 7 days) and silently downgrade to Community.
func heartbeatEndpoint(envURL string, status license.Status) (string, bool) {
	envURL = strings.TrimSpace(envURL)
	switch strings.ToLower(envURL) {
	case "off", "disabled", "none":
		slog.Info("license heartbeat explicitly disabled via GATEKEEPER_LICENSE_HEARTBEAT_URL")
		return "", false
	case "":
		if status.Tier == license.TierPro && !status.IsTrial {
			slog.Info("license heartbeat defaulting on for paid Pro license",
				slog.String("url", defaultPaidHeartbeatURL),
				slog.String("disable_with", "GATEKEEPER_LICENSE_HEARTBEAT_URL=off"))
			return defaultPaidHeartbeatURL, true
		}
		return "", false
	default:
		return envURL, true
	}
}

// startHeartbeat は license heartbeat client を起動して deps に登録する。
//
// LIC-3.5: LIC-3 (PR #60) で実装した HeartbeatClient を本体側 main から
// 実際に起動する wiring。これが入って初めて revoke / online activation が
// 実運用に効く。
//
// URL の解決は heartbeatEndpoint 参照（MONETIZE-1: paid Pro は default-on、
// それ以外は未設定 = OFF の既存挙動互換、"off" センチネルで明示無効化）。
//
// ENTITLEMENTS-5-1: downgrade コールバックは licenseProvider.Set 経由で
// Community fallback に差し替える。/license endpoint と Layer 2 gate は
// 共に licenseProvider.Current() を読むため、1 回の Set でダッシュボードと
// 全ての runtime gate が atomic に切り替わる。
// ENTITLEMENTS-5-1: dropped the api.Handler parameter — pre-5-1 the
// downgrade callback dual-wrote (provider.Set + apiHandler.SetLicenseStatus)
// and so needed a Handler reference. Now licenseProvider alone is the
// SSOT for /license + every Layer 2 gate, so the parameter became dead
// weight at the callsite.
func startHeartbeat(cfg *runtimeConfig, status license.Status, deps *dependencies) {
	url, on := heartbeatEndpoint(getEnv("GATEKEEPER_LICENSE_HEARTBEAT_URL", ""), status)
	if !on {
		return
	}

	hbCfg := license.HeartbeatConfig{
		URL:          url,
		Interval:     parseDurationEnv("GATEKEEPER_LICENSE_HEARTBEAT_INTERVAL", license.DefaultHeartbeatInterval),
		Timeout:      parseDurationEnv("GATEKEEPER_LICENSE_HEARTBEAT_TIMEOUT", license.DefaultHeartbeatTimeout),
		OfflineGrace: parseDurationEnv("GATEKEEPER_LICENSE_OFFLINE_GRACE", license.DefaultOfflineGrace),
		Version:      version,
		// LOW-AUTH: heartbeat 応答署名の検証鍵。license token を検証する鍵と
		// 同一 (license server は token と heartbeat 応答を同じ SSOT 鍵ペアで
		// 署名する)。空 / decode 不能なら応答は信頼されず offline-grace のみで
		// 動く (fail-safe)。
		LicensePublicKeyBase64: cfg.LicensePublicKey,
	}

	downgrade := func(reason string) {
		// downgrade は heartbeat goroutine から呼ばれる。
		// ENTITLEMENTS-5-1: licenseProvider が SSOT。1 回の Set で
		// /license endpoint と全ての Layer 2 gate (E4-B/C/D) が atomic に
		// Community 扱いに切り替わる。pre-5-1 は apiHandler.SetLicenseStatus
		// との dual-write だったが、両者を Provider 直読みに統一して解消した。
		fallback := license.Status{
			Valid:           true,
			Tier:            license.TierCommunity,
			EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
			Error:           reason,
		}
		if deps.licenseProvider != nil {
			deps.licenseProvider.Set(fallback)
		}
		slog.Warn("license downgraded to Community at runtime",
			slog.String("reason", reason),
			slog.String("note", "Pro features will stop being advertised by /license; existing connections continue but Pro-gated build paths fall back to Community"))
	}

	hc := license.NewHeartbeatClient(status, hbCfg, downgrade)
	hc.Start()
	deps.heartbeat = hc

	slog.Info("license heartbeat wired",
		slog.String("url", hbCfg.URL),
		slog.Duration("interval", hbCfg.Interval),
		slog.Duration("timeout", hbCfg.Timeout),
		slog.Duration("offline_grace", hbCfg.OfflineGrace))
}

// parseDurationEnv は環境変数から time.Duration を読む。
// 不正値 / 未設定なら fallback を返す。
func parseDurationEnv(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(getEnv(key, ""))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		slog.Warn("invalid duration env var, using default",
			slog.String("key", key),
			slog.String("value", v),
			slog.Duration("default", fallback))
		return fallback
	}
	return d
}

//go:build !pro

package main

// OSS-SPLIT S1 PR2: bootstrap_pro.go の community 版 stub。
// pkg/sso / cluster の Redis 実装 / audit の FileLogger はバイナリに
// 含まれない。シグネチャは pro 側と一致させること。

import (
	"log/slog"
	"os"

	"github.com/hundkraft/querycop/pkg/api"
	"github.com/hundkraft/querycop/pkg/audit"
	"github.com/hundkraft/querycop/pkg/cluster"
	"github.com/hundkraft/querycop/pkg/license"
)

// buildOIDCOptions は community ビルドでは何も配線しない。
// Handler の OIDC は常に無効 (OIDCConfigured() == false) になり、
// /auth/oidc/available は {"available":false} を返す。
func buildOIDCOptions(cfg *runtimeConfig, lic license.Status) []api.HandlerOption {
	if cfg.OIDCIssuer != "" {
		slog.Warn("GATEKEEPER_OIDC_ISSUER ignored: OIDC SSO is not included in the Community build. " +
			"Existing dashboard / API key auth paths continue to work. " +
			"See https://querycop.com/pricing")
	}
	return nil
}

// newRedisStateStore は community ビルドでは起動を拒否する。
// 通常は直前の FeatureRedisHA license gate (bootstrap.go) で exit 済み
// だが、Enterprise license + community ビルドという組み合わせでも静かに
// in-memory へ落とすと multi-node deployment で split-brain になるため、
// loud failure を維持する。
func newRedisStateStore(cfg *runtimeConfig) cluster.StateStore {
	slog.Error("GATEKEEPER_CLUSTER_MODE=redis is not available in this build: " +
		"Redis HA clustering requires the official Pro/Enterprise binary. " +
		"Use the in-memory cluster (default, single-node) or install the official release. " +
		"See https://querycop.com/pricing")
	os.Exit(1)
	return nil
}

// buildPersistentAuditLogger は community ビルドでは in-memory logger の
// まま返す (persistent audit は Pro 機能 — docs/entitlements.md §3.1)。
// 監査証跡が黙って消える事故を避けるため、起動時に warn を出す。
func buildPersistentAuditLogger(cfg *runtimeConfig, deps *dependencies, lp license.Provider, memLogger *audit.MemoryLogger) audit.Logger {
	slog.Warn("GATEKEEPER_AUDIT_FILE ignored: persistent audit logging is not included in the Community build. "+
		"In-memory audit (last 10000 entries) remains active. See https://querycop.com/pricing",
		slog.String("file", cfg.AuditFile))
	return memLogger
}

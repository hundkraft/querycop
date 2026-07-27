package cluster

import (
	"context"
	"time"
)

// StateStore は分散状態共有のインターフェース。
// 将来的にRedis等のバックエンドに差し替え可能。
type StateStore interface {
	// PendingRequest操作
	SetPending(ctx context.Context, id string, data []byte, ttl time.Duration) error
	GetPending(ctx context.Context, id string) ([]byte, error)
	DeletePending(ctx context.Context, id string) error
	ListPending(ctx context.Context) (map[string][]byte, error)

	// Break-Glass状態
	SetBreakGlass(ctx context.Context, data []byte, ttl time.Duration) error
	GetBreakGlass(ctx context.Context) ([]byte, bool, error)
	DeleteBreakGlass(ctx context.Context) error

	// 分散ロック（承認の二重処理防止）
	AcquireLock(ctx context.Context, key string, ttl time.Duration) (bool, error)
	ReleaseLock(ctx context.Context, key string) error

	// Completion signaling（cross-node approval resolution）
	Publish(ctx context.Context, channel string, message string) error
	Subscribe(ctx context.Context, channel string) (<-chan string, func(), error)

	// ヘルスチェック
	Ping(ctx context.Context) error
	Close() error
}

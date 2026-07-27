package proxy

import (
	"context"
	"time"

	"github.com/hundkraft/querycop/pkg/cluster"
)

// persistenceStore は分散状態ストア (Redis 等) への依存をまとめる sub-component。
//
// 背景:
//   - ApprovalInterceptor は stateStore を 10 箇所以上で直接触っていた
//   - Subscribe/SetPending/DeletePending/Publish/Lock/Unlock/GetPending といった
//     いずれも「分散ストアへの読み書き」という責務でくくれる
//   - persistenceStore にまとめることで、local-only モード (stateStore=nil) の
//     nil ガードを 1 箇所に集約できる
//
// 本 component は ApprovalInterceptor の既存 stateStore フィールドを参照する軽量 facade。
// 既存の public メソッド (Approve, Reject) の挙動は変わらない。
type persistenceStore struct {
	store         cluster.StateStore // nil なら local-only モード
	channelPrefix string             // R-10: resolve channel prefix (空なら "querycop")
}

// newPersistenceStore は ApprovalInterceptor の構築時に呼ばれる。
// store が nil でも安全に動作する (すべてのメソッドが nil チェック済み)。
// channelPrefix が空の場合は "querycop" が使われる (R-10)。
// 既存デプロイとの互換性のため "queryguard" 等に上書き可能。
func newPersistenceStore(store cluster.StateStore, channelPrefix string) *persistenceStore {
	return &persistenceStore{store: store, channelPrefix: channelPrefix}
}

// Enabled は分散ストアが設定されているかを返す。
func (p *persistenceStore) Enabled() bool {
	return p.store != nil
}

// ResolveChannel は cross-node approval resolution 用の Pub/Sub channel 名を返す。
// R-10: 既定 prefix は "querycop"。旧互換のため "queryguard" 等に上書き可能
// (NewApprovalInterceptor の WithClusterChannelPrefix option 経由)。
func (p *persistenceStore) ResolveChannel(id string) string {
	prefix := p.channelPrefix
	if prefix == "" {
		prefix = "querycop"
	}
	return prefix + ":resolve:" + id
}

// Subscribe は resolveChannel を購読する。store 未設定時は nil チャンネル + nil cancel を返す。
func (p *persistenceStore) Subscribe(ctx context.Context, id string) (<-chan string, func(), error) {
	if p.store == nil {
		return nil, nil, nil
	}
	return p.store.Subscribe(ctx, p.ResolveChannel(id))
}

// SetPending は pending request を分散ストアに書き込む。store 未設定時は no-op (nil エラー)。
func (p *persistenceStore) SetPending(ctx context.Context, id string, data []byte, ttl time.Duration) error {
	if p.store == nil {
		return nil
	}
	return p.store.SetPending(ctx, id, data, ttl)
}

// DeletePending は pending request を分散ストアから削除する。
func (p *persistenceStore) DeletePending(ctx context.Context, id string) error {
	if p.store == nil {
		return nil
	}
	return p.store.DeletePending(ctx, id)
}

// GetPending は分散ストアから pending request を取得する。store 未設定時は ("", nil)。
func (p *persistenceStore) GetPending(ctx context.Context, id string) ([]byte, error) {
	if p.store == nil {
		return nil, nil
	}
	return p.store.GetPending(ctx, id)
}

// Publish は resolveChannel にメッセージを送信する。
func (p *persistenceStore) Publish(ctx context.Context, id, msg string) error {
	if p.store == nil {
		return nil
	}
	return p.store.Publish(ctx, p.ResolveChannel(id), msg)
}

// AcquireLock は分散ロックを取得する。store 未設定時は常に true (local-only)。
func (p *persistenceStore) AcquireLock(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if p.store == nil {
		return true, nil
	}
	return p.store.AcquireLock(ctx, "resolve-"+key, ttl)
}

// ReleaseLock は分散ロックを解放する。
func (p *persistenceStore) ReleaseLock(ctx context.Context, key string) error {
	if p.store == nil {
		return nil
	}
	return p.store.ReleaseLock(ctx, "resolve-"+key)
}

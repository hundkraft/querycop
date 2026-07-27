//go:build !pro

package audit

// Query は最初の logger（cmd/querycop/bootstrap.go の慣例では MemoryLogger）
// に委譲する。
//
// OSS-SPLIT S1: FileLogger 優先ロジック (multi_pro.go) は community ビルド
// には存在しない FileLogger 型へ assert するため pro 限定。community には
// 永続 logger を chain に入れる構成経路自体が無いので、この実装は pro 版の
// 「使える FileLogger がない」分岐と同一挙動になる。
func (m *MultiLogger) Query(filter Filter) ([]Entry, error) {
	if len(m.loggers) > 0 {
		return m.loggers[0].Query(filter)
	}
	return nil, nil
}

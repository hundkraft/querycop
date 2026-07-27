package proxy

// sessionManager は session recording への依存をまとめる sub-component。
//
// 背景:
//   - ApprovalInterceptor は sessionRecorder を複数箇所で直接触り、
//     毎回 `if a.sessionRecorder != nil && sessionID != ""` のガードを書いていた
//   - sessionManager にまとめることで、nil チェックを 1 箇所に集約できる
//
// 本 component は ApprovalInterceptor の既存 sessionRecorder フィールドを参照する軽量 facade。
//
// OSS-SPLIT PR4a: recorder のフィールド型を proxy 内 seam interface (SessionSink)
// に変更し、dir 引数の型も proxy 内の sessionDirection に変更した。session
// package は import しない。bootstrap 側 adapter が sessionDirection →
// session.Direction に変換する。
type sessionManager struct {
	recorder SessionSink // nil ならセッション記録無効
}

// newSessionManager は ApprovalInterceptor の構築時に呼ばれる。
func newSessionManager(r SessionSink) *sessionManager {
	return &sessionManager{recorder: r}
}

// Enabled はセッション記録が有効か返す。
func (s *sessionManager) Enabled() bool {
	return s.recorder != nil
}

// Start はセッション記録を開始し、sessionID を返す。無効時は空文字列。
func (s *sessionManager) Start(dbUser, database, clientAddr string) string {
	if s.recorder == nil {
		return ""
	}
	return s.recorder.StartSession(dbUser, database, clientAddr)
}

// End はセッション記録を終了する。sessionID が空または recorder が nil なら no-op。
func (s *sessionManager) End(sessionID string) {
	if s.recorder == nil || sessionID == "" {
		return
	}
	s.recorder.EndSession(sessionID)
}

// Record はセッションにイベントを追加する。sessionID が空または recorder が nil なら no-op。
func (s *sessionManager) Record(sessionID string, dir SessionDirection, data []byte, eventType string) {
	if s.recorder == nil || sessionID == "" {
		return
	}
	s.recorder.Record(sessionID, dir, data, eventType)
}

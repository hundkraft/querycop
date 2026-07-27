package proxy

import "reflect"

// OSS-SPLIT S1 PR4a: proxy hotpath decoupling seam.
//
// このファイルは proxy パッケージが notify / webhook / masking / breakglass /
// session / metrics の 6 パッケージを import しないようにするための「契約」を
// proxy 内に定義する。accept interfaces, return structs の原則に従い、proxy が
// hotpath で実際に必要とするメソッドだけを写した最小 interface と、proxy が
// 組み立て・読み取りする値型を proxy 側の型として持つ。
//
// なぜ proxy 側に定義するか:
//   - 6 パッケージは PR4b で //go:build pro になる。proxy 本体 (タグなし) が
//     それらを import していると community ビルドに pro シンボルが漏れる。
//   - proxy が「自分が必要とするもの」だけを interface で表現しておけば、既存の
//     具象型 (metrics.Collector / breakglass.Manager など) は構造的に満たすか、
//     bootstrap 側の薄い adapter で満たせる。フィールドを nil 許容 interface に
//     することで、既存の `if x != nil` nil チェックがそのまま no-op 経路になる
//     (community で値を入れなければ nil → 現行と同じ skip)。
//
// PR4a ではタグを一切付けず、pro/community 分岐も作らない。挙動は bit-for-bit
// 不変。adapter は PR4b で pro 側に置くが、PR4a では「タグなしで両ビルドが
// コンパイルできる薄い具象 wrapper」として bootstrap に置き、まだ分岐させない。

// export 方針 (重要):
//   seam interface (MetricsSink 等) と、そのメソッド引数/戻り値に出てくる値型
//   (Notification / WebhookPayload / MaskKind / SessionDirection) は **すべて
//   export** する。理由:
//   - adapter は bootstrap (cmd/querycop, 別パッケージ) に置くため、シグネチャが
//     これらの型を名前で書ける必要がある。
//   - WithMetrics 等の exported option setter がこれらを引数に取る。exported 関数が
//     unexported interface を引数に取ると godoc で契約が見えず、外部 embedder が
//     自前実装を変数に束ねられない。public API (公開 snapshot に出る) なので、
//     契約は first-class かつ実装可能にしておく。
//   この option API は **proxy が 6 パッケージを import しなくなった代償の意図的な
//   破壊** であり、旧 WithMaskingEngine(*masking.Engine) 等の具象シグネチャは復元
//   できない。後方互換に最も近い形として「embedder が実装できる exported interface」
//   を提供する (interceptor.go の WithXxx doc 参照)。

// nilish reports whether v is an untyped nil OR a non-nil interface wrapping a
// nil pointer/map/slice/chan/func. The exported With* option setters and New()
// run incoming seam values through this so a caller passing a typed-nil
// concrete (`var m *metrics.Collector; WithMetrics(m)`) stores a genuinely nil
// field rather than a non-nil interface that slips past the hotpath's
// `if x != nil` guards and panics on call-through. Runs once per option at
// proxy construction, never on the per-request path, so reflection is fine.
func nilish(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func:
		return rv.IsNil()
	default:
		return false
	}
}

// MetricsSink は proxy hotpath が触るメトリクス操作の最小契約。
//
// 元の実装は *metrics.Collector のフィールド (ConnectionsActive 等) に直接
// .Inc()/.Dec() していた。proxy が metrics package を import しないよう、その
// 操作を verb-prefixed メソッドとして抜き出す。*metrics.Collector 側に同名の
// 薄い wrapper メソッドを生やしてあるので (metrics/collector_seam.go)、
// bootstrap / e2e は *metrics.Collector をそのまま渡せる (adapter 不要)。
//
// メソッド名はフィールド名 (QueriesTotal 等) と衝突しないよう Inc/Dec を前置する。
type MetricsSink interface {
	IncConnectionsActive()
	DecConnectionsActive()
	IncConnectionsTotal(labels map[string]string)
	IncPendingRequests()
	DecPendingRequests()
	IncQueriesTotal(labels map[string]string)
	IncPolicyDecisions(labels map[string]string)
}

// BreakGlassController は proxy hotpath が触る Break-Glass 操作の最小契約。
//
// 元の実装は *breakglass.Manager の IsActiveForScope / IncrementQueryCount /
// GetSession を呼び、GetSession の戻り値からは Scopes ([]string) だけを読んで
// いた。具象戻り値 (breakglass.Session) を proxy に持ち込まないよう、scope の
// 読み取りを GetSessionScopes() []string に集約する。*breakglass.Manager 側に
// その薄い wrapper を生やしてあるので (breakglass/manager_seam.go)、bootstrap /
// e2e は *breakglass.Manager をそのまま渡せる (adapter 不要)。
type BreakGlassController interface {
	IsActiveForScope(scopeKeys ...string) bool
	IncrementQueryCount()
	// GetSessionScopes はアクティブな session の Scopes を返す。session が無い
	// 場合は nil。元コードの `sess := GetSession(); if sess != nil { activeScopes
	// = sess.Scopes }` と同じく、nil session は nil scopes として扱われる。
	GetSessionScopes() []string
}

// MaskingDecider は proxy hotpath が触る masking 操作の最小契約。
//
// 元の実装は *masking.Engine の ShouldMask(table, column, role) と package-level
// の masking.MaskValue(value, MaskType) を呼んでいた。proxy が masking package を
// import しないよう、両者を 1 つの interface に集約し、戻り値/引数の masking.MaskType
// を proxy 内の maskKind (下記) に置き換える。*masking.Engine は ShouldMask の
// シグネチャ (table 引数あり・戻り値 masking.MaskType) も MaskValue (package func)
// も直接は満たさないため、bootstrap 側に adapter を置く (maskingEngineAdapter)。
type MaskingDecider interface {
	// ShouldMask は指定列・ロールに対する masking 種別を返す。proxy のワイヤ層は
	// カラム名だけを持ち、そのカラムが属する実テーブル名を確定できない
	// (RowDescription に TableOID はあるが name はない)。このため adapter は
	// Engine.ShouldMaskColumn を呼び、テーブル指定ルールでもカラム名一致で
	// fail-safe にマスクする (H1 修正: 旧実装は Engine.ShouldMask("", column, role)
	// を呼び、テーブル指定ルールが必ずスキップされて PII が平文流出していた)。
	// over-mask (他テーブルの同名カラムもマスク) は許容する設計判断。
	ShouldMask(column, role string) MaskKind
	// MaskValue は値に masking を適用する。元の package-level masking.MaskValue
	// に対応。
	MaskValue(value string, kind MaskKind) string
}

// MaskKind は masking 種別を表す proxy の値型。値 (文字列) は masking.MaskType
// と一致させてある ("none"/"full"/"partial"/"hash") ので、adapter での変換は
// 単純な型キャストで済む。export 理由は冒頭「値型の export 方針」参照。
//
// 注意: connectionInterceptor.maskTypes は make([]MaskKind, n) で確保される。
// Go の zero value は "" であり maskNone ("none") とは異なる。元コードと同じく
// license gate が閉じている / engine が nil のときは明示的に maskNone を詰める
// 必要がある (interceptor.go OnServerToClient 参照)。
type MaskKind string

const (
	maskNone    MaskKind = "none"    // masking.MaskNone と同値
	maskFull    MaskKind = "full"    // masking.MaskFull と同値
	maskPartial MaskKind = "partial" // masking.MaskPartial と同値
	maskHash    MaskKind = "hash"    // masking.MaskHash と同値
)

// SessionDirection はセッション記録のデータ方向を表す proxy の値型。
// 値は session.Direction と一致させてある ("C->S"/"S->C")。sessionManager /
// SessionSink を通じて bootstrap adapter が session.Direction に変換する。
// export 理由は冒頭「値型の export 方針」参照。
type SessionDirection string

const (
	dirSessionClientToServer SessionDirection = "C->S" // session.ClientToServer と同値
	dirSessionServerToClient SessionDirection = "S->C" // session.ServerToClient と同値
)

// SessionSink は proxy hotpath が触るセッション記録操作の最小契約。
//
// 元の実装は *session.Recorder の StartSession / Record / EndSession を呼んで
// いた。Record の dir 引数 (session.Direction) を proxy 内の SessionDirection に
// 置き換える。*session.Recorder は Record のシグネチャ (session.Direction 引数)
// が一致しないため、bootstrap 側に adapter を置く (sessionRecorderAdapter)。
type SessionSink interface {
	StartSession(dbUser, database, clientAddr string) string
	Record(sessionID string, dir SessionDirection, data []byte, eventType string)
	EndSession(sessionID string)
}

// Notification は承認待ち通知の内容を表す proxy の値型。
// 元の notify.Notification と同じフィールドを持つ。bootstrap adapter
// (notifierAdapter) が proxy.Notification → notify.Notification に変換して
// 実体に渡す。export 理由は冒頭「値型の export 方針」参照。
type Notification struct {
	RequestID  string
	Query      string
	DBUser     string
	RiskScore  int
	RiskReason string
	ApproveURL string
	RejectURL  string
}

// Notifier は proxy hotpath が触る通知操作の最小契約。
// 元の notify.Notifier (Notify(notify.Notification) error) に対応。引数型を
// proxy.Notification にしてあるため、bootstrap 側に adapter を置く。
type Notifier interface {
	Notify(n Notification) error
}

// WebhookPayload は webhook へ送るペイロードを表す proxy の値型。
// 元の webhook.Payload のうち proxy が組み立てるフィールドのみを持つ
// (Timestamp / Source は実体側で補完される)。bootstrap adapter
// (webhookDispatcherAdapter) が proxy.WebhookPayload → webhook.Payload に
// 変換して実体に渡す。export 理由は冒頭「値型の export 方針」参照。
type WebhookPayload struct {
	Event      string
	Severity   string
	Query      string
	DBUser     string
	Database   string
	RiskScore  int
	RiskReason string
	RequestID  string
}

// WebhookSink は proxy hotpath が触る webhook 操作の最小契約。
// 元の *webhook.Dispatcher.Dispatch(webhook.Payload) に対応 (戻り値なし)。
// 引数型を proxy.WebhookPayload にしてあるため、bootstrap 側に adapter を置く。
type WebhookSink interface {
	Dispatch(p WebhookPayload)
}

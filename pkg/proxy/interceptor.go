package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hundkraft/querycop/pkg/ai"
	"github.com/hundkraft/querycop/pkg/audit"
	"github.com/hundkraft/querycop/pkg/auth"
	"github.com/hundkraft/querycop/pkg/cluster"
	"github.com/hundkraft/querycop/pkg/guard"
	"github.com/hundkraft/querycop/pkg/license"
	"github.com/hundkraft/querycop/pkg/sqlparse"
)

// sanitize はバイトデータを可読な文字列に変換する。
// 非ASCII文字はドットに置き換える。
func sanitize(data []byte) string {
	buf := make([]byte, len(data))
	for i, b := range data {
		if b >= 0x20 && b < 0x7f {
			buf[i] = b
		} else {
			buf[i] = '.'
		}
	}
	return string(buf)
}

// LogInterceptor は通過するデータを標準出力にログ出力するだけの実装。
type LogInterceptor struct{}

func (l *LogInterceptor) OnClientToServer(data []byte) ([]byte, error) {
	slog.Debug("client to server", slog.Int("bytes", len(data)), slog.String("data", sanitize(data)))
	return data, nil
}

func (l *LogInterceptor) OnServerToClient(data []byte) ([]byte, error) {
	slog.Debug("server to client", slog.Int("bytes", len(data)), slog.String("data", sanitize(data)))
	return data, nil
}

// PendingRequest の状態遷移定数。
// pending -> approved/rejected/timeout のいずれか1回のみ遷移可能。
const (
	reqStatePending  int32 = 0
	reqStateApproved int32 = 1
	reqStateRejected int32 = 2
	reqStateTimeout  int32 = 3
)

// DecisionExplanation は判定結果の構造化表現。
// explain API, simulate API, audit record で共通使用する。
type DecisionExplanation struct {
	Action           string   `json:"action"`            // "SELECT", "INSERT", "UPDATE", "DELETE", "DDL"
	Decision         string   `json:"decision"`          // "allow", "deny", "require_human", "auto_approved"
	RiskScore        int      `json:"risk_score"`        // 0-100 (AI disabled なら -1)
	RiskReason       string   `json:"risk_reason"`       // AI reason text
	MatchedPolicies  []string `json:"matched_policies"`  // 該当したポリシー名/ルール
	RequiresApproval bool     `json:"requires_approval"` // 人手承認が必要か
	DBUser           string   `json:"db_user"`
	Database         string   `json:"database,omitempty"`
}

// PendingRequest は承認待ちのリクエストを表す。
type PendingRequest struct {
	ID          string               `json:"id"`
	Query       string               `json:"query"`
	ClientAddr  string               `json:"client_addr"`
	DBUser      string               `json:"db_user"` // 接続ユー��ー名
	CreatedAt   time.Time            `json:"created_at"`
	RiskScore   int                  `json:"risk_score"`            // AI��スクスコア (0-100)
	RiskReason  string               `json:"risk_reason"`           // AIリスク理由
	Explanation *DecisionExplanation `json:"explanation,omitempty"` // 判定理由
	resultCh    chan bool            // unexported: JSON marshalで無視��れる
	state       atomic.Int32         // CAS遷移用: pending -> approved/rejected/timeout
}

// ConnectionContext はコネクション固有の情報を保持する。
type ConnectionContext struct {
	DBUser     string
	Database   string
	ClientAddr string
	// DBType は接続の DB プロトコル ("postgresql" / "mysql")。空文字は
	// PostgreSQL 扱い。S→C の masking/RowDescription 判定は PG wire 形式専用
	// (data[0] が 'T'/'D'/'C'/'Z'/'I') なので、MySQL 接続ではこれを見てスキップ
	// する (MySQL data masking は未対応: docs/known-limitations.md)。
	DBType string
}

// EventCallback はイベント発生時に呼ばれるコールバック関数。
// 循環参照を避けるためにインターフェースではなく関数型を使用する。
type EventCallback func(eventType string, data interface{})

// DefaultPendingMax は pending map の既定上限。
// unbounded なまま放置すると、認証前段の攻撃者が大量の破壊的クエリを投げて
// map を膨張させ OOM を誘発できる（DoS）。10,000 は実運用では事実上無制限だが、
// 悪意ある flood は reject される。
const DefaultPendingMax = 10000

// resolvedEntry は解決済みリクエストの短命キャッシュ。Approve/Reject 後に pending map から
// 削除された id が直後に再度 Approve/Reject されたときに "pending request not found" ではなく
// "already resolved" を返すため。race condition 対策。
type resolvedEntry struct {
	state    int32     // reqStateApproved / reqStateRejected / reqStateTimeout
	resolved time.Time // 解決時刻 (TTL 計算用)
}

// resolvedRetention は resolvedIDs エントリを保持する時間。
// これより古いエントリは reap される。
const resolvedRetention = 30 * time.Second

// resolvedMax は resolvedIDs の上限エントリ数。超過時は最古のエントリを落とす。
const resolvedMax = 10000

// ApprovalInterceptor は破壊的クエリ（UPDATE/DELETE）を検知し、
// API経由での非同期承認を待つインターセプタ。
//
// 内部は責務別に sub-component に分解されており、本構造体は dispatcher として機能する:
//   - decisionEvaluator  — policy + AI 判定 (decision.go)
//   - persistenceStore   — 分散状態ストア (persistence.go)
//   - notificationRouter — notify + webhook (notification.go)
//   - sessionManager     — セッション記録 (session.go)
//
// Approve / Reject / Simulate は後方互換のためシグネチャ不変。
// ⚠️ OSS-SPLIT PR4a: WithNotifier / WithMetrics / WithBreakGlass /
// WithWebhookDispatcher / WithMaskingEngine / WithSessionRecorder の **引数型は
// 意図的に変更** された (具象 *masking.Engine 等 → proxy 所有の exported seam
// interface)。proxy が 6 Pro パッケージを import しなくなった代償で、旧シグネチャは
// 復元不可能。embedder は seam interface (MaskingDecider 等、seam.go) を実装して
// 渡す。全 With* は typed-nil を nilish で正規化するので nil 種別を意識しなくてよい。
// sub-component は NewApprovalInterceptor で構築し、既存のフラットフィールドを参照する軽量 facade として動作する。
type ApprovalInterceptor struct {
	mu                sync.RWMutex
	pending           map[string]*PendingRequest
	resolvedIDs       map[string]resolvedEntry // R-03: 直近 resolve 済みの id を短時間保持 (同一 mu で保護)
	timeout           time.Duration
	pendingMax        int                  // S-08: 0 なら DefaultPendingMax を使う
	analyzer          ai.Analyzer          // nilの場合はAI判定をスキップ
	policy            *auth.PolicyEngine   // nilの場合はポリシー無効
	auditLog          audit.Logger         // nilなら監査ログ無効
	notifier          Notifier             // nilなら通知無効 (OSS-SPLIT PR4a: seam interface)
	metrics           MetricsSink          // nilならメトリクス無効 (OSS-SPLIT PR4a: seam interface)
	eventCallback     EventCallback        // nilならイベント通知無効
	dataGuardConfig   *guard.Config        // nilならデータガード無効
	breakGlass        BreakGlassController // nilならBreak-Glass無効 (OSS-SPLIT PR4a: seam interface)
	webhookDispatcher WebhookSink          // nilならWebhook無効 (OSS-SPLIT PR4a: seam interface)
	externalURL       string               // 通知URL用ベースURL（空なら "http://localhost:8080"）
	sessionRecorder   SessionSink          // nilならセッション記録無効 (OSS-SPLIT PR4a: seam interface)
	stateStore        cluster.StateStore   // nilならlocal-only（distributed state 無効）
	maskingEngine     MaskingDecider       // nilならproxy-layer masking無効 (OSS-SPLIT PR4a: seam interface)

	// ENTITLEMENTS-4-B: live license provider for proxy hot-path gates.
	// nil → no gating (legacy / tests). When non-nil, handleBreakGlass
	// and masking decisions consult the provider per-call so heartbeat
	// downgrades stop further bypass / masking on in-flight connections,
	// not just at the API boundary.
	licenseProvider license.Provider

	// Lifecycle / shutdown 管理 (R-03 + R-04).
	// baseCtx は interceptor の lifecycle を表す parent context (Shutdown で cancel される)。
	// 各 state store 呼び出しはこの context から stateOpTimeout を派生させる。
	// notifyWG は fire-and-forget notifier goroutine を追跡し、Stop() で drain する。
	baseCtx        context.Context
	baseCancel     context.CancelFunc
	stateOpTimeout time.Duration // 各 state store 呼び出しの timeout (default 5s)
	notifyWG       sync.WaitGroup
	notifyTimeout  time.Duration // 1 つの notifier 呼び出しが待てる最大時間 (default 10s)

	// Sub-components (責務別に分離した内部コンポーネント).
	// NewApprovalInterceptor で構築され、既存フラットフィールドを参照する。
	// 直接のフィールドアクセスと並行して使用可能な過渡期の設計。
	decision     *decisionEvaluator
	persistence  *persistenceStore
	notification *notificationRouter
	sessions     *sessionManager

	// R-10: clusterChannelPrefix は resolve channel 名の prefix。
	// 空ならデフォルト "querycop"。旧互換のため "queryguard" に上書き可能。
	// NewApprovalInterceptor で persistenceStore へ伝播される。
	clusterChannelPrefix string
}

// InterceptorOption はApprovalInterceptorのオプション設定関数。
type InterceptorOption func(*ApprovalInterceptor)

// WithAnalyzer はAIアナライザーを設定する。
func WithAnalyzer(a ai.Analyzer) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.analyzer = a
	}
}

// WithPolicy はポリシーエンジンを設定する。
func WithPolicy(p *auth.PolicyEngine) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.policy = p
	}
}

// WithAuditLog は監査ロガーを設定する。
func WithAuditLog(l audit.Logger) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.auditLog = l
	}
}

// WithNotifier は通知プロバイダーを設定する。
//
// OSS-SPLIT PR4a: 引数型を proxy 内 seam interface (Notifier) に変更。
// 既存の notify.Notifier は引数型 (notify.Notification) が proxy.Notification と
// 異なるため直接は満たさない。bootstrap 側 adapter (notifierAdapter) 経由で渡す。
// nil (untyped nil・typed-nil どちらも nilish で正規化) を渡すと通知無効。
func WithNotifier(n Notifier) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if nilish(n) {
			ai.notifier = nil
			return
		}
		ai.notifier = n
	}
}

// WithMetrics はメトリクスコレクターを設定する。
//
// OSS-SPLIT PR4a: 引数型を proxy 内 seam interface (MetricsSink) に変更。
// *metrics.Collector は同名 wrapper メソッド (metrics/collector_seam.go) を
// 持つため、bootstrap / e2e は *metrics.Collector をそのまま渡せる。
// typed-nil (`var m *metrics.Collector; WithMetrics(m)`) は nilish で正規化し、
// hotpath の `if metrics != nil` 経路を維持する。
func WithMetrics(m MetricsSink) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if nilish(m) {
			ai.metrics = nil
			return
		}
		ai.metrics = m
	}
}

// WithEventCallback はイベントコールバックを設定する。
func WithEventCallback(cb EventCallback) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.eventCallback = cb
	}
}

// WithDataGuard はデータガード設定を有効にする。
func WithDataGuard(config guard.Config) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.dataGuardConfig = &config
	}
}

// WithBreakGlass はBreak-Glassマネージャーを設定する。
//
// OSS-SPLIT PR4a: 引数型を proxy 内 seam interface (BreakGlassController) に変更。
// *breakglass.Manager は IsActiveForScope / IncrementQueryCount に加え
// GetSessionScopes (breakglass/manager_seam.go) を持つため直接満たす。
// typed-nil (`var m *breakglass.Manager; WithBreakGlass(m)`) は nilish で正規化
// するので、呼び出し側 (embedder 含む) は nil 種別を意識しなくてよい。
func WithBreakGlass(m BreakGlassController) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if nilish(m) {
			ai.breakGlass = nil
			return
		}
		ai.breakGlass = m
	}
}

// WithWebhookDispatcher はWebhookディスパッチャーを設定する。
//
// OSS-SPLIT PR4a: 引数型を proxy 内 seam interface (WebhookSink) に変更。
// *webhook.Dispatcher は引数型 (webhook.Payload) が proxy.webhookPayload と
// 異なるため直接は満たさない。bootstrap 側 adapter (webhookDispatcherAdapter)
// 経由で渡す。nil (typed-nil 含む、nilish で正規化) を渡すと webhook 無効。
func WithWebhookDispatcher(d WebhookSink) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if nilish(d) {
			ai.webhookDispatcher = nil
			return
		}
		ai.webhookDispatcher = d
	}
}

// WithExternalURL は通知に含まれる承認/拒否URLのベースURLを設定する。
// 設定しない場合はデフォルトの "http://localhost:8080" が使われる。
func WithExternalURL(url string) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.externalURL = url
	}
}

// WithMaskingEngine はproxy-layer maskingエンジンを設定する。
//
// OSS-SPLIT PR4a: 引数型を proxy 内 seam interface (MaskingDecider) に変更。
// *masking.Engine は ShouldMask のシグネチャ (table 引数あり・戻り値
// masking.MaskType) も MaskValue (package func) も直接は満たさないため、
// bootstrap 側 adapter (maskingEngineAdapter) 経由で渡す。nil (typed-nil 含む、
// nilish で正規化) を渡すと proxy-layer masking 無効。
func WithMaskingEngine(e MaskingDecider) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if nilish(e) {
			ai.maskingEngine = nil
			return
		}
		ai.maskingEngine = e
	}
}

// WithLicenseProvider injects the live license Provider used by the
// proxy hot path to honor heartbeat-driven downgrades on in-flight
// queries (ENTITLEMENTS-4-B). Without this, /breakglass/* and
// /masking/* API gates close after downgrade but the proxy keeps
// applying the previously-built break-glass session and masking
// decisions to active connections.
func WithLicenseProvider(p license.Provider) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.licenseProvider = p
	}
}

// isFeatureEnabledLive returns whether feature is enabled by the live
// license snapshot. Returns true if no Provider is wired (legacy /
// tests) so the gate is opt-in. Called from the proxy hot path —
// keep it cheap (single atomic load + map lookup).
func (a *ApprovalInterceptor) isFeatureEnabledLive(feature string) bool {
	if a.licenseProvider == nil {
		return true
	}
	return a.licenseProvider.Current().IsFeatureEnabled(feature)
}

// WithStateStore は分散状態ストアを設定する。
// 設定された場合、pending requestをストアに同期し、他ノードから参照可能にする。
func WithStateStore(s cluster.StateStore) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.stateStore = s
	}
}

// WithSessionRecorder はセッション記録用のRecorderを設定する。
//
// OSS-SPLIT PR4a: 引数型を proxy 内 seam interface (SessionSink) に変更。
// *session.Recorder は Record の dir 引数型 (session.Direction) が
// proxy.SessionDirection と異なるため直接は満たさない。bootstrap 側 adapter
// (sessionRecorderAdapter) 経由で渡す。nil (typed-nil 含む、nilish で正規化) を
// 渡すとセッション記録無効。
func WithSessionRecorder(r SessionSink) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if nilish(r) {
			ai.sessionRecorder = nil
			return
		}
		ai.sessionRecorder = r
	}
}

// WithPendingMax は pending map の上限を設定する。
// 0 以下を渡すと DefaultPendingMax が使われる。
// 上限を超えた新規リクエストは即座に reject され、map 膨張による OOM を防ぐ。
func WithPendingMax(n int) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		if n > 0 {
			ai.pendingMax = n
		}
	}
}

// WithClusterChannelPrefix は Redis pub/sub の resolve channel prefix を設定する。
// デフォルトは "querycop"。既存デプロイとの互換性のため "queryguard" 等に上書き可能。
// NewApprovalInterceptor で persistenceStore に伝播される。
func WithClusterChannelPrefix(prefix string) InterceptorOption {
	return func(ai *ApprovalInterceptor) {
		ai.clusterChannelPrefix = prefix
	}
}

// resolveChannel は cross-node approval resolution 用の Pub/Sub channel 名を返す。
// persistenceStore sub-component に委譲する (既存 API 維持のためのシム)。
// prefix は WithClusterChannelPrefix で上書き可能 (デフォルト "querycop")。
func (a *ApprovalInterceptor) resolveChannel(id string) string {
	if a.persistence != nil {
		return a.persistence.ResolveChannel(id)
	}
	prefix := a.clusterChannelPrefix
	if prefix == "" {
		prefix = "querycop"
	}
	return prefix + ":resolve:" + id
}

// getExternalURL はベースURLを返す。未設定時はデフォルト値。
// notificationRouter sub-component に委譲する (既存 API 維持のためのシム)。
func (a *ApprovalInterceptor) getExternalURL() string {
	if a.notification != nil {
		return a.notification.ExternalURL()
	}
	if a.externalURL != "" {
		return a.externalURL
	}
	return "http://localhost:8080"
}

// generateSecureID は 16 バイトの暗号論的乱数から 16 進数 ID を生成する。
// crypto/rand.Read が失敗した場合は error を返す。呼び出し側でエラーを扱う。
func generateSecureID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return fmt.Sprintf("%x", b), nil
}

// mustSecureIDForAudit は監査ログ用途に ID を生成する。
// crypto/rand が失敗した場合でも監査ログ自体は残したいため、
// エラーをログに記録した上で空文字列を返す（レコードは "id=" で記録される）。
func mustSecureIDForAudit() string {
	id, err := generateSecureID()
	if err != nil {
		slog.Error("failed to generate secure ID for audit", slog.String("error", err.Error()))
		return ""
	}
	return id
}

// buildBreakGlassScopeKeys は現在の connection context から break-glass scope key を組み立てる。
// S-11: session.Scopes が ["user:xxx"] / ["db:yyy"] 形式で照合される。
// 空の DBUser / Database はその scope key を省略する。
func buildBreakGlassScopeKeys(ctx ConnectionContext) []string {
	keys := make([]string, 0, 3)
	if ctx.DBUser != "" {
		keys = append(keys, "user:"+ctx.DBUser)
	}
	if ctx.Database != "" {
		keys = append(keys, "db:"+ctx.Database)
	}
	if ctx.DBUser != "" && ctx.Database != "" {
		keys = append(keys, "db:"+ctx.Database+":user:"+ctx.DBUser)
	}
	return keys
}

// defaultStateOpTimeout は各 stateStore 呼び出しのデフォルト timeout。
// Redis などへの I/O が無応答の場合でも、shutdown / reconcile が永続ハングしないようにする。
const defaultStateOpTimeout = 5 * time.Second

// maxAIInputChars は AI provider へ送るテキスト (redact 済み) の最大文字数。
// M1-c: redaction を先に full SQL へ適用してから truncate するため、truncate で
// 切れても PII は既に placeholder 化済みで漏れない。トークン消費を抑えつつ大きめの
// クエリも一定文脈を残せるよう、表示用 preview (200字) より広い 4000 字に設定。
const maxAIInputChars = 4000

// NewApprovalInterceptor は指定タイムアウトで ApprovalInterceptor を生成する。
// Functional Optionsパターンでオプションを設定する。
//
// 構築手順:
//  1. 基本構造体を確保
//  2. 全オプションを適用 (analyzer, policy, notifier, stateStore 等が設定される)
//  3. オプション適用後に sub-components (decision / persistence / notification / sessions) を構築
//     既存フラットフィールドを参照する facade として動作する
func NewApprovalInterceptor(timeout time.Duration, opts ...InterceptorOption) *ApprovalInterceptor {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	a := &ApprovalInterceptor{
		pending:        make(map[string]*PendingRequest),
		resolvedIDs:    make(map[string]resolvedEntry),
		timeout:        timeout,
		baseCtx:        baseCtx,
		baseCancel:     baseCancel,
		stateOpTimeout: defaultStateOpTimeout,
		notifyTimeout:  10 * time.Second,
	}
	for _, opt := range opts {
		opt(a)
	}

	// Sub-components はオプション適用後に構築する。
	// 各 facade は後方互換のため既存のフラットフィールドを参照する。
	a.decision = newDecisionEvaluator(a.policy, a.analyzer)
	a.persistence = newPersistenceStore(a.stateStore, a.clusterChannelPrefix)
	a.notification = newNotificationRouter(a.notifier, a.webhookDispatcher, a.externalURL)
	a.sessions = newSessionManager(a.sessionRecorder)

	return a
}

// Start は ApprovalInterceptor のバックグラウンド動作を開始する hook。
// 現状 baseCtx/baseCancel は New() で初期化済みなので no-op。
// 将来 reaper goroutine 等を追加する際の起動口として残す。
func (a *ApprovalInterceptor) Start() {}

// Shutdown は Stop のエイリアス。後方互換のために残す。
func (a *ApprovalInterceptor) Shutdown() { a.Stop() }

// Stop は graceful shutdown を実行する。
// 1) baseCtx を cancel し、進行中の state store 呼び出しを中断可能にする
// 2) in-flight notifier goroutine の完了を最大 notifyTimeout 分待つ
// 冪等。二重呼び出し安全。
func (a *ApprovalInterceptor) Stop() {
	a.mu.Lock()
	cancel := a.baseCancel
	timeout := a.notifyTimeout
	a.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	done := make(chan struct{})
	go func() {
		a.notifyWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		slog.Warn("notifier shutdown timed out; some notifications may be dropped",
			slog.Duration("timeout", timeout))
	}
}

// stateOpContext は state store 呼び出し用に baseCtx から短い timeout を派生させる。
// shutdown 後 / 既に cancel 済みの場合でも、呼び出し側が defer cancel() できるよう
// 必ず CancelFunc を返す。
func (a *ApprovalInterceptor) stateOpContext() (context.Context, context.CancelFunc) {
	parent := a.baseCtx
	if parent == nil {
		parent = context.Background()
	}
	timeout := a.stateOpTimeout
	if timeout <= 0 {
		timeout = defaultStateOpTimeout
	}
	return context.WithTimeout(parent, timeout)
}

// fireNotification は notifier を goroutine で呼び出すヘルパー。
// baseCtx (shutdown シグナル) が既にキャンセル済みなら即座に return し、
// 新規 goroutine を起動しない。WaitGroup で完了追跡。
func (a *ApprovalInterceptor) fireNotification(n Notification) {
	if a.notifier == nil {
		return
	}
	if a.baseCtx != nil {
		select {
		case <-a.baseCtx.Done():
			slog.Debug("skipping notification during shutdown", slog.String("id", n.RequestID))
			return
		default:
		}
	}

	a.notifyWG.Add(1)
	go func() {
		defer a.notifyWG.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("notification panic recovered", slog.Any("panic", r))
			}
		}()
		if err := a.notifier.Notify(n); err != nil {
			slog.Error("notification failed",
				slog.String("id", n.RequestID),
				slog.String("error", err.Error()))
		}
	}()
}

// emitEvent はイベントコールバックを呼び出すヘルパー。eventCallbackがnilの場合は何もしない。
func (a *ApprovalInterceptor) emitEvent(eventType string, data interface{}) {
	if a.eventCallback != nil {
		a.eventCallback(eventType, data)
	}
}

// dispatchWebhook はWebhookにイベントを送信するヘルパー。
// notificationRouter sub-component に委譲する (既存 API 維持のためのシム)。
// notification が未構築の場合は旧経路で直接 dispatch する (テスト用途で手動構築されたケース対応)。
func (a *ApprovalInterceptor) dispatchWebhook(event, severity, query, dbUser, database, riskReason, requestID string, riskScore int) {
	if a.notification != nil {
		a.notification.DispatchWebhook(event, severity, query, dbUser, database, riskReason, requestID, riskScore)
		return
	}
	if a.webhookDispatcher == nil {
		return
	}
	a.webhookDispatcher.Dispatch(WebhookPayload{
		Event:      event,
		Severity:   severity,
		Query:      query,
		DBUser:     dbUser,
		Database:   database,
		RiskScore:  riskScore,
		RiskReason: riskReason,
		RequestID:  requestID,
	})
}

// webhookSeverity はリスクスコアからWebhook severity を判定する。
func webhookSeverity(riskScore int) string {
	if riskScore >= 90 {
		return "critical"
	}
	if riskScore >= 50 {
		return "warning"
	}
	return "info"
}

// reapStalePendingLocked は CreatedAt + timeout を大きく超過した pending を除去する。
// 呼び出し側で a.mu を Lock 済みであること。通常は各 request の defer が自分の entry を
// 削除するため、この reap は crash/goroutine leak による stale entry のための保険。
// 削除対象判定は timeout の 2 倍（+ クロック skew 余裕）とする。
func (a *ApprovalInterceptor) reapStalePendingLocked() {
	if a.timeout <= 0 {
		return
	}
	cutoff := time.Now().Add(-2 * a.timeout)
	for id, req := range a.pending {
		if req.CreatedAt.Before(cutoff) {
			// stale: waiter goroutine は既に消失しているはず
			delete(a.pending, id)
			if a.metrics != nil {
				a.metrics.DecPendingRequests()
			}
		}
	}
}

// ReapStalePending は外部から明示的に stale pending を GC するためのユーティリティ。
// スコアを監視するオペレーターや E2E テスト用。内部的には reapStalePendingLocked を呼ぶ。
func (a *ApprovalInterceptor) ReapStalePending() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reapStalePendingLocked()
	a.reapResolvedIDsLocked()
}

// recordResolvedLocked は id を resolvedIDs に登録する。呼び出し側で a.mu を Lock 済みであること。
// サイズが上限を超えた場合は old entry を全て reap してから記録する。
func (a *ApprovalInterceptor) recordResolvedLocked(id string, state int32) {
	if a.resolvedIDs == nil {
		a.resolvedIDs = make(map[string]resolvedEntry)
	}
	// 上限を超えた場合はまず reap。それでも溢れたら最古のエントリを削除する。
	if len(a.resolvedIDs) >= resolvedMax {
		a.reapResolvedIDsLocked()
		if len(a.resolvedIDs) >= resolvedMax {
			// まだ溢れていれば、最古のエントリを1つ削除。
			var oldestID string
			var oldestTime time.Time
			first := true
			for rid, entry := range a.resolvedIDs {
				if first || entry.resolved.Before(oldestTime) {
					oldestID = rid
					oldestTime = entry.resolved
					first = false
				}
			}
			if oldestID != "" {
				delete(a.resolvedIDs, oldestID)
			}
		}
	}
	a.resolvedIDs[id] = resolvedEntry{state: state, resolved: time.Now()}
}

// reapResolvedIDsLocked は resolvedRetention を超えたエントリを削除する。
// 呼び出し側で a.mu を Lock 済みであること。
func (a *ApprovalInterceptor) reapResolvedIDsLocked() {
	if len(a.resolvedIDs) == 0 {
		return
	}
	cutoff := time.Now().Add(-resolvedRetention)
	for id, entry := range a.resolvedIDs {
		if entry.resolved.Before(cutoff) {
			delete(a.resolvedIDs, id)
		}
	}
}

// lookupResolved は resolvedIDs に id が存在すれば state を返す。読み取り専用。
// TTL 切れエントリは返さない。
func (a *ApprovalInterceptor) lookupResolved(id string) (int32, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	entry, ok := a.resolvedIDs[id]
	if !ok {
		return 0, false
	}
	if time.Since(entry.resolved) > resolvedRetention {
		return 0, false
	}
	return entry.state, true
}

// logAudit は監査ログエントリを記録するヘルパー。auditLogがnilの場合は何もしない。
func (a *ApprovalInterceptor) logAudit(entry audit.Entry) {
	if a.auditLog == nil {
		return
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}
	if err := a.auditLog.Log(entry); err != nil {
		slog.Error("failed to log audit entry", slog.String("error", err.Error()))
	}
}

// WithConnection はコネクション固有のInterceptorラッパーを返す。
// sessionManager sub-component に委譲してセッションを開始する。
func (a *ApprovalInterceptor) WithConnection(ctx ConnectionContext) Interceptor {
	var tracker *guard.SessionTracker
	if a.dataGuardConfig != nil {
		tracker = guard.NewSessionTracker(*a.dataGuardConfig)
	}

	// セッション記録の開始 (sub-component 経由)
	var sessionID string
	if a.sessions != nil {
		sessionID = a.sessions.Start(ctx.DBUser, ctx.Database, ctx.ClientAddr)
	} else if a.sessionRecorder != nil {
		sessionID = a.sessionRecorder.StartSession(ctx.DBUser, ctx.Database, ctx.ClientAddr)
	}
	if sessionID != "" {
		slog.Debug("session recording started", slog.String("session_id", sessionID))
	}

	return &connectionInterceptor{
		parent:      a,
		ctx:         ctx,
		dataTracker: tracker,
		sessionID:   sessionID,
	}
}

// connectionInterceptor はコネクション固有の情報を持つInterceptorラッパー。
type connectionInterceptor struct {
	parent      *ApprovalInterceptor
	ctx         ConnectionContext
	dataTracker *guard.SessionTracker // データ転送量追跡（nilならガード無効）
	sessionID   string                // セッション記録ID（空なら記録無効）
	columnMeta  []ColumnMeta          // 現在の RowDescription から取得した列メタデータ
	maskTypes   []MaskKind            // 列ごとの masking 種別（maskNone = masking 不要。OSS-SPLIT PR4a: masking.MaskType → proxy.maskKind）

	// P-3: rowDescSeen は「現在処理中の結果セットに対応する RowDescription を
	// この接続で受信済みか」を表す。CommandComplete / ReadyForQuery /
	// EmptyQueryResponse 受信時に false へ戻し columnMeta/maskTypes をクリアする。
	// これにより、後続の別結果セット（RowDescription を伴わない・列数が偶然一致）に
	// 古い世代の maskTypes が誤適用されて under-mask する穴を塞ぐ。
	// RowDescription 無しで DataRow が来た場合 (rowDescSeen=false) は masking 判定を
	// スキップ（列対応が不明なため当該行はマスク対象外）。
	rowDescSeen bool

	// Extended Query Protocol state
	preparedStmts map[string]string // stmt name -> SQL text
	portalStmts   map[string]string // portal name -> stmt name
}

// EndSession はセッション記録を終了する。proxy.handleConnection の defer で呼ばれる。
// sessionManager sub-component に委譲する。
func (c *connectionInterceptor) EndSession() {
	if c.sessionID == "" {
		return
	}
	if c.parent.sessions != nil {
		c.parent.sessions.End(c.sessionID)
	} else if c.parent.sessionRecorder != nil {
		c.parent.sessionRecorder.EndSession(c.sessionID)
	}
	slog.Debug("session recording ended", slog.String("session_id", c.sessionID))
}

// recordEvent はセッションにイベントを記録するヘルパー。
// data が nil の場合は何もしない (resolveSessionSQL が nil を返すケースを想定)。
// sessionManager sub-component に委譲する (既存 API 維持のためのシム)。
func (c *connectionInterceptor) recordEvent(dir SessionDirection, data []byte, eventType string) {
	if data == nil {
		return
	}
	if c.sessionID == "" {
		return
	}
	if c.parent.sessions != nil {
		c.parent.sessions.Record(c.sessionID, dir, data, eventType)
		return
	}
	if c.parent.sessionRecorder != nil {
		c.parent.sessionRecorder.Record(c.sessionID, dir, data, eventType)
	}
}

// applyDataRowMasking は DataRow の masking 対象列を書き換える。
// 形式: 'D' + 4byte length + 2byte numFields + (fieldLen(4) + fieldData)...
// fieldLen = -1 は NULL。text format のみ masking。binary は skip。
//
// 戻り値 (後方互換の thin wrapper): masking 後の行 / 無変換 skip 時は nil。
// LOW-3 の overflow fail-closed (= 平文を透過してはならない異常) もここでは nil に
// 畳まれるため、本番 hot path は applyDataRowMaskingResult を直接呼び、fail-closed
// シグナルを受け取って接続をエラーにすること (onServerToClientWithContext 参照)。
// 既存のテスト / ベンチはこの thin wrapper を使い続ける (overflow には到達しない)。
func (c *connectionInterceptor) applyDataRowMasking(data []byte) []byte {
	out, _ := c.applyDataRowMaskingResult(data)
	return out
}

// applyDataRowMaskingResult は applyDataRowMasking の実体。
//
// 戻り値:
//   - (masked, false) : 正常に masking した行 (呼び出し側はこれを送信)。
//   - (nil, false)    : masking 不要 / 無害な skip (DataRow でない・truncated・
//     numFields 不一致・mask 対象なし)。呼び出し側は元データをそのまま透過してよい。
//   - (nil, true)     : LOW-3 fail-closed。masking 結果が PostgreSQL wire の 4byte
//     length 上限 (uint32) を超過し、書き込むと length が wrap して frame が壊れる。
//     この場合 **元データ (平文 PII) を透過してはならない**。呼び出し側は当該行/接続を
//     エラー扱いにする (DataGuard 違反と同様に PG ErrorResponse + 切断)。
//
// 現行の mask 種別 (redaction 等) は値を縮小こそすれ 4GiB 超の巨大値を生成しないため
// fail-closed には到達しない予防ガードだが、将来 mask 実装が肥大値を返しても平文漏洩
// しないよう恒久的に保持する。
//
// Hot path: row あたり numFields 回のループが走る。全 append を 1 回の make
// + 手動 copy に置き換え、中間 []byte / string 変換を最小化する。
func (c *connectionInterceptor) applyDataRowMaskingResult(data []byte) (out []byte, failClosed bool) {
	if len(data) < 7 || data[0] != 'D' {
		return nil, false
	}

	payload := data[5:]
	if len(payload) < 2 {
		return nil, false
	}
	numFields := int(binary.BigEndian.Uint16(payload[:2]))

	// maskTypes と numFields が合わない場合は skip（safety）
	if numFields != len(c.maskTypes) {
		return nil, false
	}

	// masking 対象があるか事前チェック
	hasMask := false
	for _, m := range c.maskTypes {
		if m != maskNone {
			hasMask = true
			break
		}
	}
	if !hasMask {
		return nil, false
	}

	// 結果バッファを pre-size する。masking は概ね入力同等〜縮小 (redaction で
	// "***" など短い値に置換) なため、元サイズ len(data) を初期 cap ヒントとする。
	// placeholder が元値より長く超過した場合は append の自然増 (capacity 倍増) に
	// 委ねる。result は全て append で構築するため cap は length ではなく単なるヒント。
	result := make([]byte, 0, len(data))
	result = append(result, 'D')
	result = append(result, 0, 0, 0, 0)             // length placeholder
	result = append(result, payload[0], payload[1]) // numFields (big-endian uint16)

	offset := 2
	var lenBuf [4]byte
	for i := 0; i < numFields; i++ {
		if offset+4 > len(payload) {
			return nil, false // truncated
		}
		fieldLen := int(int32(binary.BigEndian.Uint32(payload[offset : offset+4])))
		offset += 4

		if fieldLen == -1 {
			// NULL field (PostgreSQL の NULL marker): -1 in big-endian
			result = append(result, 0xff, 0xff, 0xff, 0xff)
			continue
		}

		// BUG-02: 負の fieldLen (-1 以外) は不正。
		// そのまま `offset + fieldLen` を足すと int が小さくなり、
		// 直後の境界チェック `offset+fieldLen > len(payload)` が false になり、
		// payload[offset : offset+fieldLen] が slice bounds out of range で panic する。
		// 悪意ある backend が任意の負値を送ると proxy DoS となるため、fail-closed で中断。
		if fieldLen < 0 {
			slog.Warn("applyDataRowMasking: invalid negative fieldLen, aborting masking",
				slog.Int("field_index", i),
				slog.Int("field_len", fieldLen),
				slog.String("session_id", c.sessionID),
			)
			return nil, false
		}

		if offset+fieldLen > len(payload) {
			return nil, false // truncated
		}

		fieldData := payload[offset : offset+fieldLen]
		offset += fieldLen

		// masking 適用
		if c.maskTypes[i] != maskNone && i < len(c.columnMeta) && c.columnMeta[i].FormatCode == 0 {
			// text format: masking 適用 (OSS-SPLIT PR4a: package func masking.MaskValue
			// → seam の maskingEngine.MaskValue。applyDataRowMasking は hasMask の
			// 事前チェックで maskNone のみのときは早期 return するため、ここに到達する
			// のは maskingEngine が非 nil の経路のみ)。
			masked := c.parent.maskingEngine.MaskValue(string(fieldData), c.maskTypes[i])
			// LOW-3: per-field length が uint32 を超えると PutUint32 が wrap し、
			// 受信側が field 境界を読み違える。fail-closed (平文透過は禁止)。
			if exceedsWireUint32(len(masked)) {
				slog.Error("applyDataRowMasking: masked field exceeds uint32 length, failing closed",
					slog.Int("field_index", i),
					slog.Int("masked_len", len(masked)),
					slog.String("session_id", c.sessionID),
				)
				return nil, true
			}
			binary.BigEndian.PutUint32(lenBuf[:], uint32(len(masked)))
			result = append(result, lenBuf[:]...)
			result = append(result, masked...)
		} else {
			// no mask or binary: pass through without extra alloc
			binary.BigEndian.PutUint32(lenBuf[:], uint32(fieldLen))
			result = append(result, lenBuf[:]...)
			result = append(result, fieldData...)
		}
	}

	// LOW-3: frame 全体 length も uint32 上限でガードする。masking で個々の
	// field は縮小傾向だが、(予防的に) 合計が 4GiB を超える場合は length placeholder
	// が wrap して frame 全体が壊れるため fail-closed にする。
	if exceedsWireUint32(len(result) - 1) {
		slog.Error("applyDataRowMasking: masked DataRow exceeds uint32 frame length, failing closed",
			slog.Int("result_len", len(result)),
			slog.String("session_id", c.sessionID),
		)
		return nil, true
	}

	// length フィールドを設定（tag の 1 byte を除く）
	binary.BigEndian.PutUint32(result[1:5], uint32(len(result)-1))

	return result, false
}

// exceedsWireUint32 は LOW-3: 長さ n が PostgreSQL wire の 4byte (uint32) length
// フィールドに収まらない (= PutUint32 が wrap する) かを判定する。
// n は呼び出し側で常に非負 (len() の結果) なので負値は考慮しない。
// 64-bit 環境では int は 64bit なので math.MaxUint32 超を表現でき、テストから
// 巨大バッファを実 alloc せずに閾値ロジックを検証できる。
func exceedsWireUint32(n int) bool {
	return n > math.MaxUint32
}

func (c *connectionInterceptor) OnClientToServer(data []byte) ([]byte, error) {
	// H4: per-query byte counter のリセットを「実クエリ実行の確定」だけに紐付ける。
	//
	// 旧実装は client→server メッセージのたびに無条件で ResetQuery() を呼んでいた。
	// このため攻撃者は、巨大な SELECT の応答を受信している最中に安価な client
	// メッセージ（空 Sync 'S' / Flush 'H' 等）を連投して per-query カウンタを 0 に
	// 戻し、MaxResponseBytes(既定 100MB)を実質無制限に回避できた。さらに
	// extended-query では正常系でも Execute 前に毎回リセットされ、機能していなかった。
	//
	// 修正: 実際にクエリ実行を起こすメッセージ、すなわち Simple Query('Q')と
	// Execute('E')の受信時のみリセットする。Sync('S')/Flush('H')/Bind('B')/
	// Parse('P')/Describe('D')/Close('C')等ではリセットしない。これにより
	// 1 クエリの応答が複数メッセージ（RowDescription + 多数の DataRow +
	// CommandComplete + ...）に分かれて到着する間、その合間に安価な client
	// メッセージを挟まれてもカウンタはリセットされず、per-query 上限が機能する。
	if c.dataTracker != nil && startsNewQueryExecution(data) {
		c.dataTracker.ResetQuery()
	}

	// Extended Query Protocol state tracking. trackExtendedQuery must run
	// before resolveSessionSQL because Parse messages populate preparedStmts
	// before we try to render them for the session log.
	c.trackExtendedQuery(data)

	// セッション記録: client->server のクエリ。
	// Simple Query ('Q') は extractSQL が本文を取れるが、
	// Extended Query (Parse/Bind/Execute) は trackExtendedQuery が保持する
	// マッピングから SQL を再構築して記録する。
	c.recordEvent(dirSessionClientToServer, c.resolveSessionSQL(data), "query")
	return c.parent.onClientToServerWithContext(data, c.ctx, c.sessionID)
}

// startsNewQueryExecution は、この client→server メッセージが「新しいクエリ実行を
// 開始する」ものかを判定する (H4: per-query DataGuard カウンタのリセット条件)。
//
// PostgreSQL: 完全に framed された PG メッセージ ([tag][len(4)][payload]) の場合、
// 実クエリ実行を起こすのは Simple Query('Q') と Execute('E') のみ。
// Sync('S') / Flush('H') / Bind('B') / Parse('P') / Describe('D') / Close('C') /
// Terminate('X') / CopyData('d') 等の制御・準備メッセージはクエリ実行を起こさず、
// 応答 (RowDescription / DataRow / CommandComplete) を生まないか、既に進行中の
// クエリの一部なので、リセットしてはならない (= 上限回避の穴を塞ぐ)。
//
// MySQL: relayMySQL は COM_QUERY を抽出できたときだけ OnClientToServer を生 SQL
// テキストで呼ぶ。これは常に実クエリ実行なのでリセット対象。MySQL の生テキストは
// PG の framing 規則 (len フィールド一致) を満たさないため、下の framed-PG 判定を
// 通り抜けて末尾の return true に落ちる。
//
// fail-safe 方向: リセットを「しない」誤りは単にカウンタが積み上がり続けるだけ
// (正当な新クエリを早めにブロックしうる可用性側の誤検知) で、leak には繋がらない。
// リセットを「する」誤りこそが上限回避 (= 情報漏洩) なので、確証のある実行
// メッセージだけでリセットする。
func startsNewQueryExecution(data []byte) bool {
	if len(data) >= 5 && isPGMessageTag(data[0]) {
		// PG の length フィールド (tag を除く自身のバイト数) が実バイト数と一致する
		// なら、これは framed された PG メッセージ。
		declaredLen := binary.BigEndian.Uint32(data[1:5])
		if int(declaredLen) == len(data)-1 {
			// framed PG メッセージ: Q / E だけがクエリ実行を起こす。
			return data[0] == 'Q' || data[0] == 'E'
		}
		// framing 不一致 (短い peek / 非PG): PG として確定できないので
		// 下の MySQL/raw 経路の扱いに委ねる。
	}
	// 非 framed (MySQL COM_QUERY の生テキスト等): 実クエリ実行とみなす。
	return true
}

// resolveSessionSQL は session recording 用の SQL 文字列を返す。
// Simple Query ('Q') ならペイロード本文をそのまま返す。
// Extended Query (Parse/Bind/Execute) なら preparedStmts / portalStmts から
// 対応する SQL テキストをルックアップし、プレフィックス付きで返す。
// 見つからない場合 (未知のメッセージ / Close 等) は nil を返すので、
// session recorder はエントリを追加しない。
func (c *connectionInterceptor) resolveSessionSQL(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}

	switch data[0] {
	case 'Q':
		// Simple Query: extractSQL が本文だけを返す。
		return extractSQL(data)

	case 'P':
		// Parse: stmtName + SQL。trackExtendedQuery の後なので
		// preparedStmts に登録済み。プレフィックス付きで記録する。
		stmtName, query, err := ParseParseMessage(data)
		if err != nil {
			return nil
		}
		label := "Parse"
		if stmtName != "" {
			label += " [" + stmtName + "]"
		}
		return []byte(label + ": " + query)

	case 'B':
		// Bind: portalName / stmtName から SQL を引いて記録する。
		portalName, stmtName, err := ParseBindMessage(data)
		if err != nil {
			return nil
		}
		query := c.GetPreparedSQL(stmtName)
		if query == "" {
			return nil
		}
		label := "Bind"
		if portalName != "" || stmtName != "" {
			label += " [portal=" + portalName + ", stmt=" + stmtName + "]"
		}
		return []byte(label + ": " + query)

	case 'E':
		// Execute: portalName から SQL を引いて記録する。
		portalName, err := ParseExecuteMessage(data)
		if err != nil {
			return nil
		}
		query := c.GetPortalSQL(portalName)
		if query == "" {
			return nil
		}
		label := "Execute"
		if portalName != "" {
			label += " [" + portalName + "]"
		}
		return []byte(label + ": " + query)

	default:
		// その他の Extended Query message (Close, Sync, Describe, Flush 等) は
		// session log に SQL を残す意味がないので何も記録しない。
		return nil
	}
}

// trackExtendedQuery は Parse/Bind/Execute 等の extended query messages を検知し、
// statement name → SQL text と portal name → statement name の mapping を保持する。
func (c *connectionInterceptor) trackExtendedQuery(data []byte) {
	if len(data) < 5 {
		return
	}

	switch data[0] {
	case 'P': // Parse
		stmtName, query, err := ParseParseMessage(data)
		if err != nil {
			return
		}
		if c.preparedStmts == nil {
			c.preparedStmts = make(map[string]string)
		}
		c.preparedStmts[stmtName] = query
		slog.Debug("extended query: Parse",
			slog.String("stmt", stmtName),
			slog.String("query_preview", truncate(query, 100)))

	case 'B': // Bind
		portalName, stmtName, err := ParseBindMessage(data)
		if err != nil {
			return
		}
		if c.portalStmts == nil {
			c.portalStmts = make(map[string]string)
		}
		c.portalStmts[portalName] = stmtName
		slog.Debug("extended query: Bind",
			slog.String("portal", portalName),
			slog.String("stmt", stmtName))

	case 'C': // Close (statement or portal)
		if IsCloseMessage(data) && len(data) > 6 {
			closeType := data[5] // 'S' for statement, 'P' for portal
			payload := data[6:]
			idx := 0
			for idx < len(payload) && payload[idx] != 0 {
				idx++
			}
			name := string(payload[:idx])
			switch closeType {
			case 'S':
				delete(c.preparedStmts, name)
			case 'P':
				delete(c.portalStmts, name)
			}
		}
	}
}

// GetPreparedSQL は prepared statement name から SQL text を返す。
// 見つからなければ空文字列を返す。
func (c *connectionInterceptor) GetPreparedSQL(stmtName string) string {
	if c.preparedStmts == nil {
		return ""
	}
	return c.preparedStmts[stmtName]
}

// GetPortalSQL は portal name から元の SQL text を返す。
func (c *connectionInterceptor) GetPortalSQL(portalName string) string {
	if c.portalStmts == nil {
		return ""
	}
	stmtName := c.portalStmts[portalName]
	return c.GetPreparedSQL(stmtName)
}

// truncate は文字列を rune 単位で安全に切り詰める。
// バイト長ではなく rune（Unicode コードポイント）でカウントするため、
// マルチバイト文字の境界を壊すことがない。最大長を超えた場合は
// 末尾に "…" (ellipsis) を付与する。max <= 0 の場合は空文字列を返す。
func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	// 早期リターン: バイト長が max 以下なら rune 長も必ず max 以下
	if len(s) <= max {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

// buildAIInput は AI provider へ渡すテキストを組み立てる (M1-c)。
//
// 重要な順序: 「redact してから truncate」。
//
//	full SQL bytes → 可読化 (sanitize) → PII redaction + comment 除去
//	(ai.SanitizeSQLForAnalysis) → maxAIInputChars で truncate
//
// 旧実装は preview を 200 字に truncate してから AI に渡していた。AI 側の
// SanitizeSQLForAnalysis は受け取った文字列しか見られないため、PII (例: クレカ)
// が 200 字境界に跨ると桁チェック (13桁以上) を満たせず、部分 PII が未 redact の
// まま外部送信され得た。redaction を full SQL に先に適用すれば、その後 truncate で
// 切れても残るのは placeholder ([CC] 等) であり生 PII は漏れない。
//
// provider 側でも AnalyzeSQL が再度 SanitizeSQLForAnalysis を呼ぶが、redaction は
// 冪等なので二重適用でも安全 (placeholder は再マッチしない)。
func buildAIInput(sqlBody []byte) string {
	redacted := ai.SanitizeSQLForAnalysis(sanitize(sqlBody))
	if len(redacted) > maxAIInputChars {
		redacted = truncate(redacted, maxAIInputChars)
	}
	return redacted
}

// buildPGErrorResponse は PostgreSQL ErrorResponse パケットを構築する。
// 形式: 'E' + 4バイト長さ + フィールド... + '\0'
// クライアントに DataGuard 違反等のエラーメッセージを返すために使用。
func buildPGErrorResponse(severity, code, message string) []byte {
	var buf []byte
	buf = append(buf, 'E')        // メッセージタグ
	buf = append(buf, 0, 0, 0, 0) // 長さプレースホルダ

	// Severity フィールド
	buf = append(buf, 'S')
	buf = append(buf, []byte(severity)...)
	buf = append(buf, 0)

	// SQLSTATE code フィールド
	buf = append(buf, 'C')
	buf = append(buf, []byte(code)...)
	buf = append(buf, 0)

	// Message フィールド
	buf = append(buf, 'M')
	buf = append(buf, []byte(message)...)
	buf = append(buf, 0)

	// 終端
	buf = append(buf, 0)

	// 長さフィールドを設定（タグの1バイトを除く）
	length := len(buf) - 1
	buf[1] = byte(length >> 24)
	buf[2] = byte(length >> 16)
	buf[3] = byte(length >> 8)
	buf[4] = byte(length)

	return buf
}

func (c *connectionInterceptor) OnServerToClient(data []byte) ([]byte, error) {
	// P-2: セッション記録はこのメソッドの末尾 (masking 適用後の最終バイト列) で行う。
	// 以前はメソッド冒頭で生 data を記録していたため、masking で伏せたはずの PII が
	// セッションログにそのまま残っていた (C→S 側は変換後を記録しているのと非対称)。

	// P-3: 結果セット境界 (CommandComplete/ReadyForQuery/EmptyQueryResponse) で
	// 列メタデータの世代をクリアする。これをしないと、後続の別結果セット
	// (RowDescription を伴わない・列数が偶然一致) に古い maskTypes が誤適用され、
	// マスクすべき列がマスクされない (under-mask) 余地が残る。
	// MED-2: RowDescription/DataRow/ResultSetBoundary の判定は PostgreSQL wire
	// 形式専用 (data[0] が 'T'/'D'/'C'/'Z'/'I')。MySQL 応答は独自形式で、パケット長の
	// 下位バイトが偶然これらのタグと一致すると MySQL バイト列を PG メッセージとして
	// 誤解釈し over-mask/破壊し得る。MySQL data masking は未対応 (docs/known-
	// limitations.md) なので、MySQL 接続では PG masking 経路を明示スキップする。
	// DataGuard 転送量追跡とセッション記録は protocol 非依存なので下流でそのまま行う。
	isPGWire := c.ctx.DBType != "mysql"

	if isPGWire && IsResultSetBoundary(data) {
		c.columnMeta = nil
		c.maskTypes = nil
		c.rowDescSeen = false
	}

	// RowDescription 検知: masking 対象列を判定
	// ENTITLEMENTS-4-B: heartbeat downgrade で FeatureMasking が剥がれた状態で
	// 新しい RowDescription が来た場合、maskTypes を構築せず以後の DataRow も
	// 素通しにする。/masking/* API は 403 になるが、proxy 側では既存接続でも
	// 新クエリから masking が適用されなくなる。
	if isPGWire && IsRowDescription(data) {
		cols, err := ParseRowDescription(data)
		if err == nil {
			c.columnMeta = cols
			c.maskTypes = make([]MaskKind, len(cols))
			c.rowDescSeen = true // P-3: 現結果セットの列対応が確定した
			if c.parent.maskingEngine != nil && c.parent.isFeatureEnabledLive(license.FeatureMasking) {
				role := c.ctx.DBUser
				if c.parent.policy != nil {
					role = string(c.parent.policy.GetRole(c.ctx.DBUser))
				}
				for i, col := range cols {
					// OSS-SPLIT PR4a: seam の ShouldMask は table 引数を取らない
					// (元コードは常に table="" を渡していた)。戻り値は proxy.maskKind。
					c.maskTypes[i] = c.parent.maskingEngine.ShouldMask(col.Name, role)
				}
			} else {
				// ENTITLEMENTS-4-B: license gate fired (or engine nil).
				// Fill maskNone explicitly: make() leaves entries at the
				// maskKind zero value (""), which is != maskNone ("none")
				// and would falsely flip `hasMask=true` in
				// applyDataRowMasking. Setting maskNone keeps the
				// per-row fast-path correct.
				for i := range c.maskTypes {
					c.maskTypes[i] = maskNone
				}
			}
		}
	}

	// DataRow masking
	// P-3: rowDescSeen を必須条件にして、現結果セットに対応する RowDescription を
	// 受信していない DataRow には masking 判定を行わない (列対応不明な行は素通し)。
	// 世代クリアにより maskTypes は nil 化されるが、明示の rowDescSeen ガードで
	// 「世代越え誤適用」を二重に断つ。
	// ENTITLEMENTS-4-B: per-row license check so a heartbeat downgrade
	// mid-result-set stops masking on subsequent rows of the SAME
	// query (RowDescription 単位の check では一クエリ内 stale)。
	if isPGWire && IsDataRow(data) && c.rowDescSeen && len(c.maskTypes) > 0 && c.parent.maskingEngine != nil &&
		c.parent.isFeatureEnabledLive(license.FeatureMasking) {
		masked, failClosed := c.applyDataRowMaskingResult(data)
		if failClosed {
			// LOW-3: masking 結果が PG wire の length 上限 (uint32) を超過。元行は
			// 平文 PII を含むため透過してはならない。DataGuard 違反と同様に
			// PG ErrorResponse を返して接続をエラーにする (fail-closed)。
			c.parent.logAudit(audit.Entry{
				ID:        mustSecureIDForAudit(),
				EventType: audit.EventDataGuardViolation,
				DBUser:    c.ctx.DBUser,
				Database:  c.ctx.Database,
				Approver:  "masking",
				Decision:  "deny",
			})
			c.parent.emitEvent("query.masking_failclosed", map[string]interface{}{
				"user":   c.ctx.DBUser,
				"reason": "masked DataRow exceeds uint32 length; refusing plaintext passthrough",
			})
			errResp := buildPGErrorResponse("FATAL", "55000", "Querycop: masking failed (oversized row); connection aborted to prevent plaintext disclosure")
			// P-2: fail-closed 時は生 PII 行を記録しない。クライアントに実際に届く
			// errResp だけをセッションに残す (平文透過を拒否した事実を反映)。
			c.recordEvent(dirSessionServerToClient, errResp, "response")
			return errResp, fmt.Errorf("masking fail-closed: DataRow exceeds uint32 length")
		}
		if masked != nil {
			data = masked
		}
	}

	if c.dataTracker != nil {
		if err := c.dataTracker.TrackResponse(len(data)); err != nil {
			// 監査ログ記録
			c.parent.logAudit(audit.Entry{
				ID:        mustSecureIDForAudit(),
				EventType: audit.EventDataGuardViolation,
				DBUser:    c.ctx.DBUser,
				Database:  c.ctx.Database,
				Approver:  "data_guard",
				Decision:  "deny",
			})
			c.parent.emitEvent("query.data_guard_violation", map[string]interface{}{
				"user":   c.ctx.DBUser,
				"reason": err.Error(),
			})
			// クライアントに PG ErrorResponse を返してからエラーを返す
			errResp := buildPGErrorResponse("FATAL", "57014", "Querycop: "+err.Error())
			// P-2: DataGuard 違反時も、クライアントに届く errResp を記録する。
			// data 自体は既に masking 適用後だが、送信されるのは errResp なので
			// セッションログも送信実体に合わせる。
			c.recordEvent(dirSessionServerToClient, errResp, "response")
			return errResp, err
		}
	}

	// P-2: 正常系は masking 適用後の最終 data を記録してから転送する。
	c.recordEvent(dirSessionServerToClient, data, "response")
	return c.parent.OnServerToClient(data)
}

// The following helpers are thin wrappers around pkg/sqlparse so existing
// internal call sites (and tests) continue to compile. The actual logic
// lives in pkg/sqlparse and is shared with pkg/review.

// classifyAction はバイトデータからSQL操作の種類を判定する。sqlparse.ClassifyAction のラッパー。
func classifyAction(data []byte) auth.Action {
	return sqlparse.ClassifyAction(data)
}

// extractSQL は PG SimpleQuery ('Q') メッセージから SQL 本文を抽出する。
func extractSQL(data []byte) []byte {
	return sqlparse.ExtractSQL(data)
}

// splitStatements はSQL文をセミコロンで分割する。sqlparse.SplitStatements のラッパー。
func splitStatements(sql string) []string {
	return sqlparse.SplitStatements(sql)
}

// stripSQLComments はSQLからコメントを除去する。sqlparse.StripSQLComments のラッパー。
func stripSQLComments(sql []byte) []byte {
	return sqlparse.StripSQLComments(sql)
}

func (a *ApprovalInterceptor) OnClientToServer(data []byte) ([]byte, error) {
	return a.onClientToServerWithContext(data, ConnectionContext{}, "")
}

// queryRequest はクエリ処理の各フェーズで共有される値オブジェクト。
// onClientToServerWithContext の入り口で 1 度だけ組み立てて phase helper に渡す。
// R-02: 以前は 13 箇所で classifyAction(data) が再計算されていた; ここで 1 回に集約。
type queryRequest struct {
	data         []byte            // raw wire message
	ctx          ConnectionContext // connection-level (DBUser/Database/ClientAddr)
	sessionID    string            // session recorder ID (空なら記録無効)
	sqlBody      []byte            // SQL 本文 (extractSQL の結果)
	action       auth.Action       // classifyAction の結果 (cached)
	queryPreview string            // audit/log 用 preview (<=500 chars, cached)
}

// isDestructive は破壊的クエリか否かを返す。UPDATE / DELETE / DDL が true。
func (r *queryRequest) isDestructive() bool {
	return r.action == auth.ActionUpdate ||
		r.action == auth.ActionDelete ||
		r.action == auth.ActionDDL
}

// phaseResult は phase helper の戻り値。handled=true なら dispatcher は短絡 return する。
// handled=false の場合、dispatcher は次の phase に進む。
type phaseResult struct {
	handled bool
	result  []byte
	err     error
}

// onClientToServerWithContext はコネクション固有の情報を使ってクライアントデータを処理する。
// R-02: 以前は 450+ 行の god function だったが、以下の phase helper に分解:
//   - handleBreakGlass    : Break-Glass 緊急バイパス
//   - evaluatePolicy      : RBAC deny / auto-approve / passthrough
//   - runApprovalFlow     : AI 分析 + pending 登録 + 承認待ち
//
// 各 phase が handled=true を返したら dispatcher は result/err を即 return する。
func (a *ApprovalInterceptor) onClientToServerWithContext(data []byte, ctx ConnectionContext, sessionID string) ([]byte, error) {
	sqlBody := extractSQL(data)
	slog.Debug("client to server", slog.Int("bytes", len(data)), slog.String("data", sanitize(sqlBody)))

	req := &queryRequest{
		data:         data,
		ctx:          ctx,
		sessionID:    sessionID,
		sqlBody:      sqlBody,
		action:       classifyAction(data), // 1 度だけ呼び出す (以前は 13 箇所で再計算)
		queryPreview: audit.TruncateQuery(sanitize(sqlBody), 500),
	}

	// フェーズ 1: Break-Glass 緊急バイパス
	if r := a.handleBreakGlass(req); r.handled {
		return r.result, r.err
	}

	// フェーズ 2: ポリシー判定 (deny / auto-approve / passthrough)
	if r := a.evaluatePolicy(req); r.handled {
		return r.result, r.err
	}

	// フェーズ 3: 破壊的クエリの承認フロー (AI 分析 + pending 登録 + 承認待ち)
	return a.runApprovalFlow(req)
}

// handleBreakGlass は Break-Glass セッションがアクティブなら全ルールをバイパスする。
// S-11: scope 指定がある場合は、現在の (user, database) から scope key を組み立てて照合。
// scope 未指定セッション (["*"] or 空) なら従来通り全バイパス。
//
// ENTITLEMENTS-4-B: heartbeat downgrade で FeatureBreakGlass が剥がれた場合、
// 既存の break-glass session が TTL 内であっても proxy hot path で bypass を
// 即停止する。これがないと /breakglass/* API は 403 になる一方で SQL は
// session TTL まで bypass され続ける security violation になる。
func (a *ApprovalInterceptor) handleBreakGlass(req *queryRequest) phaseResult {
	if a.breakGlass == nil {
		return phaseResult{}
	}
	if !a.isFeatureEnabledLive(license.FeatureBreakGlass) {
		return phaseResult{}
	}
	scopeKeys := buildBreakGlassScopeKeys(req.ctx)
	if !a.breakGlass.IsActiveForScope(scopeKeys...) {
		return phaseResult{}
	}
	a.breakGlass.IncrementQueryCount()
	// OSS-SPLIT PR4a: 具象 *breakglass.Session を proxy に持ち込まないよう、
	// proxy が読んでいた Scopes だけを返す seam method を使う。元コードの
	// `sess := GetSession(); if sess != nil { activeScopes = sess.Scopes }` と
	// 等価 (nil session → nil scopes)。
	activeScopes := a.breakGlass.GetSessionScopes()
	slog.Warn("break-glass query bypassed",
		slog.String("user", req.ctx.DBUser),
		slog.String("database", req.ctx.Database),
		slog.String("query", req.queryPreview),
		slog.Any("session_scopes", activeScopes),
		slog.Any("query_scope_keys", scopeKeys))
	a.logAudit(audit.Entry{
		ID: mustSecureIDForAudit(), EventType: audit.EventBreakGlass,
		DBUser: req.ctx.DBUser, Database: req.ctx.Database,
		Query: req.queryPreview, Approver: "break_glass", Decision: "allow",
	})
	a.emitEvent("query.break_glass", map[string]interface{}{
		"user": req.ctx.DBUser, "query": req.queryPreview,
		"session_scopes":   activeScopes,
		"query_scope_keys": scopeKeys,
	})
	return phaseResult{handled: true, result: req.data, err: nil}
}

// evaluatePolicy は RBAC ポリシー判定を行う。
// 結果に応じて即 deny / auto-approve / passthrough いずれかで短絡 return するか、
// DecisionRequireHuman の場合は handled=false を返して呼び出し側が次の phase に進む。
func (a *ApprovalInterceptor) evaluatePolicy(req *queryRequest) phaseResult {
	// ポリシーエンジンによる判定
	if a.policy != nil && req.ctx.DBUser != "" {
		decision := a.policy.EvaluateWithQuery(req.ctx.DBUser, req.action, sanitize(req.sqlBody))

		switch decision {
		case auth.DecisionDeny:
			slog.Warn("policy denied",
				slog.String("user", req.ctx.DBUser),
				slog.String("action", string(req.action)))
			a.logAudit(audit.Entry{
				ID: mustSecureIDForAudit(), EventType: audit.EventPolicyDeny,
				DBUser: req.ctx.DBUser, Database: req.ctx.Database,
				Query: req.queryPreview, Approver: "policy", Decision: "deny",
			})
			a.emitEvent("query.policy_denied", map[string]interface{}{
				"user": req.ctx.DBUser, "action": string(req.action), "query": req.queryPreview,
			})
			if a.metrics != nil {
				a.metrics.IncQueriesTotal(map[string]string{
					"user": req.ctx.DBUser, "action": string(req.action), "decision": "deny",
				})
				a.metrics.IncPolicyDecisions(map[string]string{
					"decision": "deny", "role": string(a.policy.GetRole(req.ctx.DBUser)),
				})
			}
			return phaseResult{handled: true, result: nil, err: fmt.Errorf("query denied by policy for user %s (action=%s)", req.ctx.DBUser, req.action)}
		case auth.DecisionAutoApprove:
			slog.Info("policy auto-approved",
				slog.String("user", req.ctx.DBUser),
				slog.String("action", string(req.action)))
			a.logAudit(audit.Entry{
				ID: mustSecureIDForAudit(), EventType: audit.EventPolicyAllow,
				DBUser: req.ctx.DBUser, Database: req.ctx.Database,
				Query: req.queryPreview, Approver: "policy", Decision: "allow",
			})
			a.emitEvent("query.auto_approved", map[string]interface{}{
				"user": req.ctx.DBUser, "action": string(req.action), "query": req.queryPreview,
			})
			if a.metrics != nil {
				a.metrics.IncQueriesTotal(map[string]string{
					"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
				})
				a.metrics.IncPolicyDecisions(map[string]string{
					"decision": "allow", "role": string(a.policy.GetRole(req.ctx.DBUser)),
				})
			}
			return phaseResult{handled: true, result: req.data, err: nil}
		case auth.DecisionRequireHuman:
			// 次の phase に進む
			return phaseResult{}
		}
	} else if !req.isDestructive() {
		// ポリシーなし + 非破壊的 -> パススルー
		a.logAudit(audit.Entry{
			ID: mustSecureIDForAudit(), EventType: audit.EventPassthrough,
			DBUser: req.ctx.DBUser, Database: req.ctx.Database,
			Query: req.queryPreview, Approver: "", Decision: "allow",
		})
		if a.metrics != nil {
			a.metrics.IncQueriesTotal(map[string]string{
				"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
			})
		}
		return phaseResult{handled: true, result: req.data, err: nil}
	}

	// policy != nil で dbUser == "" かつ 非破壊的なケースもカバーする (DecisionRequireHuman fall-through 時の分岐)。
	if a.policy == nil && !req.isDestructive() {
		a.logAudit(audit.Entry{
			ID: mustSecureIDForAudit(), EventType: audit.EventPassthrough,
			DBUser: req.ctx.DBUser, Database: req.ctx.Database,
			Query: req.queryPreview, Approver: "", Decision: "allow",
		})
		if a.metrics != nil {
			a.metrics.IncQueriesTotal(map[string]string{
				"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
			})
		}
		return phaseResult{handled: true, result: req.data, err: nil}
	}

	return phaseResult{}
}

// aiAnalysisResult は AI 分析の結果を表す。
// autoApproved=true の場合、呼び出し側は即 return する。
type aiAnalysisResult struct {
	autoApproved bool
	riskScore    int
	riskReason   string
}

// runAIAnalysis は AI リスク分析を行い、auto-approve 判定まで含めて結果を返す。
// analyzer 未設定なら何もせず (riskScore=0, autoApproved=false) を返す。
//
// 引数:
//   - aiInput: AI provider へ実際に渡すテキスト。M1-c 修正により呼び出し側で
//     「full SQL を redact してから truncate」した文字列を渡す。境界跨ぎの PII が
//     未 redact で外部送信されるのを防ぐため、ここでは truncate 済みの redacted
//     文字列を受け取り、そのまま AnalyzeSQL に渡す (provider 側の再 sanitize は
//     冪等なので二重でも安全)。
//   - preview: 監査ログ / イベント表示用の preview (PII redaction とは別系統)。
//     AI へは渡さない。
func (a *ApprovalInterceptor) runAIAnalysis(req *queryRequest, id, aiInput, preview string) aiAnalysisResult {
	autoApproveThreshold := ai.DefaultAutoApproveThreshold
	if a.policy != nil && req.ctx.DBUser != "" {
		autoApproveThreshold = a.policy.AutoApproveThreshold(req.ctx.DBUser)
	}

	if a.analyzer == nil {
		return aiAnalysisResult{}
	}

	report, err := a.analyzer.AnalyzeSQL(aiInput)
	if err != nil {
		slog.Error("ai analysis failed",
			slog.String("id", id),
			slog.String("error", err.Error()))
		return aiAnalysisResult{}
	}
	riskScore := report.Score
	riskReason := report.Reason

	// AIスコアの独立検証（プロンプトインジェクション安全弁 / H3 修正）。
	//
	// 旧実装は `riskScore < 10` かつ生 bytes.Contains(DELETE/DROP/TRUNCATE) のみで
	// override していた。これには 2 つの穴があった:
	//   1. しきい値 10 固定 → [10, autoApproveThreshold) の破壊的クエリは override
	//      されず auto-approve(既定 threshold=20)をすり抜ける。
	//   2. UPDATE / ALTER は keyword リストに無く、また生 bytes.Contains は文字列
	//      リテラル内キーワードや難読化に弱い（誤検知/すり抜け両方）。
	//
	// 修正方針:
	//   (a) 判定を決定論的な req.action（classifyAction の結果。文字列リテラル/
	//       コメント/スタック文を考慮済みの fail-safe 分類器）で行う。生 bytes は使わない。
	//   (b) 破壊的（UPDATE/DELETE/DDL=DROP/TRUNCATE/ALTER 等）かつ
	//       riskScore < autoApproveThreshold のときは、score を
	//       max(threshold, 50) 以上へ強制し、必ず人手承認フロー（runApprovalFlow の
	//       残り）に回す。固定 10 をやめ auto-approve しきい値に連動させる。
	if req.isDestructive() && riskScore < autoApproveThreshold {
		forced := autoApproveThreshold
		if forced < 50 {
			forced = 50
		}
		slog.Warn("AI score override: destructive query below auto-approve threshold forced to require human approval",
			slog.String("id", id),
			slog.String("action", string(req.action)),
			slog.Int("original_score", riskScore),
			slog.Int("overridden_score", forced),
			slog.Int("threshold", autoApproveThreshold),
		)
		riskScore = forced
		report.Score = forced
		riskReason = riskReason + " [score overridden by safety check: destructive action]"
	}

	if report.ShouldAutoApprove(autoApproveThreshold) {
		slog.Info("ai auto-approved",
			slog.String("id", id),
			slog.Int("score", report.Score),
			slog.String("reason", report.Reason),
			slog.Int("threshold", autoApproveThreshold))
		a.logAudit(audit.Entry{
			ID: id, EventType: audit.EventAutoApproved,
			DBUser: req.ctx.DBUser, Database: req.ctx.Database,
			Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
			Approver: "ai", Decision: "allow",
		})
		a.emitEvent("query.auto_approved", map[string]interface{}{
			"id": id, "query": preview, "user": req.ctx.DBUser,
			"risk_score": riskScore, "risk_reason": riskReason,
		})
		if a.metrics != nil {
			a.metrics.IncQueriesTotal(map[string]string{
				"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
			})
		}
		return aiAnalysisResult{autoApproved: true, riskScore: riskScore, riskReason: riskReason}
	}

	return aiAnalysisResult{autoApproved: false, riskScore: riskScore, riskReason: riskReason}
}

// runApprovalFlow は破壊的クエリ (または RequireHuman) の承認フローを実行する。
// AI 分析 -> pending 登録 -> 承認待ち (local/remote/timeout) まで一貫して扱う。
// AI が auto-approve した場合はこの関数内で短絡 return する。
func (a *ApprovalInterceptor) runApprovalFlow(req *queryRequest) ([]byte, error) {
	id, err := generateSecureID()
	if err != nil {
		// crypto/rand 失敗時は fail-closed でクエリを拒否する
		slog.Error("failed to generate secure ID for pending request", slog.String("error", err.Error()))
		return nil, fmt.Errorf("failed to generate request ID: %w", err)
	}

	preview := sanitize(req.sqlBody)
	if len(preview) > 200 {
		preview = preview[:200]
	}

	// M1-c: AI へ渡すテキストは「full SQL を redact してから truncate」する。
	aiInput := buildAIInput(req.sqlBody)

	// AIリスク分析 (閾値はポリシーから取得)
	aiResult := a.runAIAnalysis(req, id, aiInput, preview)
	if aiResult.autoApproved {
		return req.data, nil
	}

	return a.processApprovalFlow(req, id, preview, aiResult.riskScore, aiResult.riskReason)
}

// processApprovalFlow は AI 分析済みの pending request を登録し、承認を待つ。
// pending queue full / state store 同期 / notification 送信 / resolution 待ち (local or remote or timeout) を処理する。
func (a *ApprovalInterceptor) processApprovalFlow(req *queryRequest, id, preview string, riskScore int, riskReason string) ([]byte, error) {
	// 判定理由を構築
	explanation := &DecisionExplanation{
		Action:           string(req.action),
		Decision:         "require_human",
		RiskScore:        riskScore,
		RiskReason:       riskReason,
		RequiresApproval: true,
		DBUser:           req.ctx.DBUser,
		Database:         req.ctx.Database,
	}
	if a.policy != nil && req.ctx.DBUser != "" {
		explanation.MatchedPolicies = []string{
			fmt.Sprintf("role:%s action:%s", string(a.policy.GetRole(req.ctx.DBUser)), string(req.action)),
		}
	}

	pending := &PendingRequest{
		ID:          id,
		Query:       preview,
		DBUser:      req.ctx.DBUser,
		CreatedAt:   time.Now(),
		RiskScore:   riskScore,
		RiskReason:  riskReason,
		Explanation: explanation,
		resultCh:    make(chan bool, 1),
	}

	// Cross-node resolution channel: Subscribe BEFORE SetPending to avoid lost wakeup.
	// R-03: Subscribe ctx は setup 用なので短い timeout を baseCtx から派生させる。
	// 返却される (ch, cancel) は subscribe 自体の lifetime を管理する。
	var remoteCh <-chan string
	var remoteCancel func()
	if a.stateStore != nil {
		subCtx, subCancel := a.stateOpContext()
		ch, cancel, err := a.stateStore.Subscribe(subCtx, a.resolveChannel(id))
		subCancel()
		if err == nil {
			remoteCh = ch
			remoteCancel = cancel
		}
	}

	// DoS 耐性: pending map の上限チェック。
	// 攻撃者が大量の破壊的クエリで OOM を誘発しないよう、到達時は新規 pending を
	// fail-closed で拒否する（承認待ちに入れない＝クエリは通さない）。
	// 期限切れ entry は reapStalePendingLocked() で GC し、容量を優先的に確保する。
	max := a.pendingMax
	if max <= 0 {
		max = DefaultPendingMax
	}
	a.mu.Lock()
	a.reapStalePendingLocked()
	a.reapResolvedIDsLocked()
	if len(a.pending) >= max {
		a.mu.Unlock()
		if a.metrics != nil {
			a.metrics.IncQueriesTotal(map[string]string{
				"user": req.ctx.DBUser, "action": string(req.action), "decision": "deny",
			})
		}
		if remoteCancel != nil {
			remoteCancel()
		}
		slog.Warn("pending map full: rejecting new request (DoS protection)",
			slog.String("user", req.ctx.DBUser),
			slog.Int("pending_count", max),
			slog.String("query", preview))
		a.logAudit(audit.Entry{
			ID: id, EventType: audit.EventRejected,
			DBUser: req.ctx.DBUser, Database: req.ctx.Database,
			Query: req.queryPreview, RiskScore: riskScore, RiskReason: "pending queue full (DoS protection)",
			Approver: "system", Decision: "deny",
		})
		a.emitEvent("query.rejected", map[string]interface{}{
			"id": id, "query": preview, "user": req.ctx.DBUser,
			"risk_reason": "pending queue full (DoS protection)",
		})
		return nil, fmt.Errorf("queryguard: approval queue full, please retry later (id=%s)", id)
	}
	a.pending[id] = pending
	a.mu.Unlock()

	// 分散ストアに同期（Subscribe 済みなので publish が落ちない）
	// R-03: baseCtx + per-op timeout で派生
	if a.stateStore != nil {
		storeData, _ := json.Marshal(map[string]interface{}{
			"id": id, "query": preview, "db_user": req.ctx.DBUser,
			"risk_score": riskScore, "risk_reason": riskReason,
		})
		setCtx, setCancel := a.stateOpContext()
		err := a.stateStore.SetPending(setCtx, id, storeData, a.timeout+10*time.Second)
		setCancel()
		if err != nil {
			slog.Warn("failed to sync pending to state store", slog.String("id", id), slog.String("error", err.Error()))
		}
	}

	if a.metrics != nil {
		a.metrics.IncPendingRequests()
	}

	defer func() {
		a.mu.Lock()
		if p, ok := a.pending[id]; ok {
			// state を記録してから pending から削除する。
			// 直後に Approve/Reject が再呼び出しされても "already resolved" を返せるようにする。
			a.recordResolvedLocked(id, p.state.Load())
			delete(a.pending, id)
		}
		a.mu.Unlock()
		// 分散ストアからも削除 (R-03: baseCtx 派生 - shutdown 中でもキャンセル可能)
		if a.stateStore != nil {
			delCtx, delCancel := a.stateOpContext()
			err := a.stateStore.DeletePending(delCtx, id)
			delCancel()
			if err != nil {
				slog.Warn("failed to delete pending from state store", slog.String("id", id), slog.String("error", err.Error()))
			}
		}
		if a.metrics != nil {
			a.metrics.DecPendingRequests()
		}
	}()

	slog.Warn("query blocked",
		slog.String("id", id),
		slog.String("user", req.ctx.DBUser),
		slog.String("query", preview))
	// セッション記録: blocked イベント
	if req.sessionID != "" && a.sessionRecorder != nil {
		a.sessionRecorder.Record(req.sessionID, dirSessionClientToServer, []byte(preview), "blocked")
	}
	a.logAudit(audit.Entry{
		ID: id, EventType: audit.EventBlocked,
		DBUser: req.ctx.DBUser, Database: req.ctx.Database,
		Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
		Approver: "", Decision: "",
	})
	a.emitEvent("query.blocked", map[string]interface{}{
		"id": id, "query": preview, "user": req.ctx.DBUser,
		"risk_score": riskScore, "risk_reason": riskReason,
	})
	a.dispatchWebhook("query.blocked", webhookSeverity(riskScore), req.queryPreview, req.ctx.DBUser, req.ctx.Database, riskReason, id, riskScore)

	a.fireNotification(Notification{
		RequestID:  id,
		Query:      preview,
		DBUser:     req.ctx.DBUser,
		RiskScore:  riskScore,
		RiskReason: riskReason,
		ApproveURL: fmt.Sprintf("%s/approve?id=%s", a.getExternalURL(), id),
		RejectURL:  fmt.Sprintf("%s/reject?id=%s", a.getExternalURL(), id),
	})

	// remoteCancel は Subscribe が成功した場合に defer で呼ぶ
	if remoteCancel != nil {
		defer remoteCancel()
	}

	return a.awaitResolution(req, pending, id, preview, riskScore, riskReason, remoteCh)
}

// awaitResolution は pending request の resolution を待つ select-based 待機ループ。
// 次のいずれかの経路で終端する:
//   - local resolve (Approve/Reject API) -> handleLocalResolution
//   - timeout                              -> handleTimeout
//   - remote resolve (Redis Pub/Sub)       -> handleRemoteResolution
func (a *ApprovalInterceptor) awaitResolution(
	req *queryRequest,
	pending *PendingRequest,
	id, preview string,
	riskScore int,
	riskReason string,
	remoteCh <-chan string,
) ([]byte, error) {
	timer := time.NewTimer(a.timeout)
	defer timer.Stop()

	select {
	case approved := <-pending.resultCh:
		return a.handleLocalResolution(req, id, preview, riskScore, riskReason, approved)

	case <-timer.C:
		return a.handleTimeout(req, pending, id, preview, riskScore, riskReason)

	case msg := <-remoteCh:
		return a.handleRemoteResolution(req, pending, id, preview, riskScore, riskReason, msg)
	}
}

// handleLocalResolution は API 経由 (Approve / Reject) の解決を処理する。
func (a *ApprovalInterceptor) handleLocalResolution(
	req *queryRequest,
	id, preview string,
	riskScore int,
	riskReason string,
	approved bool,
) ([]byte, error) {
	if approved {
		slog.Info("query approved",
			slog.String("id", id))
		a.logAudit(audit.Entry{
			ID: id, EventType: audit.EventApproved,
			DBUser: req.ctx.DBUser, Database: req.ctx.Database,
			Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
			Approver: "api", Decision: "allow",
		})
		a.emitEvent("query.approved", map[string]interface{}{
			"id": id, "query": preview, "user": req.ctx.DBUser,
		})
		if a.metrics != nil {
			a.metrics.IncQueriesTotal(map[string]string{
				"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
			})
		}
		if req.sessionID != "" && a.sessionRecorder != nil {
			a.sessionRecorder.Record(req.sessionID, dirSessionClientToServer, []byte(preview), "approved")
		}
		return req.data, nil
	}
	// セッション記録: rejected
	if req.sessionID != "" && a.sessionRecorder != nil {
		a.sessionRecorder.Record(req.sessionID, dirSessionClientToServer, []byte(preview), "rejected")
	}
	slog.Warn("query rejected",
		slog.String("id", id))
	a.logAudit(audit.Entry{
		ID: id, EventType: audit.EventRejected,
		DBUser: req.ctx.DBUser, Database: req.ctx.Database,
		Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
		Approver: "api", Decision: "deny",
	})
	a.emitEvent("query.rejected", map[string]interface{}{
		"id": id, "query": preview, "user": req.ctx.DBUser,
	})
	a.dispatchWebhook("query.rejected", "critical", req.queryPreview, req.ctx.DBUser, req.ctx.Database, riskReason, id, riskScore)
	if a.metrics != nil {
		a.metrics.IncQueriesTotal(map[string]string{
			"user": req.ctx.DBUser, "action": string(req.action), "decision": "deny",
		})
	}
	return nil, fmt.Errorf("query rejected by operator (id=%s)", id)
}

// handleTimeout は timer 発火時のタイムアウト処理。
// CAS race 時は直近の resolve 結果 (channel) を拾って allow/deny 判定する。
func (a *ApprovalInterceptor) handleTimeout(
	req *queryRequest,
	pending *PendingRequest,
	id, preview string,
	riskScore int,
	riskReason string,
) ([]byte, error) {
	// CAS遷移: pending -> timeout。既にapproved/rejectedなら遷移失敗。
	if !pending.state.CompareAndSwap(reqStatePending, reqStateTimeout) {
		// 既にApprove/Rejectが先に遷移済み。channelから結果を取得。
		select {
		case approved := <-pending.resultCh:
			if approved {
				slog.Info("query approved (resolved just before timeout)", slog.String("id", id))
				a.logAudit(audit.Entry{
					ID: id, EventType: audit.EventApproved,
					DBUser: req.ctx.DBUser, Database: req.ctx.Database,
					Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
					Approver: "api", Decision: "allow",
				})
				if a.metrics != nil {
					a.metrics.IncQueriesTotal(map[string]string{
						"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
					})
				}
				return req.data, nil
			}
			// rejected
			a.logAudit(audit.Entry{
				ID: id, EventType: audit.EventRejected,
				DBUser: req.ctx.DBUser, Database: req.ctx.Database,
				Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
				Approver: "api", Decision: "deny",
			})
			if a.metrics != nil {
				a.metrics.IncQueriesTotal(map[string]string{
					"user": req.ctx.DBUser, "action": string(req.action), "decision": "deny",
				})
			}
			return nil, fmt.Errorf("query rejected by operator (id=%s)", id)
		default:
			// channelにまだ値がない（ありえないがフォールバック）
		}
	}
	// セッション記録: timeout
	if req.sessionID != "" && a.sessionRecorder != nil {
		a.sessionRecorder.Record(req.sessionID, dirSessionClientToServer, []byte(preview), "timeout")
	}
	slog.Warn("approval timeout",
		slog.String("id", id),
		slog.Duration("timeout", a.timeout))
	a.logAudit(audit.Entry{
		ID: id, EventType: audit.EventTimeout,
		DBUser: req.ctx.DBUser, Database: req.ctx.Database,
		Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
		Approver: "timeout", Decision: "deny",
	})
	a.emitEvent("query.timeout", map[string]interface{}{
		"id": id, "query": preview, "user": req.ctx.DBUser,
	})
	a.dispatchWebhook("query.timeout", "warning", req.queryPreview, req.ctx.DBUser, req.ctx.Database, riskReason, id, riskScore)
	if a.metrics != nil {
		a.metrics.IncQueriesTotal(map[string]string{
			"user": req.ctx.DBUser, "action": string(req.action), "decision": "deny",
		})
	}
	return nil, fmt.Errorf("query approval timed out (id=%s)", id)
}

// handleRemoteResolution は Redis Pub/Sub 経由の cross-node resolution を処理する。
func (a *ApprovalInterceptor) handleRemoteResolution(
	req *queryRequest,
	pending *PendingRequest,
	id, preview string,
	riskScore int,
	riskReason string,
	msg string,
) ([]byte, error) {
	approved := msg == "approved"
	if approved {
		if pending.state.CompareAndSwap(reqStatePending, reqStateApproved) {
			slog.Info("query approved (remote node)", slog.String("id", id))
			a.logAudit(audit.Entry{
				ID: id, EventType: audit.EventApproved,
				DBUser: req.ctx.DBUser, Database: req.ctx.Database,
				Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
				Approver: "remote", Decision: "allow",
			})
			if a.metrics != nil {
				a.metrics.IncQueriesTotal(map[string]string{
					"user": req.ctx.DBUser, "action": string(req.action), "decision": "allow",
				})
			}
			return req.data, nil
		}
	}
	// rejected via remote
	if pending.state.CompareAndSwap(reqStatePending, reqStateRejected) {
		slog.Warn("query rejected (remote node)", slog.String("id", id))
		a.logAudit(audit.Entry{
			ID: id, EventType: audit.EventRejected,
			DBUser: req.ctx.DBUser, Database: req.ctx.Database,
			Query: req.queryPreview, RiskScore: riskScore, RiskReason: riskReason,
			Approver: "remote", Decision: "deny",
		})
		if a.metrics != nil {
			a.metrics.IncQueriesTotal(map[string]string{
				"user": req.ctx.DBUser, "action": string(req.action), "decision": "deny",
			})
		}
		return nil, fmt.Errorf("query rejected by remote operator (id=%s)", id)
	}
	return nil, fmt.Errorf("query already resolved (id=%s)", id)
}

func (a *ApprovalInterceptor) OnServerToClient(data []byte) ([]byte, error) {
	slog.Debug("server to client", slog.Int("bytes", len(data)), slog.String("data", sanitize(data)))
	return data, nil
}

// ListPending は保留中のリクエスト一覧を返す。
// Simulate は指定されたクエリの判定を side effect なしで実行する。
// pending request を作らない、audit に書かない、notification を送らない。
// AI analysis は呼ぶ（コスト発生するが正確な結果のため）。AI disabled 時は RiskScore: -1。
func (a *ApprovalInterceptor) Simulate(query, dbUser, database string) DecisionExplanation {
	data := []byte(query)
	action := classifyAction(data)
	isDestructive := action == auth.ActionUpdate || action == auth.ActionDelete || action == auth.ActionDDL

	explanation := DecisionExplanation{
		Action:   string(action),
		DBUser:   dbUser,
		Database: database,
	}

	// ポリシー判定
	if a.policy != nil && dbUser != "" {
		decision := a.policy.EvaluateWithQuery(dbUser, action, query)
		explanation.MatchedPolicies = []string{
			fmt.Sprintf("role:%s action:%s", string(a.policy.GetRole(dbUser)), string(action)),
		}

		switch decision {
		case auth.DecisionDeny:
			explanation.Decision = "deny"
			explanation.RequiresApproval = false
			explanation.RiskScore = -1
			return explanation
		case auth.DecisionAutoApprove:
			explanation.Decision = "auto_approved"
			explanation.RequiresApproval = false
			explanation.RiskScore = -1
			return explanation
		case auth.DecisionRequireHuman:
			// 下のAI判定に進む
		}
	} else if !isDestructive {
		explanation.Decision = "allow"
		explanation.RequiresApproval = false
		explanation.RiskScore = -1
		return explanation
	}

	// AI 分析（side effect なし）
	if a.analyzer != nil {
		report, err := a.analyzer.AnalyzeSQL(query)
		if err != nil {
			explanation.RiskScore = -1
			explanation.RiskReason = fmt.Sprintf("AI analysis failed: %v", err)
		} else {
			explanation.RiskScore = report.Score
			explanation.RiskReason = report.Reason

			autoApproveThreshold := ai.DefaultAutoApproveThreshold
			if a.policy != nil && dbUser != "" {
				autoApproveThreshold = a.policy.AutoApproveThreshold(dbUser)
			}

			if report.ShouldAutoApprove(autoApproveThreshold) {
				explanation.Decision = "auto_approved"
				explanation.RequiresApproval = false
				return explanation
			}
		}
	} else {
		explanation.RiskScore = -1
	}

	explanation.Decision = "require_human"
	explanation.RequiresApproval = true
	return explanation
}

func (a *ApprovalInterceptor) ListPending() []*PendingRequest {
	a.mu.RLock()
	defer a.mu.RUnlock()

	result := make([]*PendingRequest, 0, len(a.pending))
	for _, req := range a.pending {
		result = append(result, req)
	}
	return result
}

// acquireDistributedLock は分散ロックを取得する。stateStore 未設定時は常に true。
// persistenceStore sub-component に委譲する (既存 API 維持のためのシム)。
// R-03: baseCtx + per-op timeout で派生し、shutdown 中はすぐ cancel される。
// fail-closed policy: ストアエラー時は false を返す。
func (a *ApprovalInterceptor) acquireDistributedLock(id string) bool {
	if a.persistence != nil {
		lockCtx, lockCancel := a.stateOpContext()
		defer lockCancel()
		ok, err := a.persistence.AcquireLock(lockCtx, id, 30*time.Second)
		if err != nil {
			slog.Warn("distributed lock acquire failed", slog.String("id", id), slog.String("error", err.Error()))
			return false // fail-closed
		}
		return ok
	}
	// Fallback: persistence 未構築 (テスト等で手動構築された場合)
	if a.stateStore == nil {
		return true
	}
	lockCtx, lockCancel := a.stateOpContext()
	defer lockCancel()
	ok, err := a.stateStore.AcquireLock(lockCtx, "resolve-"+id, 30*time.Second)
	if err != nil {
		slog.Warn("distributed lock acquire failed", slog.String("id", id), slog.String("error", err.Error()))
		return false // fail-closed
	}
	return ok
}

// releaseDistributedLock は分散ロックを解放する。
// persistenceStore sub-component に委譲する (既存 API 維持のためのシム)。
// R-03: baseCtx + per-op timeout。
func (a *ApprovalInterceptor) releaseDistributedLock(id string) {
	if a.persistence != nil {
		relCtx, relCancel := a.stateOpContext()
		defer relCancel()
		if err := a.persistence.ReleaseLock(relCtx, id); err != nil {
			slog.Warn("distributed lock release failed", slog.String("id", id), slog.String("error", err.Error()))
		}
		return
	}
	if a.stateStore == nil {
		return
	}
	relCtx, relCancel := a.stateOpContext()
	defer relCancel()
	if err := a.stateStore.ReleaseLock(relCtx, "resolve-"+id); err != nil {
		slog.Warn("distributed lock release failed", slog.String("id", id), slog.String("error", err.Error()))
	}
}

// Approve は指定IDのリクエストを承認する。
// CAS遷移: pending -> approved。既に遷移済みなら何もしない。
// 分散ロックで multi-instance の二重解決を防止する。
// pending map からの削除は onClientToServerWithContext の defer で行われる。
func (a *ApprovalInterceptor) Approve(id string) error {
	if !a.acquireDistributedLock(id) {
		return fmt.Errorf("request is being resolved by another node")
	}
	defer a.releaseDistributedLock(id)

	a.mu.RLock()
	req, ok := a.pending[id]
	a.mu.RUnlock()

	if ok {
		// Local pending request: resolve locally
		if !req.state.CompareAndSwap(reqStatePending, reqStateApproved) {
			return fmt.Errorf("request already resolved (state=%d)", req.state.Load())
		}
		select {
		case req.resultCh <- true:
		default:
		}
	}

	// Publish to remote nodes (even if local request was found, for consistency)
	// R-03: baseCtx + per-op timeout で派生
	if a.stateStore != nil {
		pubCtx, pubCancel := a.stateOpContext()
		_ = a.stateStore.Publish(pubCtx, a.resolveChannel(id), "approved")
		pubCancel()
	}

	if !ok {
		// R-03: pending map に無くても、直近に resolve 済みなら "already resolved" を返す。
		// waiter goroutine の defer が pending から削除するタイミングと二重 Approve/Reject が
		// 競合すると、以前は "pending request not found" を返してしまっていた。
		if state, resolved := a.lookupResolved(id); resolved {
			return fmt.Errorf("request already resolved (state=%d)", state)
		}
		// Not found locally: check if it exists in store (cross-node)
		if a.stateStore != nil {
			getCtx, getCancel := a.stateOpContext()
			_, err := a.stateStore.GetPending(getCtx, id)
			getCancel()
			if err != nil {
				return fmt.Errorf("pending request not found")
			}
			slog.Info("approve published to remote", slog.String("id", id))
			return nil
		}
		return fmt.Errorf("pending request not found")
	}
	return nil
}

// Reject は指定IDのリクエストを却下する。
// CAS遷移: pending -> rejected。既に遷移済みなら何もしない。
// 分散ロックで multi-instance の二重解決を防止する。
// pending map からの削除は onClientToServerWithContext の defer で行われる。
func (a *ApprovalInterceptor) Reject(id string) error {
	if !a.acquireDistributedLock(id) {
		return fmt.Errorf("request is being resolved by another node")
	}
	defer a.releaseDistributedLock(id)

	a.mu.RLock()
	req, ok := a.pending[id]
	a.mu.RUnlock()

	if ok {
		if !req.state.CompareAndSwap(reqStatePending, reqStateRejected) {
			return fmt.Errorf("request already resolved (state=%d)", req.state.Load())
		}
		select {
		case req.resultCh <- false:
		default:
		}
	}

	// R-03: baseCtx + per-op timeout で派生
	if a.stateStore != nil {
		pubCtx, pubCancel := a.stateOpContext()
		_ = a.stateStore.Publish(pubCtx, a.resolveChannel(id), "rejected")
		pubCancel()
	}

	if !ok {
		// R-03: pending map に無くても、直近に resolve 済みなら "already resolved" を返す。
		if state, resolved := a.lookupResolved(id); resolved {
			return fmt.Errorf("request already resolved (state=%d)", state)
		}
		if a.stateStore != nil {
			getCtx, getCancel := a.stateOpContext()
			_, err := a.stateStore.GetPending(getCtx, id)
			getCancel()
			if err != nil {
				return fmt.Errorf("pending request not found")
			}
			slog.Info("reject published to remote", slog.String("id", id))
			return nil
		}
		return fmt.Errorf("pending request not found")
	}
	return nil
}

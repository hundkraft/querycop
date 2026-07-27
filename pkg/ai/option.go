package ai

import (
	"net/url"
	"strings"
	"time"
)

// Options は全LLMクライアント共通の設定値。
type Options struct {
	Endpoint string
	Model    string
	Timeout  time.Duration

	// allowPrivateEndpoint は HTTP クライアントが loopback / private アドレス
	// への接続を許容するかどうか。
	//
	// 既定 (false): SSRF 防御付きの httpx.SafeTransport を使う。外部 provider
	//   (OpenAI / Anthropic / Gemini) はこちら。private-IP への dial をブロック
	//   し、169.254.169.254 (IMDS) 等への到達を防ぐ。
	// true: httpx.LoopbackTransport を使い private 許容。Ollama のように
	//   「正規に localhost へ出ていく」provider だけが使う。ここを明示的に
	//   分離することで「Ollama だけ private 許容」が一目で分かるようにしている。
	//
	// どちらの場合も redirect 追従は http.Client.CheckRedirect (BlockRedirects)
	// で禁止する。テストでは httptest が 127.0.0.1 を listen するため、外部
	// provider のテストでも withAllowPrivateEndpoint() でこれを true にする。
	allowPrivateEndpoint bool

	// SystemPromptFn は AnalyzeSQL のたびに評価され、LLM へ渡す system
	// prompt を返す resolver。ENTITLEMENTS ENT-S1 で導入。per-call で
	// 評価されるので、custom prompt の license gate を runtime
	// (heartbeat downgrade) でも即座に反映できる (QuotaTracker と同じ
	// 設計)。nil の場合は applyOptions が既定 (const SystemPrompt を返す
	// resolver) を入れる。
	SystemPromptFn func() string

	// ModelFn は AnalyzeSQL のたびに評価され、使用するモデル名の
	// override を返す resolver。空文字を返したときは各 client の
	// provider 既定モデルが使われる。ENT-S2 で導入。SystemPromptFn と
	// 同じく per-call 評価なので AdvancedAIProvider の license gate を
	// runtime downgrade でも即座に反映できる。nil の場合は applyOptions
	// が既定 (Model フィールド値を返す resolver) を入れる。
	ModelFn func() string
}

// Option はクライアント設定を変更する関数型。
type Option func(*Options)

// WithSystemPrompt は AnalyzeSQL ごとに system prompt を解決する resolver
// を設定する。bootstrap は「custom prompt が設定済 && FeatureCustomAIPrompt
// が live license で有効」のときだけ custom 値を返し、それ以外は既定の
// const SystemPrompt を返す closure を渡す (build-time + runtime の
// 二層 gate)。ライブラリ埋め込み利用者は任意の resolver を渡せる。
func WithSystemPrompt(fn func() string) Option {
	return func(o *Options) {
		o.SystemPromptFn = fn
	}
}

// WithEndpoint はAPIエンドポイントを設定する。
//
// scheme は http / https のみ許容する。それ以外 (file://, gopher://, 空 scheme
// 等) はここで弾かず applyOptions が無視し、各 client は provider 既定 endpoint に
// フォールバックする (fail-safe: 不正 endpoint で意図しない先へ出ていかない)。
func WithEndpoint(endpoint string) Option {
	return func(o *Options) {
		o.Endpoint = endpoint
	}
}

// withAllowPrivateEndpoint は HTTP クライアントに loopback / private 接続を
// 許容させる内部 option。Ollama (localhost 推論) と、httptest (127.0.0.1) を
// 使う外部 provider のテストでのみ使う。本番の外部 provider は呼ばない。
func withAllowPrivateEndpoint() Option {
	return func(o *Options) {
		o.allowPrivateEndpoint = true
	}
}

// isValidEndpointScheme は endpoint の scheme が http / https かを判定する。
// 空文字 (= endpoint 未指定) は「指定なし」として false ではなく valid 扱いに
// しないため、呼び出し側 (validatedEndpoint) で別途 "" を分岐する。
func isValidEndpointScheme(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u.Host != ""
	default:
		return false
	}
}

// validatedEndpoint は WithEndpoint で渡された endpoint を検証して返す。
//   - "" (未指定): ("", false) を返し、client は provider 既定 endpoint を使う。
//   - scheme が http/https かつ host あり: (endpoint, true)。
//   - それ以外 (不正 scheme / host 無し): ("", false)。無視して既定へフォール
//     バックする (fail-safe)。
func validatedEndpoint(endpoint string) (string, bool) {
	if endpoint == "" {
		return "", false
	}
	if !isValidEndpointScheme(endpoint) {
		return "", false
	}
	return endpoint, true
}

// WithModel はモデル名を設定する (static)。ライブラリ埋め込み利用者向け。
func WithModel(model string) Option {
	return func(o *Options) {
		o.Model = model
	}
}

// WithModelFn は AnalyzeSQL ごとにモデル名 override を解決する resolver を
// 設定する。空文字を返すと provider 既定モデルが使われる。bootstrap は
// 「AI_MODEL が設定済 && FeatureAdvancedAIProvider が live license で有効」
// のときだけ custom モデルを返し、それ以外は "" を返す closure を渡す
// (build-time + runtime の二層 gate)。WithModel より優先される。
func WithModelFn(fn func() string) Option {
	return func(o *Options) {
		o.ModelFn = fn
	}
}

// WithTimeout はHTTPクライアントのタイムアウトを設定する。
func WithTimeout(timeout time.Duration) Option {
	return func(o *Options) {
		o.Timeout = timeout
	}
}

// applyOptions はオプションを適用しデフォルト値を持つOptionsを返す。
func applyOptions(opts []Option) Options {
	o := Options{Timeout: 10 * time.Second}
	for _, opt := range opts {
		opt(&o)
	}
	if o.SystemPromptFn == nil {
		o.SystemPromptFn = func() string { return SystemPrompt }
	}
	if o.ModelFn == nil {
		// Default resolver returns the static Model value (empty unless
		// WithModel was used). Empty → client falls back to its provider
		// default model.
		m := o.Model
		o.ModelFn = func() string { return m }
	}
	return o
}

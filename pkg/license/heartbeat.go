package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LIC-3: Online activation / heartbeat client.
//
// Wowza-style "phone home" check: the running querycop process pings a
// license server every interval (default 24h) with its license id +
// machine fingerprint, and the server replies with either a continuation
// (extended_until) or a revocation. If the server is unreachable the
// process keeps running for `OfflineGrace` (default 7 days) before
// downgrading itself to Community-only.
//
// Why this matters for the closed-source / paid model:
//  1. A leaked license can be revoked centrally. Without a heartbeat
//     a leaked Pro key would work forever.
//  2. The heartbeat carries the machine fingerprint; the server can
//     detect "same license, many hosts".
//  3. The downgrade behavior (revert to Community after grace) means
//     the binary itself does not need to crash -- existing connections
//     keep working, but Pro features stop being enabled until the
//     operator renews. This is friendlier than hard-killing the process
//     and is what enterprise customers expect.
//
// The transport is intentionally pluggable so tests can use a stub
// HTTP server without hitting the public license server.

const (
	// DefaultHeartbeatInterval は heartbeat の標準ポーリング間隔。
	DefaultHeartbeatInterval = 24 * time.Hour
	// DefaultHeartbeatTimeout は 1 ピング当たりの HTTP timeout。
	DefaultHeartbeatTimeout = 30 * time.Second
	// DefaultOfflineGrace は server unreachable 状態がこの期間続いたら
	// Pro 機能を強制ダウングレードする閾値。
	DefaultOfflineGrace = 7 * 24 * time.Hour
)

// HeartbeatRequest はクライアントが heartbeat endpoint に POST する payload。
type HeartbeatRequest struct {
	LicenseID         string `json:"license_id"`
	MachineID         string `json:"machine_id"`
	Tier              string `json:"tier"`
	IsTrial           bool   `json:"is_trial"`
	Version           string `json:"version,omitempty"`  // 任意、binary version
	StartedAt         int64  `json:"started_at"`         // Unix秒、プロセス起動時刻
	HeartbeatSequence uint64 `json:"heartbeat_sequence"` // 0 起源、各 ping で increment
}

// HeartbeatResponse はサーバが返す ack。
//   - Valid=false なら revoked。クライアントは即 Community に降格する。
//   - ExtendedUntil > 0 なら、その Unix秒まで online 検証は省略可能（次の
//     heartbeat はその後でよい、という server hint）。
//   - Reason は revoked/扱いに人間可読の説明（ログ用）。
//
// LOW-AUTH (heartbeat response signing): Seq / Signature は応答の真正性を
// 担保する。Seq はリクエストの HeartbeatSequence をサーバがそのまま echo し
// (リプレイ防止)、Signature は (license_id, machine_id, seq, valid,
// extended_until) の canonical bytes に対する Ed25519 署名 (base64)。
// license server (= license token を署名する SSOT 鍵ペア) が署名し、proxy が
// 同じ公開鍵で検証する。中間者 (MITM / DNS spoof) が偽 valid:true で revoke を
// 握りつぶしたり、偽 valid:false で DoS 降格させるのを防ぐ。
//
//   - Reason は署名対象に **含めない** (人間可読のログ専用、改竄されても
//     セキュリティ判定には影響しない値のため、署名範囲を最小に保つ)。
type HeartbeatResponse struct {
	Valid         bool   `json:"valid"`
	ExtendedUntil int64  `json:"extended_until,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Seq           uint64 `json:"seq,omitempty"` // サーバが echo した HeartbeatSequence (リプレイ防止)
	Signature     string `json:"sig,omitempty"` // base64 Ed25519 署名 (HeartbeatSigningInput に対して)
}

// heartbeatSigDomain は heartbeat 応答署名の domain-separation tag。
// 万一 license server が同じ鍵を別用途 (license token / 別メッセージ) に
// 使い回しても、署名対象の先頭にこの固定タグを置くことで cross-protocol な
// 署名流用を防ぐ。
const heartbeatSigDomain = "querycop:heartbeat-resp:v1"

// HeartbeatSigningInput は heartbeat 応答署名の対象となる canonical bytes を
// 決定論的に組み立てて返す。
//
// 形式: domain tag を含む各フィールドを「8 byte big-endian length-prefix +
// raw bytes」でフレーミングして連結する。単純連結 (例: licenseID+machineID)
// だと "ab"+"c" と "a"+"bc" が衝突しフィールド注入が可能になるため、明示的な
// 長さ前置でフィールド境界を一意に固定する。
//
//	frame(s) = uint64be(len(s)) || s
//	input    = frame(domain) || frame(licenseID) || frame(machineID) ||
//	           uint64be(seq)  || validByte       || int64be(extendedUntil)
//
// validByte は bool を 1 byte (0/1) に固定。extendedUntil は signed int64 を
// そのまま big-endian で 8 byte に書く (負値も決定論的)。seq は 8 byte。
// これらは固定長なので length-prefix なしで連結しても境界は曖昧にならない。
//
// license server (署名側) と proxy (検証側) が **同一実装** を共有するための
// SSOT。この関数の出力フォーマットを変えると両者で breaking になる。
func HeartbeatSigningInput(licenseID, machineID string, seq uint64, valid bool, extendedUntil int64) []byte {
	var buf bytes.Buffer
	writeFramed := func(s string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		buf.Write(lenBuf[:])
		buf.WriteString(s)
	}
	writeFramed(heartbeatSigDomain)
	writeFramed(licenseID)
	writeFramed(machineID)

	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], seq)
	buf.Write(u64[:])

	if valid {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}

	binary.BigEndian.PutUint64(u64[:], uint64(extendedUntil))
	buf.Write(u64[:])

	return buf.Bytes()
}

// SignHeartbeatResponse は resp に Ed25519 署名を付与する (license server 用)。
//
// 呼び出し側は resp.Seq / resp.Valid / resp.ExtendedUntil を **事前に設定済み**
// であること。これらと (licenseID, machineID) から canonical bytes を作り署名し、
// resp.Signature に base64 (std encoding) を格納する。Reason は署名対象外。
//
// licenseID / machineID はサーバが受け取った HeartbeatRequest の値を渡す
// (proxy 側は自分が送った値で検証するため、両者が一致している必要がある)。
func SignHeartbeatResponse(priv ed25519.PrivateKey, licenseID, machineID string, resp *HeartbeatResponse) {
	input := HeartbeatSigningInput(licenseID, machineID, resp.Seq, resp.Valid, resp.ExtendedUntil)
	sig := ed25519.Sign(priv, input)
	resp.Signature = base64.StdEncoding.EncodeToString(sig)
}

// VerifyHeartbeatResponse は resp.Signature が pub による正当な署名かを検証する
// (proxy 用)。licenseID / machineID は proxy が **送信した** 値を渡すこと。
//
// 返り値 true は「この応答は確かに pub の秘密鍵保持者 (= license server) が
// (licenseID, machineID, resp.Seq, resp.Valid, resp.ExtendedUntil) に対して
// 署名したもの」を意味する。pub が無効 / 署名が空 / base64 decode 失敗 /
// ed25519.Verify 失敗のいずれも false (fail-safe)。
//
// 注意: この関数は seq の **一致** までは見ない (呼び出し側が resp.Seq ==
// 送信 seq を別途チェックしてリプレイを弾く)。ここでは「resp.Seq の値に対して
// 正しく署名されているか」だけを保証する。
func VerifyHeartbeatResponse(pub ed25519.PublicKey, licenseID, machineID string, resp *HeartbeatResponse) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	if resp == nil || resp.Signature == "" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return false
	}
	input := HeartbeatSigningInput(licenseID, machineID, resp.Seq, resp.Valid, resp.ExtendedUntil)
	return ed25519.Verify(pub, input, sig)
}

// HeartbeatConfig は HeartbeatClient の設定。
type HeartbeatConfig struct {
	URL          string        // POST 先。空なら client は no-op になる
	Interval     time.Duration // 0 なら DefaultHeartbeatInterval
	Timeout      time.Duration // 0 なら DefaultHeartbeatTimeout
	OfflineGrace time.Duration // 0 なら DefaultOfflineGrace
	HTTPClient   *http.Client  // nil なら独自に Timeout 付きの client を作る
	Version      string        // binary version (build-time inject)

	// AllowInsecureURL は LOW-4 の https 強制を無効化する escape hatch。
	// 既定 false: heartbeat URL は https でなければ拒否する (license id +
	// machine fingerprint を平文で晒さない / 中間者による revoke 偽装を防ぐ)。
	// テスト (httptest は平文 http で listen する) でのみ true にする。
	// 本番ではセットしない。
	AllowInsecureURL bool

	// LicensePublicKeyBase64 は heartbeat 応答署名を検証する Ed25519 公開鍵
	// (base64 std encoding)。license token を検証する鍵と同一 (= license
	// server が token と heartbeat 応答を同じ SSOT 鍵ペアで署名する)。
	//
	// LOW-AUTH: これが空 / decode 失敗の場合、署名検証は常に失敗扱いになり、
	// 応答は信頼されず offline-grace 経路に流れる (fail-safe)。本番では
	// resolveLicensePublicKey() の結果を渡すこと (bootstrap_license.go)。
	LicensePublicKeyBase64 string
}

// DowngradeFunc は heartbeat が revoke / grace 超過を検出した時に
// 呼ばれる。呼び出し側 (cmd/querycop) はここで自身の保持する Status を
// Community に置き換える。
type DowngradeFunc func(reason string)

// HeartbeatClient は license server に periodic ping を投げる goroutine 制御器。
// 1 プロセスに 1 つ。
type HeartbeatClient struct {
	cfg       HeartbeatConfig
	license   string // license_id
	machine   string // machine fingerprint
	tier      string
	isTrial   bool
	startedAt time.Time

	// pubKey は cfg.LicensePublicKeyBase64 を decode した検証鍵。
	// decode 失敗 / 未設定なら nil → 署名検証は常に false (fail-safe)。
	pubKey ed25519.PublicKey

	// 状態
	seq         uint64       // atomic, 各 ping で increment
	lastSuccess atomic.Int64 // Unix秒、最後に valid:true を受け取った時刻
	downgraded  atomic.Bool  // grace 超過 / revoke で true。再起動まで戻らない
	downgradeFn DowngradeFunc

	// goroutine 制御
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewHeartbeatClient は status から identity を抜き出して client を作る。
// status.Valid=false や cfg.URL=="" の場合は noop client (Run しても何もしない)。
func NewHeartbeatClient(status Status, cfg HeartbeatConfig, downgrade DowngradeFunc) *HeartbeatClient {
	licID := ""
	if status.Claims != nil {
		licID = status.Claims.License
	}
	hc := &HeartbeatClient{
		cfg:         cfg,
		license:     licID,
		machine:     MachineFingerprint(),
		tier:        status.Tier,
		isTrial:     status.IsTrial,
		startedAt:   time.Now(),
		downgradeFn: downgrade,
	}
	// LOW-AUTH: 応答署名の検証鍵を一度だけ decode して保持する。
	// decode 失敗 / size 不一致 / 未設定なら pubKey は nil のまま
	// (= 署名検証は常に false → fail-safe で offline-grace 経路へ)。
	if cfg.LicensePublicKeyBase64 != "" {
		if keyBytes, err := base64.StdEncoding.DecodeString(cfg.LicensePublicKeyBase64); err == nil &&
			len(keyBytes) == ed25519.PublicKeySize {
			hc.pubKey = ed25519.PublicKey(keyBytes)
		} else {
			slog.Warn("heartbeat: license public key unusable for response verification; "+
				"responses will not be trusted (offline-grace only)",
				slog.Bool("decode_ok", err == nil))
		}
	}
	hc.lastSuccess.Store(time.Now().Unix()) // 起動直後は "今 success した" 扱い
	return hc
}

// validateHeartbeatURL は heartbeat URL が安全な scheme かを検証する。
//
// LOW-4: heartbeat は license id + machine fingerprint を送り、応答で
// revoke 判定を受け取る。平文 http だと (1) これらが盗聴可能で、(2) 中間者が
// revoke/continuation 応答を偽装できる。したがって https のみ許可する
// (AllowInsecureURL=true のテスト経路を除く)。
func validateHeartbeatURL(rawURL string, allowInsecure bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid heartbeat URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowInsecure {
		// テスト経路: http / https どちらも許す。それ以外の scheme は依然拒否。
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("heartbeat URL scheme %q not allowed (want http/https)", u.Scheme)
		}
		return nil
	}
	if scheme != "https" {
		return fmt.Errorf("heartbeat URL must be https, got scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("heartbeat URL missing host")
	}
	return nil
}

// Start はバックグラウンド goroutine を起動して periodic heartbeat を開始する。
// cfg.URL が空なら何もせず即 return する（=heartbeat 機能 OFF）。
// status.Valid=false (= license なし) でも何もしない。
//
// LOW-4: cfg.URL が https でない (= 安全でない transport) 場合は heartbeat を
// 起動しない。fail-safe: 平文経路で license id を晒すくらいなら、ここで
// 起動を諦めて警告し、別途 offline-grace 経由で降格させる。
func (h *HeartbeatClient) Start() {
	if h == nil || h.cfg.URL == "" {
		return
	}
	if h.license == "" && h.tier == TierCommunity {
		// Community で license id すら無いなら heartbeat する意味なし
		return
	}
	if err := validateHeartbeatURL(h.cfg.URL, h.cfg.AllowInsecureURL); err != nil {
		slog.Error("license heartbeat NOT started: unsafe URL",
			slog.String("url", h.cfg.URL),
			slog.String("error", err.Error()),
			slog.String("hint", "configure an https GATEKEEPER_LICENSE_HEARTBEAT_URL, or set it to 'off' to disable"))
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	interval := h.cfg.Interval
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	grace := h.cfg.OfflineGrace
	if grace <= 0 {
		grace = DefaultOfflineGrace
	}

	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		// 起動 30 秒後に最初の ping を打つ (= プロセス起動の集中爆撃を避ける)
		first := time.NewTimer(30 * time.Second)
		defer first.Stop()
		select {
		case <-ctx.Done():
			return
		case <-first.C:
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			h.pingOnce(ctx, grace)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	slog.Info("license heartbeat started",
		slog.String("url", h.cfg.URL),
		slog.Duration("interval", interval),
		slog.Duration("offline_grace", grace),
		slog.Bool("trial", h.isTrial))
}

// Stop は goroutine を止めて完了を待つ。冪等。
func (h *HeartbeatClient) Stop() {
	if h == nil || h.cancel == nil {
		return
	}
	h.cancel()
	h.wg.Wait()
}

// pingOnce は 1 回 server を叩き、応答に応じて状態を更新する。
// すでに downgraded=true なら何もせず return。
func (h *HeartbeatClient) pingOnce(ctx context.Context, grace time.Duration) {
	if h.downgraded.Load() {
		return
	}

	timeout := h.cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultHeartbeatTimeout
	}
	pingCtx, pingCancel := context.WithTimeout(ctx, timeout)
	defer pingCancel()

	seq := atomic.AddUint64(&h.seq, 1)
	body, _ := json.Marshal(HeartbeatRequest{
		LicenseID:         h.license,
		MachineID:         h.machine,
		Tier:              h.tier,
		IsTrial:           h.isTrial,
		Version:           h.cfg.Version,
		StartedAt:         h.startedAt.Unix(),
		HeartbeatSequence: seq,
	})

	req, err := http.NewRequestWithContext(pingCtx, "POST", h.cfg.URL, bytes.NewReader(body))
	if err != nil {
		// プログラミングエラー扱い、grace 計算に影響しない
		slog.Warn("heartbeat: build request failed", slog.String("error", err.Error()))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Querycop-Heartbeat/"+h.cfg.Version)

	client := h.cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			// LOW-4: redirect 追従を禁止する。攻撃者/誤設定の license server が
			// 302 で内部アドレスや平文 http へ誘導するのを防ぐ。
			// http.ErrUseLastResponse で追従せず直近レスポンスを返す
			// (3xx は下の StatusCode != 200 で offline-grace 扱いになる)。
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		h.checkOfflineGrace(grace, err.Error())
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		h.checkOfflineGrace(grace, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}

	var hb HeartbeatResponse
	if err := json.Unmarshal(respBody, &hb); err != nil {
		h.checkOfflineGrace(grace, "malformed response")
		return
	}

	// LOW-AUTH: 応答の真正性を検証する。fail-safe — 検証に失敗した応答は
	// valid:true (revoke 握りつぶし) も valid:false (DoS 降格) も一切信頼せず、
	// server unreachable と同じ offline-grace 経路に流す。これにより MITM /
	// DNS spoof による偽造応答では revocation を無効化も降格もできない。
	//
	//   (a) Ed25519 署名が proxy 保持の license 公開鍵で検証できること
	//   (b) resp.Seq が今回送った seq と一致すること (リプレイ防止 —
	//       古い valid:true 応答の再送で revoke を握りつぶせないように)
	//
	// h.machine / h.license は送信値そのもの。署名対象に同じ値を使う。
	if h.pubKey == nil {
		h.checkOfflineGrace(grace, "no license public key to verify heartbeat signature")
		return
	}
	if !VerifyHeartbeatResponse(h.pubKey, h.license, h.machine, &hb) {
		// 署名なし / 不正署名 / 鍵不一致。偽造の疑い。信頼しない。
		slog.Warn("heartbeat response signature INVALID; not trusting response (treated as offline)",
			slog.Uint64("seq", seq),
			slog.Bool("response_valid_field", hb.Valid))
		h.checkOfflineGrace(grace, "invalid heartbeat response signature")
		return
	}
	if hb.Seq != seq {
		// 署名は正しいが echo された seq が違う = リプレイ (別 ping 用の正規応答)。
		slog.Warn("heartbeat response seq mismatch; possible replay, not trusting response",
			slog.Uint64("sent_seq", seq),
			slog.Uint64("response_seq", hb.Seq))
		h.checkOfflineGrace(grace, "heartbeat response seq mismatch (replay)")
		return
	}

	// ここまで来たら応答は真正かつ fresh。従来どおり valid/extended_until に従う。
	if !hb.Valid {
		// 明示的に revoked。即降格。
		h.triggerDowngrade("license revoked: " + hb.Reason)
		return
	}

	// success: lastSuccess を更新
	h.lastSuccess.Store(time.Now().Unix())
	slog.Debug("heartbeat ok",
		slog.Uint64("seq", seq),
		slog.Int64("extended_until", hb.ExtendedUntil))
}

// checkOfflineGrace は server unreachable 系のエラー時に呼ぶ。
// grace 期間を超えていれば downgrade、まだなら warn のみ。
func (h *HeartbeatClient) checkOfflineGrace(grace time.Duration, reason string) {
	last := time.Unix(h.lastSuccess.Load(), 0)
	since := time.Since(last)
	if since > grace {
		h.triggerDowngrade(fmt.Sprintf("offline grace exceeded (%s since last success): %s",
			since.Truncate(time.Second), reason))
		return
	}
	slog.Warn("heartbeat failed (within offline grace)",
		slog.String("reason", reason),
		slog.Duration("since_last_success", since),
		slog.Duration("grace", grace))
}

// triggerDowngrade は冪等。downgradeFn を 1 度だけ呼ぶ。
func (h *HeartbeatClient) triggerDowngrade(reason string) {
	if h.downgraded.Swap(true) {
		return // 既に降格済み
	}
	slog.Warn("license downgrade triggered", slog.String("reason", reason))
	if h.downgradeFn != nil {
		h.downgradeFn(reason)
	}
}

// IsDowngraded は heartbeat が降格を発動したかどうか。テスト / status endpoint 用。
func (h *HeartbeatClient) IsDowngraded() bool {
	if h == nil {
		return false
	}
	return h.downgraded.Load()
}

// LastSuccess は最後に valid:true を受け取った時刻。テスト / status endpoint 用。
func (h *HeartbeatClient) LastSuccess() time.Time {
	if h == nil {
		return time.Time{}
	}
	return time.Unix(h.lastSuccess.Load(), 0)
}

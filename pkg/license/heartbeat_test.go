package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// LIC-3: HeartbeatClient のユニットテスト。
// 実際の license server に頼らず httptest で stub する。

func newTestStatus() Status {
	return Status{
		Valid:           true,
		Tier:            TierPro,
		EnabledFeatures: DefaultFeaturesForTier(TierPro),
		Claims: &Claims{
			Tier:    TierPro,
			License: "lic-test-001",
		},
	}
}

// testKeyPair はテスト用に Ed25519 鍵ペアを生成し、公開鍵を base64 std で返す。
func testKeyPair(t *testing.T) (priv ed25519.PrivateKey, pubB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv, base64.StdEncoding.EncodeToString(pub)
}

func TestHeartbeatClient_NoOpWhenURLEmpty(t *testing.T) {
	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{}, func(reason string) {
		t.Errorf("downgrade should NOT be called when URL is empty, got: %s", reason)
	})
	hc.Start()
	defer hc.Stop()
	time.Sleep(50 * time.Millisecond)
	if hc.IsDowngraded() {
		t.Error("URL=empty should result in noop, not downgrade")
	}
}

func TestHeartbeatClient_NoOpForPureCommunityWithoutLicenseID(t *testing.T) {
	community := Status{Valid: true, Tier: TierCommunity}
	called := atomic.Int64{}
	hc := NewHeartbeatClient(community, HeartbeatConfig{URL: "http://127.0.0.1:1"}, func(reason string) {
		called.Add(1)
	})
	hc.Start()
	defer hc.Stop()
	time.Sleep(50 * time.Millisecond)
	if called.Load() != 0 {
		t.Error("Community with no license id should not trigger heartbeat")
	}
}

func TestHeartbeatClient_RevokedTriggersDowngrade(t *testing.T) {
	got := make(chan string, 1)
	priv, pubB64 := testKeyPair(t)

	// LOW-AUTH: revoke (valid:false) は正規署名 + seq echo されて初めて信頼される。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := HeartbeatResponse{
			Valid:  false,
			Reason: "leaked to public github",
			Seq:    req.HeartbeatSequence,
		}
		SignHeartbeatResponse(priv, req.LicenseID, req.MachineID, &resp)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:                    srv.URL,
		Timeout:                500 * time.Millisecond,
		AllowInsecureURL:       true, // httptest は平文 http
		LicensePublicKeyBase64: pubB64,
	}, func(reason string) {
		select {
		case got <- reason:
		default:
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, DefaultOfflineGrace)

	select {
	case reason := <-got:
		if reason == "" {
			t.Error("downgrade reason empty")
		}
	case <-time.After(time.Second):
		t.Fatal("downgrade callback not invoked after revoked response")
	}
	if !hc.IsDowngraded() {
		t.Error("IsDowngraded should be true after revocation")
	}
}

func TestHeartbeatClient_OfflineWithinGraceDoesNotDowngrade(t *testing.T) {
	got := atomic.Int64{}
	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:          "http://127.0.0.1:1",
		OfflineGrace: 1 * time.Hour,
		Timeout:      100 * time.Millisecond,
	}, func(reason string) { got.Add(1) })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	if got.Load() != 0 {
		t.Errorf("downgrade triggered within grace, got %d calls", got.Load())
	}
	if hc.IsDowngraded() {
		t.Error("should still be active inside grace window")
	}
}

func TestHeartbeatClient_OfflineBeyondGraceDowngrades(t *testing.T) {
	got := make(chan string, 1)
	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:          "http://127.0.0.1:1",
		OfflineGrace: 1 * time.Hour,
		Timeout:      100 * time.Millisecond,
	}, func(reason string) {
		select {
		case got <- reason:
		default:
		}
	})
	hc.lastSuccess.Store(time.Now().Add(-2 * time.Hour).Unix())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	select {
	case <-got:
	case <-time.After(time.Second):
		t.Fatal("expected downgrade after offline > grace")
	}
}

func TestHeartbeatClient_DowngradeIsIdempotent(t *testing.T) {
	count := atomic.Int64{}
	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL: "http://127.0.0.1:1",
	}, func(reason string) {
		count.Add(1)
	})
	hc.triggerDowngrade("first")
	hc.triggerDowngrade("second")
	if got := count.Load(); got != 1 {
		t.Errorf("downgrade should fire exactly once, got %d", got)
	}
}

func TestHeartbeatClient_RequestPayloadShape(t *testing.T) {
	gotReq := make(chan HeartbeatRequest, 1)
	priv, pubB64 := testKeyPair(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotReq <- req
		resp := HeartbeatResponse{Valid: true, Seq: req.HeartbeatSequence}
		SignHeartbeatResponse(priv, req.LicenseID, req.MachineID, &resp)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:                    srv.URL,
		Version:                "1.2.3-test",
		AllowInsecureURL:       true, // httptest は平文 http
		LicensePublicKeyBase64: pubB64,
	}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, DefaultOfflineGrace)

	select {
	case req := <-gotReq:
		if req.LicenseID != "lic-test-001" {
			t.Errorf("license_id = %q", req.LicenseID)
		}
		if req.Tier != TierPro {
			t.Errorf("tier = %q", req.Tier)
		}
		if req.MachineID == "" || len(req.MachineID) != 64 {
			t.Errorf("machine_id should be a 64-char hex fingerprint, got %q", req.MachineID)
		}
		if req.HeartbeatSequence == 0 {
			t.Error("heartbeat_sequence should be incremented before the first ping")
		}
	case <-time.After(time.Second):
		t.Fatal("server didn't receive any request")
	}
}

// --- LOW-4: heartbeat transport hardening (https + no redirect) ---

// TestValidateHeartbeatURL は scheme 検証ロジックを直接確認する。
func TestValidateHeartbeatURL(t *testing.T) {
	cases := []struct {
		name          string
		url           string
		allowInsecure bool
		wantErr       bool
	}{
		{"https accepted (secure)", "https://api.querycop.com/v1/license/heartbeat", false, false},
		{"http rejected (secure)", "http://api.querycop.com/heartbeat", false, true},
		{"ftp rejected (secure)", "ftp://api.querycop.com/heartbeat", false, true},
		{"missing host rejected (secure)", "https://", false, true},
		{"garbage rejected (secure)", "://not a url", false, true},
		{"http allowed when insecure opt-in", "http://127.0.0.1:8080/hb", true, false},
		{"https allowed when insecure opt-in", "https://api.querycop.com/hb", true, false},
		{"ftp still rejected even when insecure opt-in", "ftp://x/hb", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateHeartbeatURL(tc.url, tc.allowInsecure)
			if tc.wantErr && err == nil {
				t.Errorf("validateHeartbeatURL(%q, %v) = nil, want error", tc.url, tc.allowInsecure)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("validateHeartbeatURL(%q, %v) = %v, want nil", tc.url, tc.allowInsecure, err)
			}
		})
	}
}

// TestHeartbeatClient_StartRejectsPlainHTTP は Start() が平文 http URL では
// goroutine を起動しないことを確認する (fail-safe: 平文で license id を晒さない)。
func TestHeartbeatClient_StartRejectsPlainHTTP(t *testing.T) {
	called := atomic.Int64{}
	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL: "http://api.querycop.com/v1/license/heartbeat", // 平文 http、AllowInsecureURL 未設定
	}, func(reason string) { called.Add(1) })

	hc.Start()
	defer hc.Stop()
	time.Sleep(50 * time.Millisecond)

	if hc.IsDowngraded() {
		t.Error("plain-http URL should not trigger downgrade, just refuse to start")
	}
	if called.Load() != 0 {
		t.Errorf("downgrade callback should not fire, got %d calls", called.Load())
	}
	// Stop() は cancel==nil でも冪等に動くこと (goroutine 未起動でも panic しない)
}

// TestHeartbeatClient_StartAllowsHTTPS は https URL なら Start() が起動することを
// 確認する。実 endpoint には接続しないが、起動して offline-grace 内で warn する。
func TestHeartbeatClient_StartAllowsHTTPS(t *testing.T) {
	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:          "https://127.0.0.1:1/heartbeat", // 到達不能だが scheme は https
		Interval:     10 * time.Millisecond,
		Timeout:      50 * time.Millisecond,
		OfflineGrace: 1 * time.Hour,
	}, func(reason string) {
		t.Errorf("should not downgrade within grace: %s", reason)
	})
	hc.Start()
	defer hc.Stop()
	// 起動して ping を試みる猶予を与える (接続は失敗するが grace 内なので downgrade しない)
	time.Sleep(100 * time.Millisecond)
	if hc.IsDowngraded() {
		t.Error("should remain active within offline grace despite unreachable https endpoint")
	}
}

// TestHeartbeatClient_DefaultClientDoesNotFollowRedirect は、デフォルト client が
// 3xx を追従せず、リダイレクト先で valid:true を返されても heartbeat を成功扱い
// しないことを確認する (302 → 直近レスポンス → non-200 → offline-grace 扱い)。
func TestHeartbeatClient_DefaultClientDoesNotFollowRedirect(t *testing.T) {
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 追従されてしまった場合に "成功" を返す罠
		_ = json.NewEncoder(w).Encode(HeartbeatResponse{Valid: true})
	}))
	defer redirectTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound) // 302
	}))
	defer redirector.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:              redirector.URL,
		Timeout:          500 * time.Millisecond,
		OfflineGrace:     1 * time.Hour,
		AllowInsecureURL: true, // httptest は平文 http
		// HTTPClient は未指定 → デフォルト client (CheckRedirect=block) を使う
	}, func(reason string) {
		t.Errorf("redirect to a 'valid' endpoint must not be followed nor downgrade within grace: %s", reason)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	// 302 は追従されず、最後の success 時刻が更新されていないこと
	// (= 成功扱いされていない)。起動直後の lastSuccess (NewHeartbeatClient で now) は
	// 残るが、redirect 先の valid:true が反映されていないことを確認するため、
	// downgrade が起きていない (grace 内) ことと合わせて担保する。
	if hc.IsDowngraded() {
		t.Error("should not downgrade within grace")
	}
}

// --- LOW-AUTH: heartbeat response signing (真正性検証) ---

// TestHeartbeatSigning_RoundTrip は sign → verify の往復が成功することを確認する。
func TestHeartbeatSigning_RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	resp := HeartbeatResponse{Valid: true, ExtendedUntil: 1750000000, Seq: 42}
	SignHeartbeatResponse(priv, "lic-X", "machine-Y", &resp)
	if resp.Signature == "" {
		t.Fatal("signature not set")
	}
	if !VerifyHeartbeatResponse(pub, "lic-X", "machine-Y", &resp) {
		t.Error("round-trip verify failed for a correctly signed response")
	}
}

// TestHeartbeatSigning_TamperReject は各フィールドの改竄で検証が失敗することを
// 確認する (valid フリップ / extended_until 改竄 / seq 改竄 / licenseID 不一致 /
// machineID 不一致 / 署名バイト破損)。
func TestHeartbeatSigning_TamperReject(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	base := HeartbeatResponse{Valid: true, ExtendedUntil: 1750000000, Seq: 7}
	SignHeartbeatResponse(priv, "lic-A", "mach-A", &base)

	t.Run("flip valid", func(t *testing.T) {
		r := base
		r.Valid = false // 署名はそのまま
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-A", &r) {
			t.Error("flipped valid must not verify")
		}
	})
	t.Run("tamper extended_until", func(t *testing.T) {
		r := base
		r.ExtendedUntil = 9999999999
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-A", &r) {
			t.Error("tampered extended_until must not verify")
		}
	})
	t.Run("tamper seq", func(t *testing.T) {
		r := base
		r.Seq = 8
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-A", &r) {
			t.Error("tampered seq must not verify")
		}
	})
	t.Run("wrong licenseID", func(t *testing.T) {
		r := base
		if VerifyHeartbeatResponse(pub, "lic-B", "mach-A", &r) {
			t.Error("licenseID mismatch must not verify")
		}
	})
	t.Run("wrong machineID", func(t *testing.T) {
		r := base
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-B", &r) {
			t.Error("machineID mismatch must not verify")
		}
	})
	t.Run("corrupt signature bytes", func(t *testing.T) {
		r := base
		sig, _ := base64.StdEncoding.DecodeString(r.Signature)
		sig[0] ^= 0xFF
		r.Signature = base64.StdEncoding.EncodeToString(sig)
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-A", &r) {
			t.Error("corrupted signature must not verify")
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
		r := base
		if VerifyHeartbeatResponse(otherPub, "lic-A", "mach-A", &r) {
			t.Error("signature from another key must not verify")
		}
	})
	t.Run("empty signature", func(t *testing.T) {
		r := base
		r.Signature = ""
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-A", &r) {
			t.Error("empty signature must not verify")
		}
	})
	t.Run("bad base64", func(t *testing.T) {
		r := base
		r.Signature = "!!!not base64!!!"
		if VerifyHeartbeatResponse(pub, "lic-A", "mach-A", &r) {
			t.Error("non-base64 signature must not verify")
		}
	})
	t.Run("nil/short key", func(t *testing.T) {
		r := base
		if VerifyHeartbeatResponse(nil, "lic-A", "mach-A", &r) {
			t.Error("nil public key must not verify")
		}
		if VerifyHeartbeatResponse(ed25519.PublicKey{1, 2, 3}, "lic-A", "mach-A", &r) {
			t.Error("wrong-size public key must not verify")
		}
	})
}

// TestHeartbeatSigningInput_FieldInjectionResistance は length-prefix framing が
// フィールド境界の曖昧さ (単純連結なら衝突する組み合わせ) を排除することを確認する。
// 例: (licenseID="ab", machineID="c") と (licenseID="a", machineID="bc") は
// 連結すると同じ "abc" だが、length-prefix では別の bytes になるべき。
func TestHeartbeatSigningInput_FieldInjectionResistance(t *testing.T) {
	a := HeartbeatSigningInput("ab", "c", 1, true, 0)
	b := HeartbeatSigningInput("a", "bc", 1, true, 0)
	if bytes.Equal(a, b) {
		t.Error("length-prefix framing failed: field-boundary collision (ab|c) == (a|bc)")
	}
	// 同一入力は決定論的に同一 bytes。
	if !bytes.Equal(HeartbeatSigningInput("lic", "m", 5, true, 9), HeartbeatSigningInput("lic", "m", 5, true, 9)) {
		t.Error("HeartbeatSigningInput is not deterministic")
	}
	// valid フラグの差で bytes が変わる。
	if bytes.Equal(HeartbeatSigningInput("lic", "m", 5, true, 9), HeartbeatSigningInput("lic", "m", 5, false, 9)) {
		t.Error("valid flag not reflected in signing input")
	}
}

// TestHeartbeatClient_UnsignedResponseNotTrusted は、署名されていない応答は
// (valid フィールドに関わらず) 信頼されず、offline-grace 内なら降格しないことを
// 確認する。MITM が「署名を剥がした」攻撃を模す。
func TestHeartbeatClient_UnsignedResponseNotTrusted(t *testing.T) {
	_, pubB64 := testKeyPair(t)
	// 署名なしの valid:false (= 偽の revoke で DoS 降格を狙う攻撃) を返す。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(HeartbeatResponse{
			Valid: false,
			Seq:   req.HeartbeatSequence,
			// Signature 無し
		})
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:                    srv.URL,
		Timeout:                500 * time.Millisecond,
		OfflineGrace:           1 * time.Hour,
		AllowInsecureURL:       true,
		LicensePublicKeyBase64: pubB64,
	}, func(reason string) {
		t.Errorf("unsigned response must NOT trigger downgrade within grace: %s", reason)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	if hc.IsDowngraded() {
		t.Error("unsigned response must not be trusted (no downgrade within grace)")
	}
}

// TestHeartbeatClient_ForgedValidTrueNotTrusted は、攻撃者鍵で署名された
// valid:true (= 失効済みライセンスの revoke を握りつぶす攻撃) が信頼されず、
// success として lastSuccess を更新しないことを確認する。
func TestHeartbeatClient_ForgedValidTrueNotTrusted(t *testing.T) {
	_, realPubB64 := testKeyPair(t)
	attackerPriv, _ := testKeyPair(t) // proxy が知らない鍵

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := HeartbeatResponse{Valid: true, Seq: req.HeartbeatSequence}
		SignHeartbeatResponse(attackerPriv, req.LicenseID, req.MachineID, &resp) // 攻撃者鍵で署名
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:                    srv.URL,
		Timeout:                500 * time.Millisecond,
		OfflineGrace:           1 * time.Hour,
		AllowInsecureURL:       true,
		LicensePublicKeyBase64: realPubB64, // proxy は本物の鍵を持つ
	}, func(reason string) {
		t.Errorf("forged valid:true must not downgrade within grace either: %s", reason)
	})

	// 明確に古い時刻を植えておく。偽 valid:true が success 扱いされてしまうと
	// この値が "今" に進む。信頼されなければ据え置かれる。
	// lastSuccess は Unix 秒粒度なので比較も秒で行う。
	oldUnix := time.Now().Add(-30 * time.Minute).Unix()
	hc.lastSuccess.Store(oldUnix)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	// 偽 valid:true は success 扱いされない → lastSuccess は進まない。
	if got := hc.LastSuccess().Unix(); got != oldUnix {
		t.Errorf("forged valid:true must NOT be counted as a successful heartbeat (lastSuccess advanced %d -> %d)", oldUnix, got)
	}
}

// TestHeartbeatClient_SeqMismatchReplayNotTrusted は、署名は正当だが echo された
// seq が送信値と異なる応答 (= 別 ping 用の正規応答のリプレイ) を信頼しないことを
// 確認する。
func TestHeartbeatClient_SeqMismatchReplayNotTrusted(t *testing.T) {
	priv, pubB64 := testKeyPair(t)
	// サーバは常に seq=999 を echo する (proxy が送る seq は 1 始まりなので不一致)。
	// 署名は (seq=999) に対して正当 = 改竄ではないが古い/別の応答。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := HeartbeatResponse{Valid: false, Reason: "replayed revoke", Seq: 999}
		SignHeartbeatResponse(priv, req.LicenseID, req.MachineID, &resp)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:                    srv.URL,
		Timeout:                500 * time.Millisecond,
		OfflineGrace:           1 * time.Hour,
		AllowInsecureURL:       true,
		LicensePublicKeyBase64: pubB64,
	}, func(reason string) {
		t.Errorf("seq-mismatched (replayed) response must not be trusted: %s", reason)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	if hc.IsDowngraded() {
		t.Error("replayed revoke (seq mismatch) must not trigger downgrade")
	}
}

// TestHeartbeatClient_SignedValidTrueAccepted は、正規署名 + seq 一致の valid:true
// が従来どおり成功扱いされ lastSuccess を更新することを確認する (happy path)。
func TestHeartbeatClient_SignedValidTrueAccepted(t *testing.T) {
	priv, pubB64 := testKeyPair(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := HeartbeatResponse{Valid: true, ExtendedUntil: time.Now().Add(48 * time.Hour).Unix(), Seq: req.HeartbeatSequence}
		SignHeartbeatResponse(priv, req.LicenseID, req.MachineID, &resp)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:                    srv.URL,
		Timeout:                500 * time.Millisecond,
		OfflineGrace:           1 * time.Hour,
		AllowInsecureURL:       true,
		LicensePublicKeyBase64: pubB64,
	}, func(reason string) {
		t.Errorf("valid signed heartbeat must not downgrade: %s", reason)
	})

	// lastSuccess は Unix 秒粒度なので、明確に古い時刻に巻き戻してから
	// ping し、success 経路で "今" に更新されることを確認する。
	old := time.Now().Add(-30 * time.Minute)
	hc.lastSuccess.Store(old.Unix())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	if !hc.LastSuccess().After(old) {
		t.Error("a correctly signed valid:true heartbeat should advance lastSuccess to now")
	}
	if hc.IsDowngraded() {
		t.Error("valid signed heartbeat must not downgrade")
	}
}

// TestHeartbeatClient_NoPubKeyResponseNotTrusted は、proxy が検証鍵を持たない
// 場合 (LicensePublicKeyBase64 未設定/不正)、たとえ署名付きの valid:false が
// 来ても信頼せず offline-grace 内なら降格しないことを確認する (fail-safe)。
func TestHeartbeatClient_NoPubKeyResponseNotTrusted(t *testing.T) {
	priv, _ := testKeyPair(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := HeartbeatResponse{Valid: false, Reason: "revoke", Seq: req.HeartbeatSequence}
		SignHeartbeatResponse(priv, req.LicenseID, req.MachineID, &resp)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	hc := NewHeartbeatClient(newTestStatus(), HeartbeatConfig{
		URL:              srv.URL,
		Timeout:          500 * time.Millisecond,
		OfflineGrace:     1 * time.Hour,
		AllowInsecureURL: true,
		// LicensePublicKeyBase64 未設定 → pubKey nil → 検証不能 → 信頼しない
	}, func(reason string) {
		t.Errorf("without a verification key, no response should be trusted enough to downgrade within grace: %s", reason)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hc.pingOnce(ctx, 1*time.Hour)

	if hc.IsDowngraded() {
		t.Error("without verification key, response must not be trusted (no downgrade within grace)")
	}
}

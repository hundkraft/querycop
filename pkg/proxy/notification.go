package proxy

import (
	"fmt"
	"log/slog"
)

// notificationRouter は通知 (notify / webhook) への依存をまとめる sub-component。
//
// 背景:
//   - ApprovalInterceptor は notifier と webhookDispatcher を複数箇所で直接触っていた
//   - 承認 URL の組み立て (externalURL) も同じ文脈で必要になる
//   - これらを notificationRouter にまとめることで、通知のテストが容易になる
//
// 本 component は ApprovalInterceptor の既存フィールドを参照する軽量 facade。
//
// OSS-SPLIT PR4a: notifier / dispatcher のフィールド型を proxy 内 seam interface
// (Notifier / WebhookSink) に変更し、組み立てる値型も proxy 内の
// notification / webhookPayload に変更した。notify / webhook package は import
// しない。bootstrap 側 adapter が proxy 値型 → package 値型に変換する。
type notificationRouter struct {
	notifier    Notifier    // nil なら通知無効
	dispatcher  WebhookSink // nil なら webhook 無効
	externalURL string      // 空ならデフォルトの localhost:8080
}

// newNotificationRouter は ApprovalInterceptor の構築時に呼ばれる。
func newNotificationRouter(n Notifier, d WebhookSink, externalURL string) *notificationRouter {
	return &notificationRouter{notifier: n, dispatcher: d, externalURL: externalURL}
}

// NotifierEnabled は通知プロバイダーが設定されているか返す。
func (r *notificationRouter) NotifierEnabled() bool {
	return r.notifier != nil
}

// WebhookEnabled は webhook dispatcher が設定されているか返す。
func (r *notificationRouter) WebhookEnabled() bool {
	return r.dispatcher != nil
}

// ExternalURL はベース URL を返す。未設定時はデフォルト値。
func (r *notificationRouter) ExternalURL() string {
	if r.externalURL != "" {
		return r.externalURL
	}
	return "http://localhost:8080"
}

// DispatchWebhook は webhook にイベントを送信する。dispatcher 未設定時は no-op。
func (r *notificationRouter) DispatchWebhook(event, severity, query, dbUser, database, riskReason, requestID string, riskScore int) {
	if r.dispatcher == nil {
		return
	}
	r.dispatcher.Dispatch(WebhookPayload{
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

// SendApprovalRequest は承認待ちリクエストの通知を非同期で送信する。
// notifier 未設定時は no-op。panic は recover して log に残す。
//
// 注: 呼び出し側の goroutine と切り離されているため、エラーはログに残すのみ。
func (r *notificationRouter) SendApprovalRequest(id, preview, dbUser string, riskScore int, riskReason string) {
	if r.notifier == nil {
		return
	}
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("notification panic recovered", slog.Any("panic", rec))
			}
		}()
		n := Notification{
			RequestID:  id,
			Query:      preview,
			DBUser:     dbUser,
			RiskScore:  riskScore,
			RiskReason: riskReason,
			ApproveURL: fmt.Sprintf("%s/approve?id=%s", r.ExternalURL(), id),
			RejectURL:  fmt.Sprintf("%s/reject?id=%s", r.ExternalURL(), id),
		}
		if err := r.notifier.Notify(n); err != nil {
			slog.Error("notification failed",
				slog.String("id", id),
				slog.String("error", err.Error()))
		}
	}()
}

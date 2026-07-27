package proxy

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowNotifier は Notify() で一定時間ブロックする Notifier。
// OSS-SPLIT PR4a: proxy 内 seam (Notifier) を直接実装するよう変更
// (Notify の引数を notify.Notification → proxy.Notification に)。proxy が
// notify package を import しなくなったため。
type slowNotifier struct {
	mu       sync.Mutex
	delay    time.Duration
	count    atomic.Int32
	finished atomic.Int32
}

func (s *slowNotifier) Notify(n Notification) error {
	s.count.Add(1)
	time.Sleep(s.delay)
	s.finished.Add(1)
	return nil
}

// TestApprovalInterceptor_FireNotification_WaitsDuringStop は Stop() が
// in-flight notification の完了を待つことを検証する。
func TestApprovalInterceptor_FireNotification_WaitsDuringStop(t *testing.T) {
	sn := &slowNotifier{delay: 100 * time.Millisecond}
	interceptor := NewApprovalInterceptor(1*time.Second, WithNotifier(sn))
	interceptor.Start()

	interceptor.fireNotification(Notification{RequestID: "test-1"})
	interceptor.fireNotification(Notification{RequestID: "test-2"})

	// Stop() は全 goroutine の完了まで待つべき
	start := time.Now()
	interceptor.Stop()
	elapsed := time.Since(start)

	if sn.finished.Load() != 2 {
		t.Errorf("expected 2 notifications to finish; got %d", sn.finished.Load())
	}
	if elapsed < 90*time.Millisecond {
		t.Errorf("Stop() returned too quickly (%v); expected at least the notifier delay", elapsed)
	}
}

// TestApprovalInterceptor_FireNotification_SkipsAfterStop は Stop() 後に
// fireNotification が新規 goroutine を起動しないことを検証する。
func TestApprovalInterceptor_FireNotification_SkipsAfterStop(t *testing.T) {
	sn := &slowNotifier{delay: 50 * time.Millisecond}
	interceptor := NewApprovalInterceptor(1*time.Second, WithNotifier(sn))
	interceptor.Start()
	interceptor.Stop()

	interceptor.fireNotification(Notification{RequestID: "after-stop"})

	// shutdown 後は count が増えない
	time.Sleep(100 * time.Millisecond)
	if sn.count.Load() != 0 {
		t.Errorf("expected 0 calls after Stop; got %d", sn.count.Load())
	}
}

// TestApprovalInterceptor_FireNotification_TimeoutOnSlow は notifyTimeout
// を小さくした場合に Stop() が無限ブロックせず timeout で抜けることを検証する。
func TestApprovalInterceptor_FireNotification_TimeoutOnSlow(t *testing.T) {
	sn := &slowNotifier{delay: 500 * time.Millisecond}
	interceptor := NewApprovalInterceptor(1*time.Second, WithNotifier(sn))
	interceptor.notifyTimeout = 50 * time.Millisecond
	interceptor.Start()

	interceptor.fireNotification(Notification{RequestID: "slow-1"})

	start := time.Now()
	interceptor.Stop()
	elapsed := time.Since(start)

	// timeout 付近で抜けるはず (notifier の完了を待たない)
	if elapsed > 300*time.Millisecond {
		t.Errorf("Stop() waited too long (%v); expected ~50ms timeout", elapsed)
	}
}

package proxy

import "testing"

// nilSeam is a concrete type satisfying every seam interface, used to prove
// that a typed-nil pointer to it is normalized to a genuine nil field by the
// With* setters (rather than a non-nil interface that would slip past the
// hot path's `if x != nil` guards and panic on call-through). The methods
// must never run in these tests; if they do, the normalization failed.
type nilSeam struct{}

func (*nilSeam) IncConnectionsActive()                           {}
func (*nilSeam) DecConnectionsActive()                           {}
func (*nilSeam) IncConnectionsTotal(map[string]string)           {}
func (*nilSeam) IncPendingRequests()                             {}
func (*nilSeam) DecPendingRequests()                             {}
func (*nilSeam) IncQueriesTotal(map[string]string)               {}
func (*nilSeam) IncPolicyDecisions(map[string]string)            {}
func (*nilSeam) IsActiveForScope(...string) bool                 { return false }
func (*nilSeam) IncrementQueryCount()                            {}
func (*nilSeam) GetSessionScopes() []string                      { return nil }
func (*nilSeam) ShouldMask(string, string) MaskKind              { return maskNone }
func (*nilSeam) MaskValue(v string, _ MaskKind) string           { return v }
func (*nilSeam) StartSession(_, _, _ string) string              { return "" }
func (*nilSeam) Record(string, SessionDirection, []byte, string) {}
func (*nilSeam) EndSession(string)                               {}
func (*nilSeam) Notify(Notification) error                       { return nil }
func (*nilSeam) Dispatch(WebhookPayload)                         {}

// TestWithOptions_NormalizeTypedNil pins the PR4a-review contract: passing a
// typed-nil concrete to any seam With* setter leaves the field a genuine nil,
// not a non-nil interface wrapping a nil pointer. This is the trap a direct
// pkg/proxy embedder hits (cmd/querycop's with*Opt builders only cover the
// official binary).
func TestWithOptions_NormalizeTypedNil(t *testing.T) {
	var tn *nilSeam // typed nil

	ai := NewApprovalInterceptor(0,
		WithNotifier(tn),
		WithMetrics(tn),
		WithBreakGlass(tn),
		WithWebhookDispatcher(tn),
		WithMaskingEngine(tn),
		WithSessionRecorder(tn),
	)

	if ai.notifier != nil {
		t.Error("WithNotifier(typed-nil) left a non-nil interface")
	}
	if ai.metrics != nil {
		t.Error("WithMetrics(typed-nil) left a non-nil interface")
	}
	if ai.breakGlass != nil {
		t.Error("WithBreakGlass(typed-nil) left a non-nil interface")
	}
	if ai.webhookDispatcher != nil {
		t.Error("WithWebhookDispatcher(typed-nil) left a non-nil interface")
	}
	if ai.maskingEngine != nil {
		t.Error("WithMaskingEngine(typed-nil) left a non-nil interface")
	}
	if ai.sessionRecorder != nil {
		t.Error("WithSessionRecorder(typed-nil) left a non-nil interface")
	}
}

// TestNew_NormalizeTypedNilMetrics covers the Config.Metrics path: a struct
// literal carrying a typed-nil Metrics must not panic the connection hot path
// (proxy.go's `if p.config.Metrics != nil`).
func TestNew_NormalizeTypedNilMetrics(t *testing.T) {
	var tn *nilSeam
	p := New(Config{Metrics: tn})
	if p.config.Metrics != nil {
		t.Fatal("New() did not normalize a typed-nil Config.Metrics")
	}
}

// TestWithOptions_RealValueKept is the converse: a real (non-nil) seam value
// must be stored, not dropped.
func TestWithOptions_RealValueKept(t *testing.T) {
	real := &nilSeam{}
	ai := NewApprovalInterceptor(0, WithMetrics(real), WithBreakGlass(real))
	if ai.metrics == nil {
		t.Error("WithMetrics(real) dropped a non-nil value")
	}
	if ai.breakGlass == nil {
		t.Error("WithBreakGlass(real) dropped a non-nil value")
	}
}

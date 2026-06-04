package email

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// LogDispatcher is the "no provider configured" fallback. Used when
// POSTMARK_SERVER_TOKEN is unset (local dev, integration tests that don't
// care about email). Writes one email_log row per attempt with
// status="skipped" — deliverability stays honestly auditable: an operator
// can grep `WHERE status='skipped'` to know what would have gone out.
//
// It logs at WARN per send so a developer looking at proxy logs immediately
// sees "I'd have sent X" without a UI.
type LogDispatcher struct {
	log EmailLog
}

func NewLogDispatcher(log EmailLog) *LogDispatcher {
	return &LogDispatcher{log: log}
}

func (d *LogDispatcher) skip(eventType EventType, to, customerID, why string) {
	slog.Warn("email skipped — no provider configured", "event", eventType, "to", to, "customer", customerID, "why", why)
	_ = d.log.Insert(LogRow{
		ID:         uuid.New().String(),
		CustomerID: customerID,
		EventType:  eventType,
		Recipient:  to,
		Status:     "skipped",
		ErrorText:  why,
	})
}

func (d *LogDispatcher) SendVerification(_ context.Context, userEmail, _ string) {
	d.skip(EventVerification, userEmail, "", "no provider")
}
func (d *LogDispatcher) SendPasswordReset(_ context.Context, userEmail, _ string) {
	d.skip(EventPasswordReset, userEmail, "", "no provider")
}
func (d *LogDispatcher) SendHITLPending(_ context.Context, customerID, _ string, _ HITLRationale, recipients []string) {
	for _, to := range recipients {
		d.skip(EventHITLPending, to, customerID, "no provider")
	}
}
func (d *LogDispatcher) SendHITLResolved(_ context.Context, customerID, _, _, _ string, recipients []string) {
	for _, to := range recipients {
		d.skip(EventHITLResolved, to, customerID, "no provider")
	}
}
func (d *LogDispatcher) SendNewDeviceLogin(_ context.Context, userEmail, _, _ string, _ time.Time) {
	d.skip(EventNewDeviceLogin, userEmail, "", "no provider")
}
func (d *LogDispatcher) SendTamperDetected(_ context.Context, customerID string, _ int64, _, _ string, recipients []string) {
	for _, to := range recipients {
		d.skip(EventTamperDetected, to, customerID, "no provider")
	}
}

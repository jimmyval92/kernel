package email

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// fromAddresses follow ADR-0007 §"From-address strategy". noreply@ for
// automated transactional, security@ for security-relevant alerts (tamper-
// detected, new-device login). Reply-To always lands at support@ or ops@
// so a human reply doesn't get bounced into the noreply mailbox.
const (
	fromNoReply  = "Kernel <noreply@onkernel.ai>"
	fromSecurity = "Kernel Security <security@onkernel.ai>"
	replyTo      = "support@onkernel.ai"
)

// PostmarkDispatcher is the production Dispatcher: every Send* method renders
// the template, fires Postmark async, and writes one email_log row regardless
// of outcome.
//
// The `dashboardURL` is the base used in HITL templates so the operator can
// jump straight to the row in the Log Inspector. Provided at boot (env var
// `DASHBOARD_URL`); ADR-0007 doesn't add a new secret beyond POSTMARK_*.
type PostmarkDispatcher struct {
	client       PostmarkClient
	log          EmailLog
	dashboardURL string
}

// NewPostmarkDispatcher wires the production dispatcher. A nil client (no
// POSTMARK_SERVER_TOKEN configured) is a programming error here — callers
// should detect that condition and use NewLogDispatcher instead, so we never
// have a "looks-like-Postmark, actually a no-op" surprise.
func NewPostmarkDispatcher(client PostmarkClient, log EmailLog, dashboardURL string) *PostmarkDispatcher {
	return &PostmarkDispatcher{client: client, log: log, dashboardURL: dashboardURL}
}

// --- Verification --------------------------------------------------------

func (d *PostmarkDispatcher) SendVerification(ctx context.Context, userEmail, verifyToken string) {
	go d.fire(ctx, fireArgs{
		EventType: EventVerification,
		To:        userEmail,
		From:      fromNoReply,
		Subject:   "Verify your Kernel account",
		Tmpl:      "verification",
		Data: map[string]interface{}{
			"VerifyURL": d.dashboardURL + "/verify?token=" + verifyToken,
		},
	})
}

// --- Password reset ------------------------------------------------------

func (d *PostmarkDispatcher) SendPasswordReset(ctx context.Context, userEmail, resetToken string) {
	go d.fire(ctx, fireArgs{
		EventType: EventPasswordReset,
		To:        userEmail,
		From:      fromNoReply,
		Subject:   "Reset your Kernel password",
		Tmpl:      "password_reset",
		Data: map[string]interface{}{
			"ResetURL": d.dashboardURL + "/reset-password?token=" + resetToken,
		},
	})
}

// --- HITL pending --------------------------------------------------------

func (d *PostmarkDispatcher) SendHITLPending(ctx context.Context, customerID, approvalID string, rationale HITLRationale, recipients []string) {
	hint := rationale.MatchedHint
	// ADR-0007 acceptance: if the rationale doesn't carry a redacted hint,
	// write the generic safe summary — NEVER raw param values.
	if hint == "" && rationale.ControlID != "" {
		hint = "a value matching " + rationale.ControlID + " was detected"
	}
	for _, to := range recipients {
		to := to
		go d.fire(ctx, fireArgs{
			EventType:  EventHITLPending,
			To:         to,
			CustomerID: customerID,
			From:       fromNoReply,
			Subject:    "Kernel — human approval needed",
			Tmpl:       "hitl_pending",
			Data: map[string]interface{}{
				"ApprovalID":   approvalID,
				"CustomerID":   customerID,
				"ControlID":    rationale.ControlID,
				"Layer":        rationale.Layer,
				"MatchedHint":  hint,
				"DashboardURL": d.dashboardURL + "/dashboard/approvals",
			},
		})
	}
}

// --- HITL resolved -------------------------------------------------------

func (d *PostmarkDispatcher) SendHITLResolved(ctx context.Context, customerID, approvalID, decision, reason string, recipients []string) {
	for _, to := range recipients {
		to := to
		go d.fire(ctx, fireArgs{
			EventType:  EventHITLResolved,
			To:         to,
			CustomerID: customerID,
			From:       fromNoReply,
			Subject:    "Kernel — approval " + decision,
			Tmpl:       "hitl_resolved",
			Data: map[string]interface{}{
				"ApprovalID": approvalID,
				"CustomerID": customerID,
				"Decision":   decision,
				"Reason":     reason,
			},
		})
	}
}

// --- New device login ----------------------------------------------------

// SendNewDeviceLogin — ADR-0007 acceptance gate: the template body NEVER
// binds the raw IP, the raw user-agent, or the device fingerprint. ipHint
// must already be in "192.x.x.42" form (caller redacts via
// auth.RedactIPForEmail); deviceFingerprint goes only to the slog forensic
// trail. Future work: persist deviceFingerprint to a `metadata jsonb`
// column on email_log so the forensic trail is queryable post-incident
// (requires a migration; out of scope for the v1 wire).
func (d *PostmarkDispatcher) SendNewDeviceLogin(ctx context.Context, userEmail, deviceFingerprint, ipHint string, when time.Time) {
	slog.Info("email new-device-login fired",
		"recipient", userEmail,
		"fingerprint", deviceFingerprint,
		"ip_hint", ipHint,
	)
	go d.fire(ctx, fireArgs{
		EventType: EventNewDeviceLogin,
		To:        userEmail,
		From:      fromSecurity,
		Subject:   "Kernel — login from a new device",
		Tmpl:      "new_device_login",
		Data: map[string]interface{}{
			"IPHint":       ipHint,
			"When":         when.UTC().Format(time.RFC1123),
			"DashboardURL": d.dashboardURL,
		},
	})
}

// --- Tamper detected -----------------------------------------------------

func (d *PostmarkDispatcher) SendTamperDetected(ctx context.Context, customerID string, badChainSeq int64, expectedHashHex, storedHashHex string, recipients []string) {
	for _, to := range recipients {
		to := to
		go d.fire(ctx, fireArgs{
			EventType:  EventTamperDetected,
			To:         to,
			CustomerID: customerID,
			From:       fromSecurity,
			Subject:    "[URGENT] Kernel audit chain TAMPER DETECTED — " + customerID,
			Tmpl:       "tamper_detected",
			Data: map[string]interface{}{
				"CustomerID":   customerID,
				"BadChainSeq":  badChainSeq,
				"ExpectedHash": expectedHashHex,
				"StoredHash":   storedHashHex,
			},
		})
	}
}

// fireArgs bundles every input a single send needs. Keeps each Send* method
// to a one-liner + the goroutine.
type fireArgs struct {
	EventType  EventType
	To         string
	CustomerID string
	UserID     string
	From       string
	Subject    string
	Tmpl       string
	Data       interface{}
}

// fire renders the template, calls Postmark, and writes the email_log row.
// Always logs the row (success, failed, skipped) so deliverability is auditable.
// Errors are logged + persisted but never propagate — the caller is the HTTP
// handler that already returned.
func (d *PostmarkDispatcher) fire(ctx context.Context, a fireArgs) {
	row := LogRow{
		ID:         uuid.New().String(),
		CustomerID: a.CustomerID,
		UserID:     a.UserID,
		EventType:  a.EventType,
		Recipient:  a.To,
	}

	// No recipient — nothing to do. Still record a skipped row so a missing
	// admin list is visible during ops review.
	if a.To == "" {
		row.Status = "skipped"
		row.ErrorText = "no recipient"
		_ = d.log.Insert(row)
		return
	}

	text, err := renderText(a.Tmpl, a.Data)
	if err != nil {
		row.Status = "failed"
		row.ErrorText = truncateForLog(err.Error())
		_ = d.log.Insert(row)
		slog.Error("email render failed", "event", a.EventType, "err", err)
		return
	}
	html, err := renderHTML(a.Tmpl, a.Data)
	if err != nil {
		row.Status = "failed"
		row.ErrorText = truncateForLog(err.Error())
		_ = d.log.Insert(row)
		slog.Error("email render failed", "event", a.EventType, "err", err)
		return
	}

	msg := PostmarkMessage{
		From:     a.From,
		To:       a.To,
		ReplyTo:  replyTo,
		Subject:  a.Subject,
		HtmlBody: html,
		TextBody: text,
	}

	id, err := d.client.Send(ctx, msg)
	if err != nil {
		row.Status = "failed"
		row.ErrorText = truncateForLog(err.Error())
		_ = d.log.Insert(row)
		slog.Error("email send failed", "event", a.EventType, "to", a.To, "err", err)
		return
	}
	now := time.Now().UTC()
	row.Status = "sent"
	row.SentAt = &now
	row.PostmarkMessageID = id
	_ = d.log.Insert(row)
}

package proxy

// W1.9-F orchestrator. Both REQUIRE_HUMAN paths (handler_agent_action.go
// atomic flow + handler_session.go 3-step legacy flow) call this in a
// non-blocking goroutine after CreatePending succeeds. Fires three
// notification channels in parallel:
//
//   1. Legacy customer webhook (cust.WebhookURL) — POST with HMAC signature.
//      Unchanged from pre-W1.9 behavior.
//   2. Legacy Slack incoming-webhook (cust.SlackWebhookURL) — one-way, no
//      buttons. Preserved for backward compat per Boot-3 in QA's W1.9 test
//      plan. Customers who still use this get the plain message; customers
//      who connect via OAuth get the rich Block Kit message instead.
//   3. NEW: Slack Block Kit with Approve/Reject buttons (W1.9-D). Only
//      fires when the customer has an enabled `customer_integrations` row
//      of kind='slack'. Per ADR-0001 (customer-wide routing for v1), every
//      REQUIRE_HUMAN dispatches when this is set; no per-policy gate.
//
// Each channel runs in its own goroutine so one slow path (Slack outage)
// doesn't delay the others. Errors are audited via EventSlackDispatchFailed
// but never propagate — pending_approvals + the other channels remain
// load-bearing per the fail-open contract.

import (
	"context"
	"log/slog"

	"github.com/onkernel/kernel/internal/approval"
	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/integration"
	"github.com/onkernel/kernel/internal/integration/slack"
)

// dispatchRequireHumanNotifications fans out approval-needed notifications
// across all configured channels for the customer. Always called from a
// goroutine — never blocks the customer's response on Slack.
//
// Callers pass in `agent` (already fetched at REQUIRE_HUMAN time) so we
// don't have to round-trip the agent store again. customerID is the
// authoritative tenant scope; we look up the full Customer for legacy
// webhook URLs.
func (h *ProxyHandler) dispatchRequireHumanNotifications(
	ctx context.Context,
	customerID string,
	agent *identity.Agent,
	pending *approval.Request,
) {
	cust, err := h.CustomerStore.GetCustomer(customerID)
	if err != nil || cust == nil {
		slog.Warn("dispatch: customer lookup failed", "error", err, "customer", customerID, "pending", pending.ID)
		return
	}
	if agent == nil {
		// Defensive: shouldn't happen — REQUIRE_HUMAN branches always have
		// agent in scope from the auth path. Stub so legacy webhook still
		// fires (it only needs pending + cust).
		agent = &identity.Agent{ID: pending.AgentID, Name: "unknown-agent"}
	}

	// Legacy webhook + legacy slack-incoming-webhook (unchanged shapes).
	// Existing NotifService methods take their own non-context timeouts.
	if cust.WebhookURL != "" {
		go func() { h.NotifService.NotifyHITL(cust.WebhookURL, cust.WebhookSecret, pending) }()
	}
	if cust.SlackWebhookURL != "" {
		go func() { h.NotifService.NotifySlack(cust.SlackWebhookURL, pending) }()
	}

	// NEW: Block Kit dispatch via OAuth-installed Slack integration. Bail
	// silently if the customer hasn't connected one — that's the standard
	// disabled state, not an error.
	if h.IntegrationStore == nil || h.SecretEnc == nil {
		return // Slack plumbing not configured on this deploy
	}
	integ, err := h.IntegrationStore.GetEnabled(customerID, integration.KindSlack)
	if err != nil {
		// ErrNotFound is the common case (customer hasn't connected Slack).
		// Log other errors but don't audit — too noisy.
		return
	}
	go h.dispatchSlackBlockKit(ctx, cust, agent, integ, pending)
}

// dispatchSlackBlockKit decrypts the bot token and posts the Block Kit
// message. Bounded by the W1.9 5s context timeout. All failures land as
// EventSlackDispatchFailed audit rows (telemetry) but never block.
func (h *ProxyHandler) dispatchSlackBlockKit(
	parentCtx context.Context,
	cust *customer.Customer,
	agent *identity.Agent,
	integ *integration.Integration,
	pending *approval.Request,
) {
	cfg, err := integration.SlackConfigFromJSON(integ)
	if err != nil {
		slog.Warn("slack dispatch: decode config", "error", err, "customer", cust.ID)
		h.auditSlackFailure(cust, pending, "decode_config", err)
		return
	}
	botToken, err := h.SecretEnc.Decrypt(cfg.BotTokenCiphertext, cfg.BotTokenNonce)
	if err != nil {
		slog.Warn("slack dispatch: decrypt bot token", "error", err, "customer", cust.ID)
		h.auditSlackFailure(cust, pending, "decrypt_token", err)
		return
	}

	// 5s ceiling per the W1.9 briefing rule. Detached from parentCtx because
	// the caller (HTTP handler) likely returned ALREADY — parentCtx may be
	// cancelled. We want best-effort dispatch even after the customer's
	// response is in flight, so use context.Background() with our own
	// timeout. The audit trail is the durable record either way.
	dispatchCtx, cancel := context.WithTimeout(context.Background(), slack.DispatchTimeout)
	defer cancel()
	_ = parentCtx // referenced for future cancellation propagation if needed

	dispatcher := h.SlackDispatcher
	if dispatcher == nil {
		dispatcher = slack.NewDispatcher() // production default
	}

	dispatch := slack.ApprovalDispatch{
		ApprovalID:  pending.ID,
		CustomerID:  cust.ID,
		AgentName:   agent.Name,
		AgentID:     agent.ID,
		Action:      pending.Action,
		Params:      pending.Scope.Params,
		MatchedRule: "", // Engine.EvaluationResult doesn't expose the matched rule today; future enhancement
		ExpiresAt:   pending.ExpiresAt,
	}

	result, err := dispatcher.PostApproval(dispatchCtx, string(botToken), cfg.DefaultChannelID, dispatch)
	if err != nil {
		slog.Warn("slack dispatch: post approval", "error", err, "customer", cust.ID, "pending", pending.ID)
		h.auditSlackFailure(cust, pending, "post_message", err)
		return
	}

	// Success — emit a positive telemetry event so we can dashboard
	// "Slack approvals requested today" + later correlate with callback
	// approve/reject rates.
	audit.Log(audit.AuditEntry{
		Event:            audit.EventSlackApprovalRequested,
		ChainID:          pending.ChainID,
		CustomerID:       cust.ID,
		WorkspaceID:      agent.WorkspaceID,
		AgentID:          agent.ID,
		Action:           pending.Action,
		Result:           "block kit dispatched: channel=" + result.ChannelID + " ts=" + result.MessageTS,
		Tags:             []string{"slack", "approval_requested"},
		RegulatoryAnchor: pending.RegulatoryAnchor,
	})
}

// auditSlackFailure emits a single audit row capturing why Slack dispatch
// failed. Tag set lets QA filter for `slack_timeout`, `slack_5xx`, etc. in
// the future; v1 keeps it coarse.
func (h *ProxyHandler) auditSlackFailure(cust *customer.Customer, pending *approval.Request, stage string, err error) {
	audit.Log(audit.AuditEntry{
		Event:            audit.EventSlackDispatchFailed,
		ChainID:          pending.ChainID,
		CustomerID:       cust.ID,
		AgentID:          pending.AgentID,
		Action:           pending.Action,
		Result:           "slack dispatch failed at " + stage + ": " + err.Error(),
		Tags:             []string{"slack", "dispatch_failed", stage},
		RegulatoryAnchor: pending.RegulatoryAnchor,
	})
}


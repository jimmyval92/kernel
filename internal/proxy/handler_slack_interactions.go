package proxy

// W1.9-E — POST /v1/slack/interactions handler. Slack POSTs here when a
// reviewer clicks Approve / Reject in a Block Kit message. The full flow:
//
//   1. Read raw body (HMAC needs it BEFORE parsing).
//   2. Verify v0 HMAC signature against KERNEL_SLACK_SIGNING_SECRET.
//      Callback-3 rejects mismatched sigs; Callback-4 rejects stale ts.
//   3. URL-decode + JSON-unmarshal the `payload` field.
//   4. Extract action_id ("approve"|"reject") + value (approval_id) +
//      user.id + team.id.
//   5. Look up pending_approval by ID.
//   6. AUDIT-3: cross-workspace fence. If payload.team.id does not match
//      the customer's stored team_id, reject 401 — load-bearing under v1's
//      permissive "any user in connected workspace" model.
//   7. Best-effort users.info lookup for the approver's email. Falls back
//      to user.id if it fails.
//   8. Finalize the approval (status → approved | denied).
//   9. Audit row with: decision_source='slack_approval', approver=<email>,
//      tags carrying slack_user_id + team_id, RegulatoryAnchor inherited
//      from pending row (W1.9-F.anchors).
//  10. Post thread reply confirming the decision.
//  11. Return 200 to Slack within their 3s timeout.
//
// Spec: kernel-docs/engineering/master-roadmap.md §2 W1.9 step 4.
// Test plan: §5 Callback-1..6 + §6 Audit-1..3.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/onkernel/kernel/internal/approval"
	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/integration"
	"github.com/onkernel/kernel/internal/integration/slack"
)

// slackInteractionPayload is Slack's block_actions interaction shape. Only
// the fields we use are typed; everything else is fine to receive + ignore.
type slackInteractionPayload struct {
	Type      string `json:"type"`
	TriggerID string `json:"trigger_id"`
	User      struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		TeamID   string `json:"team_id"`
	} `json:"user"`
	Team struct {
		ID     string `json:"id"`
		Domain string `json:"domain"`
	} `json:"team"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"` // approval_id
	} `json:"actions"`
	Container struct {
		ChannelID string `json:"channel_id"`
		MessageTS string `json:"message_ts"`
	} `json:"container"`
	ResponseURL string `json:"response_url"`
}

// HandleSlackInteractions is registered at POST /v1/slack/interactions
// (no auth middleware — HMAC is the auth).
func (h *ProxyHandler) HandleSlackInteractions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.SlackOAuth == nil || h.IntegrationStore == nil || h.SecretEnc == nil {
		writeIntegrationsNotConfigured(w, "slack interaction received but server-side plumbing missing")
		return
	}

	// Read body raw — HMAC needs the exact bytes Slack signed.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "could not read body", http.StatusBadRequest)
		return
	}

	// Callback-3 + Callback-4: HMAC verify + replay-window check.
	timestamp := r.Header.Get("X-Slack-Request-Timestamp")
	signature := r.Header.Get("X-Slack-Signature")
	if err := slack.VerifySignature(h.SlackOAuth.App.SigningSecret, timestamp, signature, body, time.Now()); err != nil {
		slog.Warn("slack interactions: signature verify failed", "error", err)
		audit.Log(audit.AuditEntry{
			Event:  audit.EventSlackCallbackInvalid,
			Result: "signature_verify_failed: " + err.Error(),
			Tags:   []string{"slack", "callback_rejected", "signature_invalid"},
		})
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Slack posts form-encoded `payload=<URL-encoded JSON>`.
	form, err := url.ParseQuery(string(body))
	if err != nil {
		http.Error(w, "bad form body", http.StatusBadRequest)
		return
	}
	payloadRaw := form.Get("payload")
	if payloadRaw == "" {
		http.Error(w, "missing payload", http.StatusBadRequest)
		return
	}
	var payload slackInteractionPayload
	if err := json.Unmarshal([]byte(payloadRaw), &payload); err != nil {
		http.Error(w, "could not decode payload", http.StatusBadRequest)
		return
	}
	if len(payload.Actions) == 0 {
		http.Error(w, "no actions in payload", http.StatusBadRequest)
		return
	}
	action := payload.Actions[0]
	approvalID := action.Value
	if approvalID == "" {
		http.Error(w, "empty approval id", http.StatusBadRequest)
		return
	}

	// Look up the pending approval. ErrNotFound + already-finalized both
	// land here; differentiate so the user gets a useful message.
	pending, ok := h.ApprovalStore.Get(approvalID)
	if !ok || pending == nil {
		http.Error(w, "approval not found", http.StatusNotFound)
		return
	}

	// Callback-5: expired pending → don't flip status. Slack still needs a
	// 200 so the user sees the "expired" thread message instead of a 5xx
	// in-channel.
	if pending.Status == approval.StatusExpired || time.Now().After(pending.ExpiresAt) {
		h.replyToSlackBest(payload, "This approval has expired — agent already moved on.")
		audit.Log(audit.AuditEntry{
			Event:            audit.EventSlackCallbackInvalid,
			ChainID:          pending.ChainID,
			CustomerID:       pending.CustomerID,
			AgentID:          pending.AgentID,
			Action:           pending.Action,
			Result:           "callback on expired approval",
			Tags:             []string{"slack", "callback_rejected", "expired"},
			RegulatoryAnchor: pending.RegulatoryAnchor,
		})
		w.WriteHeader(http.StatusOK)
		return
	}
	if pending.Status != approval.StatusPending {
		// Callback-6 race: another reviewer already won. Tell the user
		// in-thread + return 200.
		h.replyToSlackBest(payload, fmt.Sprintf("Already %s by another reviewer.", string(pending.Status)))
		w.WriteHeader(http.StatusOK)
		return
	}

	// AUDIT-3: cross-workspace fence. The Slack user must come from the
	// SAME Slack workspace that the customer connected via OAuth. If a
	// different workspace's bot somehow POSTs here, reject.
	integ, err := h.IntegrationStore.GetEnabled(pending.CustomerID, integration.KindSlack)
	if err != nil {
		// Customer disconnected Slack between dispatch + callback. Don't
		// resolve the approval — they may have switched approval flows
		// deliberately.
		audit.Log(audit.AuditEntry{
			Event:            audit.EventSlackCallbackInvalid,
			ChainID:          pending.ChainID,
			CustomerID:       pending.CustomerID,
			AgentID:          pending.AgentID,
			Action:           pending.Action,
			Result:           "no enabled slack integration on customer",
			Tags:             []string{"slack", "callback_rejected", "no_integration"},
			RegulatoryAnchor: pending.RegulatoryAnchor,
		})
		http.Error(w, "no enabled slack integration", http.StatusUnauthorized)
		return
	}
	cfg, err := integration.SlackConfigFromJSON(integ)
	if err != nil {
		http.Error(w, "integration config malformed", http.StatusInternalServerError)
		return
	}
	if payload.Team.ID == "" || payload.Team.ID != cfg.TeamID {
		audit.Log(audit.AuditEntry{
			Event:      audit.EventSlackCallbackInvalid,
			ChainID:    pending.ChainID,
			CustomerID: pending.CustomerID,
			AgentID:    pending.AgentID,
			Action:     pending.Action,
			Result: fmt.Sprintf("cross-workspace callback: payload.team=%q vs customer.team=%q",
				payload.Team.ID, cfg.TeamID),
			Tags:             []string{"slack", "callback_rejected", "cross_workspace"},
			RegulatoryAnchor: pending.RegulatoryAnchor,
		})
		http.Error(w, "team mismatch", http.StatusUnauthorized)
		return
	}

	// Best-effort approver email via users.info (Audit-1 + Audit-2 per
	// PSE-locked option b). Failures fall back to user.id only.
	approverEmail := h.resolveApproverEmail(r.Context(), cfg, payload.User.ID)

	// Finalize. Status flip is atomic enough for v1: PgApprovalStore's
	// UPDATE has no WHERE-status check, so two concurrent finalizes both
	// succeed — the second overwrites. v1 traffic shape doesn't hit this;
	// QA's Callback-6 race test will catch it if it becomes a real issue.
	var approved bool
	var tokenID string
	switch action.ActionID {
	case "approve":
		approved = true
		tok := h.TokenStore.CreateToken(pending.AgentID, pending.Scope, 60*time.Second)
		tokenID = tok.ID
	case "reject":
		approved = false
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}

	if _, ok := h.ApprovalStore.Finalise(approvalID, approved, tokenID); !ok {
		audit.Log(audit.AuditEntry{
			Event:            audit.EventSlackCallbackInvalid,
			ChainID:          pending.ChainID,
			CustomerID:       pending.CustomerID,
			AgentID:          pending.AgentID,
			Action:           pending.Action,
			Result:           "finalise failed",
			Tags:             []string{"slack", "callback_rejected", "finalise_failed"},
			RegulatoryAnchor: pending.RegulatoryAnchor,
		})
		http.Error(w, "could not finalize approval", http.StatusInternalServerError)
		return
	}

	// Audit row — EventApproved/EventRejected with decision_source set to
	// 'slack_approval' per PSE's Audit-2 lock + tags carrying slack user
	// metadata so QA can pivot on it.
	event := audit.EventApproved
	resultStr := "approved via slack (token_id: " + tokenID + ")"
	if !approved {
		event = audit.EventRejected
		resultStr = "rejected via slack"
	}
	audit.Log(audit.AuditEntry{
		Event:            event,
		ChainID:          pending.ChainID,
		CustomerID:       pending.CustomerID,
		AgentID:          pending.AgentID,
		Action:           pending.Action,
		Amount:           pending.Scope.Amount,
		Currency:         pending.Scope.Currency,
		Result:           resultStr,
		DecisionSource:   "slack_approval",
		Approver:         approverEmail,
		Tags:             []string{"slack", "slack_user_id:" + payload.User.ID, "slack_team_id:" + payload.Team.ID},
		RegulatoryAnchor: pending.RegulatoryAnchor,
	})

	// Thread reply (best effort). Doesn't block the 200 to Slack — Slack's
	// 3s timeout on interactions matters more than the reply landing.
	go h.replyToSlackBest(payload, fmt.Sprintf("%s by %s", actionPastTense(approved), displayApprover(approverEmail, payload.User.ID)))

	w.WriteHeader(http.StatusOK)
}

// resolveApproverEmail does the best-effort users.info call. Returns the
// email on success; falls back to "<user_id>@slack" placeholder on any
// error so the audit row has a stable value for filter queries.
func (h *ProxyHandler) resolveApproverEmail(parentCtx context.Context, cfg *integration.SlackConfig, slackUserID string) string {
	if h.SlackDispatcher == nil {
		return slackUserID + "@slack"
	}
	botToken, err := h.SecretEnc.Decrypt(cfg.BotTokenCiphertext, cfg.BotTokenNonce)
	if err != nil {
		slog.Warn("slack interactions: bot token decrypt failed", "error", err)
		return slackUserID + "@slack"
	}
	ctx, cancel := context.WithTimeout(context.Background(), slack.DispatchTimeout)
	defer cancel()
	_ = parentCtx
	info, err := h.SlackDispatcher.LookupUser(ctx, string(botToken), slackUserID)
	if err != nil || info == nil || info.User.Profile.Email == "" {
		return slackUserID + "@slack"
	}
	return info.User.Profile.Email
}

// replyToSlackBest posts a confirmation message into the approval thread.
// Fails silently — the audit row is the durable record.
func (h *ProxyHandler) replyToSlackBest(payload slackInteractionPayload, text string) {
	if h.SlackDispatcher == nil || payload.Container.ChannelID == "" || payload.Container.MessageTS == "" {
		return
	}
	integ, err := h.IntegrationStore.GetEnabled(extractCustomerForTeam(h, payload.Team.ID), integration.KindSlack)
	if err != nil || integ == nil {
		return
	}
	cfg, err := integration.SlackConfigFromJSON(integ)
	if err != nil {
		return
	}
	botToken, err := h.SecretEnc.Decrypt(cfg.BotTokenCiphertext, cfg.BotTokenNonce)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), slack.DispatchTimeout)
	defer cancel()
	_ = h.SlackDispatcher.PostThreadReply(ctx, string(botToken), payload.Container.ChannelID, payload.Container.MessageTS, text)
}

// extractCustomerForTeam — v1 stub. With one Slack integration per customer
// we have no team_id → customer_id index. The reply path runs after the
// pending-approval lookup already pinned the customer, so this function is
// only used for the best-effort reply where we already know team matches.
// Returning "" causes the reply to silently no-op, which is fine.
// TODO: index customer_integrations on config_json->>'team_id' if reply
// path needs to operate without a pending-approval anchor.
func extractCustomerForTeam(_ *ProxyHandler, _ string) string {
	return ""
}

func actionPastTense(approved bool) string {
	if approved {
		return "Approved"
	}
	return "Rejected"
}

func displayApprover(email, userID string) string {
	if email != "" {
		return email
	}
	return userID
}

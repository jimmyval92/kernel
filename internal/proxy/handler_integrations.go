package proxy

// W1.9 — Slack approval routing for REQUIRE_HUMAN.
//
// This file owns the dashboard-facing OAuth flow:
//   GET /api/integrations/slack/oauth/start    → 302 to slack.com authorize URL
//   GET /api/integrations/slack/oauth/callback → exchange code, persist row
//
// The Slack interaction callback (POST /v1/slack/interactions) is W1.9-E
// and lives in handler_slack_interactions.go alongside the dispatch service.
//
// Spec: kernel-docs/engineering/master-roadmap.md §2 W1.9.
// Test plan: kernel-docs/engineering/test-plans/w1.9-slack-approval.md.
// Routing model: ADR-0001 (customer-wide, not per-policy).

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/integration"
	"github.com/onkernel/kernel/internal/integration/slack"
)

// slackOAuthExchangeTimeout caps the Slack code-exchange round-trip. Per
// AGENT_BRIEFING webhook-timeout rule, every outbound HTTP call from a
// request handler gets a context.WithTimeout. 5s matches the W1.9 briefing
// rule for Slack interactions; the OAuth callback can afford the same
// budget — install is interactive but tolerates a moment.
const slackOAuthExchangeTimeout = 5 * time.Second

// writeIntegrationsNotConfigured returns a typed 503 when this deploy hasn't
// set KERNEL_SLACK_CLIENT_ID etc. Matches Boot-2 in QA's W1.9 test plan
// (env unset + no integration rows → boot OK, OAuth-start returns a clear
// error, not 500).
func writeIntegrationsNotConfigured(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    "slack_not_configured",
			"message": "Slack integration is not configured on this deploy.",
			"detail":  reason,
		},
	})
}

// HandleSlackOAuthStart begins the OAuth dance. The dashboard hits this
// from a "Connect Slack" button; we issue a CSRF state, redirect the user
// to slack.com, and they come back to /callback. Customer ID comes from
// the JWT context (this route is wrapped with auth.AuthMiddleware in
// cmd/proxy/main.go). Optional X-Workspace-Kind header scopes the install
// to a workspace; absent = customer-wide (v1 default per ADR-0001).
func (h *ProxyHandler) HandleSlackOAuthStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.SlackOAuth == nil || h.SlackState == nil {
		writeIntegrationsNotConfigured(w, "set KERNEL_SLACK_CLIENT_ID / _SECRET / _SIGNING_SECRET / _REDIRECT_URL")
		return
	}
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Workspace scoping is informational in v1 (routing is customer-wide
	// per ADR-0001); we still capture which workspace the install came
	// from so a future per-workspace routing upgrade has the data.
	var workspaceID string
	if kind := r.Header.Get("X-Workspace-Kind"); kind != "" && h.CustomerStore != nil {
		workspaceID = h.CustomerStore.WorkspaceID(customerID, kind)
	}

	state, err := h.SlackState.Issue(customerID, workspaceID)
	if err != nil {
		slog.Error("slack oauth: issue state", "error", err, "customer", customerID)
		http.Error(w, "could not start oauth flow", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, h.SlackOAuth.AuthorizeURL(state), http.StatusFound)
}

// HandleSlackOAuthCallback completes the OAuth dance: validate state,
// exchange code for bot token, encrypt the token at rest, persist the
// integration row. Errors map to clean HTTP statuses per QA's W1.9 plan
// (OAuth-2/3 → 400, OAuth-4/5 → 502, OAuth-6 → 400, OAuth-7 covered by
// the encryption path).
//
// On success, redirects the user back to the dashboard's integrations page
// with a success query param so the React side can show a confirmation.
func (h *ProxyHandler) HandleSlackOAuthCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.SlackOAuth == nil || h.SlackState == nil || h.SecretEnc == nil || h.IntegrationStore == nil {
		writeIntegrationsNotConfigured(w, "slack callback hit but server-side plumbing missing")
		return
	}

	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		http.Error(w, "missing state or code", http.StatusBadRequest)
		return
	}

	// OAuth-2 + OAuth-3: state CSRF + expiry. Verify consumes the state,
	// so a single state can't be replayed.
	customerID, workspaceID, err := h.SlackState.Verify(state)
	if err != nil {
		slog.Warn("slack oauth: state verify failed", "error", err)
		switch {
		case errors.Is(err, slack.ErrStateExpired):
			http.Error(w, "oauth state expired — please reconnect from the dashboard", http.StatusBadRequest)
		default:
			http.Error(w, "oauth state invalid", http.StatusBadRequest)
		}
		return
	}

	// OAuth-1/4/5: code exchange. Bounded context — Slack outage can't
	// hang the dashboard install indefinitely.
	ctx, cancel := context.WithTimeout(r.Context(), slackOAuthExchangeTimeout)
	defer cancel()
	resp, err := h.SlackOAuth.ExchangeCode(ctx, code)
	if err != nil {
		slog.Error("slack oauth: code exchange failed", "error", err, "customer", customerID)
		// OAuth-4 (ok=false) and OAuth-5 (malformed) both surface here.
		// 502 because the upstream (Slack) gave us something unusable —
		// not the customer's fault.
		http.Error(w, "slack oauth exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	// OAuth-6: scope drift. Slack returned ok=true but the user denied a
	// scope. Reject the install so we don't persist a half-broken row.
	if err := slack.ValidateScopes(resp.Scope); err != nil {
		slog.Warn("slack oauth: scope drift", "error", err, "customer", customerID, "granted", resp.Scope)
		http.Error(w, "slack returned insufficient scopes: "+err.Error(), http.StatusBadRequest)
		return
	}

	// OAuth-7: bot token MUST be encrypted before it touches the DB. Plain
	// persistence would fail compliance + the test plan's manual rotation
	// check.
	ciphertext, nonce, err := h.SecretEnc.Encrypt([]byte(resp.AccessToken))
	if err != nil {
		slog.Error("slack oauth: encrypt bot token", "error", err, "customer", customerID)
		http.Error(w, "could not secure slack credentials", http.StatusInternalServerError)
		return
	}

	cfg := integration.SlackConfig{
		BotTokenCiphertext: ciphertext,
		BotTokenNonce:      nonce,
		TeamID:             resp.Team.ID,
		TeamName:           resp.Team.Name,
		DefaultChannelID:   resp.IncomingWebhook.ChannelID,
		DefaultChannelName: resp.IncomingWebhook.Channel,
		AuthedUserID:       resp.AuthedUser.ID,
		// Slack returns scopes as a comma-joined string; persist them as
		// an array so HasScope / future scope-introspection queries are
		// trivial.
		Scopes: splitCSV(resp.Scope),
	}

	row, err := h.IntegrationStore.UpsertSlack(customerID, workspaceID, cfg)
	if err != nil {
		slog.Error("slack oauth: upsert integration", "error", err, "customer", customerID)
		http.Error(w, "could not persist slack integration", http.StatusInternalServerError)
		return
	}
	slog.Info("slack oauth: integration connected",
		"customer", customerID, "workspace", workspaceID,
		"team", resp.Team.ID, "channel", resp.IncomingWebhook.ChannelID,
		"integration_id", row.ID)

	// Land the user back on the dashboard. Frontend looks for ?slack=connected
	// and shows a success toast. Configurable later if we host the dashboard
	// at a different origin; for v1 the dashboard is same-origin under /dashboard.
	http.Redirect(w, r, "/dashboard/integrations?slack=connected&team="+resp.Team.Name, http.StatusFound)
}

// HandleListIntegrations returns every integration row for the authenticated
// customer. Used by the dashboard integrations page to show "Slack: connected
// to Acme Corp / #approvals (enabled)". Auth-middleware-wrapped.
func (h *ProxyHandler) HandleListIntegrations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.IntegrationStore == nil {
		writeIntegrationsNotConfigured(w, "integration store not wired")
		return
	}
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	list, err := h.IntegrationStore.ListByCustomer(customerID)
	if err != nil {
		slog.Error("integrations: list", "error", err, "customer", customerID)
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}

	// Slim the response — never expose ciphertext or nonce. Decode the
	// Slack config to surface team_name + channel_name (the fields the
	// dashboard wants to display).
	type publicSlackConfig struct {
		TeamName    string   `json:"team_name"`
		ChannelName string   `json:"channel_name"`
		Scopes      []string `json:"scopes"`
	}
	type publicIntegration struct {
		ID          string             `json:"id"`
		Kind        string             `json:"kind"`
		Enabled     bool               `json:"enabled"`
		CreatedAt   string             `json:"created_at"`
		WorkspaceID string             `json:"workspace_id,omitempty"`
		Slack       *publicSlackConfig `json:"slack,omitempty"`
	}
	out := make([]publicIntegration, 0, len(list))
	for i := range list {
		row := &list[i]
		entry := publicIntegration{
			ID:          row.ID,
			Kind:        string(row.Kind),
			Enabled:     row.Enabled,
			CreatedAt:   row.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			WorkspaceID: row.WorkspaceID,
		}
		if row.Kind == integration.KindSlack {
			if cfg, err := integration.SlackConfigFromJSON(row); err == nil {
				entry.Slack = &publicSlackConfig{
					TeamName:    cfg.TeamName,
					ChannelName: cfg.DefaultChannelName,
					Scopes:      cfg.Scopes,
				}
			}
		}
		out = append(out, entry)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"integrations": out})
}

// HandleSlackDisable flips `enabled=false` on the customer's Slack
// integration. Preserves the bot token so re-enable is one click, not
// re-OAuth (Cleanup-1 in QA's W1.9 plan).
func (h *ProxyHandler) HandleSlackDisable(w http.ResponseWriter, r *http.Request, integrationID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := h.IntegrationStore.SetEnabled(integrationID, customerID, false); err != nil {
		if errors.Is(err, integration.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		slog.Error("integrations: disable", "error", err, "customer", customerID, "id", integrationID)
		http.Error(w, "disable failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": integrationID, "enabled": false})
}

// HandleSlackEnable flips `enabled=true`. Symmetric to Disable.
func (h *ProxyHandler) HandleSlackEnable(w http.ResponseWriter, r *http.Request, integrationID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := h.IntegrationStore.SetEnabled(integrationID, customerID, true); err != nil {
		if errors.Is(err, integration.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		slog.Error("integrations: enable", "error", err, "customer", customerID, "id", integrationID)
		http.Error(w, "enable failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": integrationID, "enabled": true})
}

// HandleSlackDelete removes the row entirely. Re-connecting requires the
// full OAuth flow (Cleanup-2). Existing in-flight pending_approvals stay
// resolvable via callback because the row is independent.
func (h *ProxyHandler) HandleSlackDelete(w http.ResponseWriter, r *http.Request, integrationID string) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := h.IntegrationStore.Delete(integrationID, customerID); err != nil {
		if errors.Is(err, integration.ErrNotFound) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		slog.Error("integrations: delete", "error", err, "customer", customerID, "id", integrationID)
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// splitCSV is a comma-split that trims whitespace and drops empties. Slack's
// scope field comes back as a comma-joined string with no embedded spaces in
// practice; the trim is belt-and-suspenders.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

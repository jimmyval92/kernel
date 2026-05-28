package slack

// Block Kit dispatcher for REQUIRE_HUMAN approvals. W1.9-D in QA's test plan.
// Wire shape: POST {BaseURL}/api/chat.postMessage with
//   Authorization: Bearer <bot_token>
//   Content-Type: application/json
//   { channel, text, blocks: [...] }
//
// Per the W1.9 briefing rule + ADR-0001: every outbound Slack HTTP call is
// bounded by `context.WithTimeout(ctx, 5*time.Second)`. Fail-open is the
// contract — if dispatch errors, pending_approvals + the legacy webhook
// still fire (caller wraps us in a goroutine and ignores our return).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DispatchTimeout caps every Slack outbound call. AGENT_BRIEFING webhook-
// timeout rule + W1.9 briefing-specific 5s budget. Surfaced here so the
// callback handler can reuse the same constant for chat.update echoes.
const DispatchTimeout = 5 * time.Second

// Dispatcher posts Block Kit messages to Slack. BaseURL is the only test
// hook; production points at https://slack.com.
type Dispatcher struct {
	BaseURL    string       // default: https://slack.com
	HTTPClient *http.Client // default: 5s-timeout client
}

func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		BaseURL:    defaultSlackBaseURL,
		HTTPClient: &http.Client{Timeout: DispatchTimeout},
	}
}

// ApprovalDispatch is the input shape for BuildApprovalMessage. Kept distinct
// from approval.Request so we don't drag that package's import into the
// Slack sub-package.
type ApprovalDispatch struct {
	ApprovalID       string                 // approval_id, embedded in button values
	CustomerID       string                 // for context line
	AgentName        string                 // displayed in headline
	AgentID          string                 // displayed in context line
	Action           string                 // displayed in headline + buttons
	Params           map[string]interface{} // params shown to reviewer (will be redacted)
	MatchedRule      string                 // policy rule text that produced REQUIRE_HUMAN
	ExpiresAt        time.Time              // shown so reviewer knows the SLA
}

// chatPostMessageRequest is the payload to chat.postMessage. Block Kit is a
// JSON dialect — each block is a map with a `type` discriminator.
type chatPostMessageRequest struct {
	Channel string                   `json:"channel"`
	Text    string                   `json:"text"` // fallback for notifications + accessibility
	Blocks  []map[string]interface{} `json:"blocks"`
}

// chatPostMessageResponse is the slim subset of Slack's response we care
// about. `ts` is the message timestamp; we'll use it from chat.update later
// when the callback handler echoes the decision back to the thread.
type chatPostMessageResponse struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Channel string `json:"channel,omitempty"`
	TS      string `json:"ts,omitempty"`
}

// DispatchResult is what PostApproval returns on success — used by the
// dispatch goroutine to record the message TS for later chat.update.
type DispatchResult struct {
	ChannelID string
	MessageTS string
}

// BuildApprovalMessage assembles the Block Kit payload. Public for tests
// (Dispatch-1 asserts on payload shape).
//
// Block Kit reference: a section block with `mrkdwn` text + a fields list,
// plus an actions block with two button elements. Slack's Block Kit Builder
// validates this exact shape.
func BuildApprovalMessage(d ApprovalDispatch) []map[string]interface{} {
	redactedParams := RedactParams(d.Params)
	paramsText := FormatParamsForBlockKit(redactedParams)
	rule := d.MatchedRule
	if rule == "" {
		rule = "_(no rule text recorded)_"
	}

	return []map[string]interface{}{
		{
			"type": "header",
			"text": map[string]interface{}{
				"type": "plain_text",
				"text": fmt.Sprintf("Approval needed — %s", d.Action),
			},
		},
		{
			"type": "section",
			"fields": []map[string]interface{}{
				{"type": "mrkdwn", "text": fmt.Sprintf("*Agent*\n%s", d.AgentName)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Customer*\n`%s`", d.CustomerID)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Matched rule*\n%s", rule)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Expires*\n%s", d.ExpiresAt.UTC().Format(time.RFC3339))},
			},
		},
		{
			"type": "section",
			"text": map[string]interface{}{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*Parameters*\n%s", paramsText),
			},
		},
		{
			"type":     "actions",
			"block_id": "kernel_approval",
			"elements": []map[string]interface{}{
				{
					"type":      "button",
					"action_id": "approve",
					"style":     "primary",
					"text":      map[string]interface{}{"type": "plain_text", "text": "Approve"},
					// value carries the approval_id back to the callback so we
					// can correlate without parsing the message body. Slack
					// caps button values at 2000 chars; UUIDs are 36, safe.
					"value": d.ApprovalID,
				},
				{
					"type":      "button",
					"action_id": "reject",
					"style":     "danger",
					"text":      map[string]interface{}{"type": "plain_text", "text": "Reject"},
					"value":     d.ApprovalID,
				},
			},
		},
	}
}

// PostApproval sends the Block Kit message to chat.postMessage. Caller
// should wrap in a context with the 5s timeout — we don't enforce it here
// because callers (the dispatch goroutine) may want to compose it with their
// own deadline (e.g. the http request context for cancellation propagation).
//
// Returns ErrSlackPost wrapping the upstream error so audit telemetry can
// distinguish "Slack returned 5xx" from "Slack returned ok=false" from
// "network timeout."
var ErrSlackPost = fmt.Errorf("slack chat.postMessage failed")

func (d *Dispatcher) PostApproval(ctx context.Context, botToken, channelID string, dispatch ApprovalDispatch) (*DispatchResult, error) {
	body := chatPostMessageRequest{
		Channel: channelID,
		Text:    fmt.Sprintf("Approval needed: %s (%s)", dispatch.Action, dispatch.ApprovalID), // accessibility fallback
		Blocks:  BuildApprovalMessage(dispatch),
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %v", ErrSlackPost, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		d.BaseURL+"/api/chat.postMessage", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", ErrSlackPost, err)
	}
	req.Header.Set("Authorization", "Bearer "+botToken)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")

	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSlackPost, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %v", ErrSlackPost, err)
	}

	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		// 5xx or 429 — fail-open per Dispatch-3/4/5. Don't retry inline (the
		// caller goroutine is non-blocking; retrying would extend its
		// lifetime against the customer's response). A future enhancement
		// could schedule a retry via a small background queue.
		return nil, fmt.Errorf("%w: status %d: %s", ErrSlackPost, resp.StatusCode, snippet(respBody, 200))
	}

	var parsed chatPostMessageResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("%w: decode: %v (body: %s)", ErrSlackPost, err, snippet(respBody, 200))
	}
	if !parsed.OK {
		return nil, fmt.Errorf("%w: slack error: %s", ErrSlackPost, parsed.Error)
	}
	return &DispatchResult{
		ChannelID: parsed.Channel,
		MessageTS: parsed.TS,
	}, nil
}

// PostThreadReply sends a simple text follow-up into the thread of an
// earlier message. Used by the callback handler to echo "Approved by …"
// after a Slack reviewer clicks the button. Same 5s timeout discipline.
func (d *Dispatcher) PostThreadReply(ctx context.Context, botToken, channelID, threadTS, text string) error {
	body := map[string]interface{}{
		"channel":   channelID,
		"text":      text,
		"thread_ts": threadTS,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("%w: marshal: %v", ErrSlackPost, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		d.BaseURL+"/api/chat.postMessage", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%w: build request: %v", ErrSlackPost, err)
	}
	req.Header.Set("Authorization", "Bearer "+botToken)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSlackPost, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%w: status %d: %s", ErrSlackPost, resp.StatusCode, snippet(respBody, 200))
	}
	return nil
}

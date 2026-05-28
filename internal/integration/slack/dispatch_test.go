package slack

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Dispatch-1 in QA's W1.9 plan: chat.postMessage body must contain the
// approval_id in the button values + the action in the headline + redacted
// params. This test parses the actual POST body and asserts on the shape.
func TestPostApproval_HappyPath_PayloadShape(t *testing.T) {
	const (
		expectedBotToken  = "xoxb-1234-test"
		expectedChannel   = "C_APPROVALS"
		expectedApprovalID = "appr_abc123"
	)
	var receivedBody []byte
	var receivedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat.postMessage" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		receivedAuth = r.Header.Get("Authorization")
		receivedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C_APPROVALS","ts":"1717000000.001"}`))
	}))
	defer srv.Close()

	d := NewDispatcher()
	d.BaseURL = srv.URL
	res, err := d.PostApproval(context.Background(), expectedBotToken, expectedChannel, ApprovalDispatch{
		ApprovalID:  expectedApprovalID,
		CustomerID:  "cus_acme",
		AgentName:   "Finance Bot",
		AgentID:     "agt_xyz",
		Action:      "wire_transfer",
		Params:      map[string]interface{}{"amount": 5000, "currency": "USD"},
		MatchedRule: "amount > 1000 requires human approval",
		ExpiresAt:   time.Date(2026, 5, 27, 14, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	if res.MessageTS != "1717000000.001" {
		t.Fatalf("expected message ts captured, got %+v", res)
	}
	if receivedAuth != "Bearer "+expectedBotToken {
		t.Fatalf("auth header: want `Bearer %s`, got %q", expectedBotToken, receivedAuth)
	}

	var sent chatPostMessageRequest
	if err := json.Unmarshal(receivedBody, &sent); err != nil {
		t.Fatalf("parse posted body: %v", err)
	}
	if sent.Channel != expectedChannel {
		t.Fatalf("channel: %q", sent.Channel)
	}
	// Headline (header block) must include the action.
	header := sent.Blocks[0]["text"].(map[string]interface{})["text"].(string)
	if !strings.Contains(header, "wire_transfer") {
		t.Fatalf("header missing action: %q", header)
	}
	// Both buttons must carry the approval_id as their `value`.
	actions := sent.Blocks[len(sent.Blocks)-1]
	elements := actions["elements"].([]interface{})
	if len(elements) != 2 {
		t.Fatalf("expected 2 buttons, got %d", len(elements))
	}
	for _, el := range elements {
		em := el.(map[string]interface{})
		if v, _ := em["value"].(string); v != expectedApprovalID {
			t.Fatalf("button value: want %q, got %q", expectedApprovalID, v)
		}
	}
	// Matched rule must appear somewhere in the body. Go's encoding/json
	// HTML-escapes `>` to `>`; Slack decodes it correctly client-side,
	// so we match on the part that won't get escaped.
	body := string(receivedBody)
	if !strings.Contains(body, "amount") || !strings.Contains(body, "1000 requires human approval") {
		t.Fatalf("matched rule missing from body: %s", body)
	}
}

// Dispatch-2: payload must NOT contain Stripe keys / SSNs even if params
// carried them. The redactor runs inside BuildApprovalMessage; this verifies
// end-to-end through PostApproval.
func TestPostApproval_RedactsSensitiveParams(t *testing.T) {
	var receivedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C","ts":"1.1"}`))
	}))
	defer srv.Close()
	d := NewDispatcher()
	d.BaseURL = srv.URL
	_, err := d.PostApproval(context.Background(), "xoxb-test", "C", ApprovalDispatch{
		ApprovalID: "appr_redact",
		AgentName:  "Bot",
		Action:     "deploy",
		Params: map[string]interface{}{
			"auth_key": "sk_live_aaaaaaaaaaaaaaaaaaaaaaaa",
			"customer_ssn": "123-45-6789",
		},
		ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body := string(receivedBody)
	if strings.Contains(body, "aaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("Stripe key leaked into Slack payload: %s", body)
	}
	if strings.Contains(body, "123-45-") {
		t.Fatalf("SSN prefix leaked into Slack payload: %s", body)
	}
	// Last 4 of SSN should remain (out-of-band confirmation).
	if !strings.Contains(body, "6789") {
		t.Fatalf("expected last-4 SSN preserved")
	}
}

// Dispatch-4: Slack returns 5xx. Caller must surface ErrSlackPost; fail-open
// is the goroutine wrapper's job, not ours.
func TestPostApproval_5xx_FailsWithErrSlackPost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"upstream_failed"}`))
	}))
	defer srv.Close()
	d := NewDispatcher()
	d.BaseURL = srv.URL
	_, err := d.PostApproval(context.Background(), "xoxb-test", "C", ApprovalDispatch{
		ApprovalID: "appr_5xx", Action: "x", ExpiresAt: time.Now().Add(time.Hour),
	})
	if !errors.Is(err, ErrSlackPost) {
		t.Fatalf("want ErrSlackPost, got %v", err)
	}
}

// Slack returns ok=false (auth revoked, channel not found, etc.) — same
// fail path.
func TestPostApproval_OKFalse_FailsWithSlackError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":false,"error":"channel_not_found"}`))
	}))
	defer srv.Close()
	d := NewDispatcher()
	d.BaseURL = srv.URL
	_, err := d.PostApproval(context.Background(), "xoxb-test", "C_BAD", ApprovalDispatch{
		ApprovalID: "appr_okfalse", Action: "x", ExpiresAt: time.Now().Add(time.Hour),
	})
	if !errors.Is(err, ErrSlackPost) {
		t.Fatalf("want ErrSlackPost, got %v", err)
	}
	if !strings.Contains(err.Error(), "channel_not_found") {
		t.Fatalf("expected slack error surfaced, got: %v", err)
	}
}

// Dispatch-3: 5s context timeout fires. We pass a 50ms ctx + a slow server.
func TestPostApproval_ContextTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	d := NewDispatcher()
	d.BaseURL = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := d.PostApproval(ctx, "xoxb-test", "C", ApprovalDispatch{
		ApprovalID: "appr_timeout", Action: "x", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestBuildApprovalMessage_EmptyParamsShowsNone(t *testing.T) {
	blocks := BuildApprovalMessage(ApprovalDispatch{
		ApprovalID: "x", Action: "act", ExpiresAt: time.Now().Add(time.Hour),
	})
	// Find the Parameters section.
	var paramsText string
	for _, b := range blocks {
		if tx, ok := b["text"].(map[string]interface{}); ok {
			if s, _ := tx["text"].(string); strings.Contains(s, "Parameters") {
				paramsText = s
			}
		}
	}
	if !strings.Contains(paramsText, "_(none)_") {
		t.Fatalf("empty params should render _(none)_: %q", paramsText)
	}
}

func TestPostThreadReply_PostsThreadTS(t *testing.T) {
	var received map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	d := NewDispatcher()
	d.BaseURL = srv.URL
	if err := d.PostThreadReply(context.Background(), "xoxb", "C", "1717.001", "Approved by alice@acme.com"); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if received["thread_ts"] != "1717.001" {
		t.Fatalf("thread_ts missing: %+v", received)
	}
	if received["text"] != "Approved by alice@acme.com" {
		t.Fatalf("text missing: %+v", received)
	}
}

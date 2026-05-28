package notification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/onkernel/kernel/internal/approval"
)

type Service struct {
	client *http.Client
}

func NewService() *Service {
	return &Service{
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

type HITLPayload struct {
	Type      string            `json:"type"`
	ID        string            `json:"id"`
	AgentID   string            `json:"agent_id"`
	Action    string            `json:"action"`
	Scope     interface{}       `json:"scope"`
	Timestamp time.Time         `json:"timestamp"`
	MagicLink string            `json:"magic_link"`
}

func (s *Service) NotifyHITL(webhookURL, authToken string, req *approval.Request) error {
	if webhookURL == "" {
		return nil // No webhook configured
	}

	payload := HITLPayload{
		Type:      "human_approval_required",
		ID:        req.ID,
		AgentID:   req.AgentID,
		Action:    req.Action,
		Scope:     req.Scope,
		Timestamp: req.CreatedAt,
		MagicLink: fmt.Sprintf("https://dashboard.kernel.ai/approvals/%s", req.ID),
	}

	body, _ := json.Marshal(payload)
	httpReq, err := http.NewRequest("POST", webhookURL, bytes.NewBuffer(body))
	if err != nil {
		return err
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "Kernel-Notifier/1.0")
	if authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+authToken)
	}

	resp, err := s.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}

// NotifySlack sends a beautifully formatted Block Kit message to a Slack Webhook
func (s *Service) NotifySlack(webhookURL string, req *approval.Request) error {
	if webhookURL == "" {
		return nil
	}

	// Format params as pretty JSON string for the Slack message
	paramsJSON, _ := json.MarshalIndent(req.Scope, "", "  ")
	if len(paramsJSON) > 1000 { // Slack text blocks have length limits
		paramsJSON = []byte(string(paramsJSON)[:997] + "...")
	}

	payload := map[string]interface{}{
		"blocks": []interface{}{
			map[string]interface{}{
				"type": "header",
				"text": map[string]interface{}{
					"type": "plain_text",
					"text": "🚨 Agent Action Paused (REQUIRE_HUMAN)",
					"emoji": true,
				},
			},
			map[string]interface{}{
				"type": "section",
				"text": map[string]interface{}{
					"type": "mrkdwn",
					"text": fmt.Sprintf("*Agent ID:* `%s`\n*Action:* `%s`\n*Status:* Awaiting human approval.", req.AgentID, req.Action),
				},
			},
			map[string]interface{}{
				"type": "section",
				"text": map[string]interface{}{
					"type": "mrkdwn",
					"text": fmt.Sprintf("*Action Parameters:*\n```%s```", string(paramsJSON)),
				},
			},
			map[string]interface{}{
				"type": "divider",
			},
			map[string]interface{}{
				"type": "actions",
				"elements": []interface{}{
					map[string]interface{}{
						"type": "button",
						"text": map[string]interface{}{
							"type": "plain_text",
							"text": "View in Dashboard",
						},
						"style": "primary",
						"url":   fmt.Sprintf("https://dashboard.kernel.ai/approvals/%s", req.ID),
					},
				},
			},
		},
	}

	body, _ := json.Marshal(payload)
	httpReq, err := http.NewRequest("POST", webhookURL, bytes.NewBuffer(body))
	if err != nil {
		return err
	}

	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("slack webhook returned status %d", resp.StatusCode)
	}

	return nil
}

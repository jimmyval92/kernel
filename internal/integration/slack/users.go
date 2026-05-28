package slack

// Slack users.info lookup. Used by the interaction callback to capture the
// approver's email (Audit-1 in QA's W1.9 test plan). Best-effort: if the
// lookup fails (bot lacks users:read.email scope, user has no email, Slack
// outage), we record the slack_user_id alone and continue. The approval
// still resolves; we just have weaker auditability for that one row.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// UsersInfoResponse is the slim subset of users.info we need.
type UsersInfoResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	User  struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Profile struct {
			Email       string `json:"email"`
			DisplayName string `json:"display_name"`
			RealName    string `json:"real_name"`
		} `json:"profile"`
	} `json:"user"`
}

// LookupUser returns the user's profile. Caller is responsible for the
// context timeout (5s per the W1.9 budget). Returns nil + error on any
// failure; caller treats it as best-effort and falls back to user_id-only.
func (d *Dispatcher) LookupUser(ctx context.Context, botToken, userID string) (*UsersInfoResponse, error) {
	q := url.Values{}
	q.Set("user", userID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		d.BaseURL+"/api/users.info?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("build users.info request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+botToken)
	req.Header.Set("Accept", "application/json")

	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("users.info: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("users.info: read body: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("users.info: status %d: %s", resp.StatusCode, snippet(body, 200))
	}
	var parsed UsersInfoResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("users.info: decode: %w", err)
	}
	if !parsed.OK {
		return nil, fmt.Errorf("users.info: slack error: %s", parsed.Error)
	}
	return &parsed, nil
}

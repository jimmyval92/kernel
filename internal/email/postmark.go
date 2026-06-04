package email

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// postmarkURL is the Postmark Server-API single-send endpoint. ADR-0007 locks
// us to the transactional pool; do NOT swap to /email/batch or /email/withTemplate
// without re-reading the ADR — the transactional-pool guarantee is what we're
// paying for.
const postmarkURL = "https://api.postmarkapp.com/email"

// PostmarkClient is the thin wrapper around the Server API used by the
// PostmarkDispatcher. Exposed (interface-shaped) so integration tests can
// substitute a stub that records the outbound shape without hitting the
// network — see TestPostmarkClient_* in postmark_test.go.
type PostmarkClient interface {
	Send(ctx context.Context, msg PostmarkMessage) (messageID string, err error)
}

// PostmarkMessage is the request shape Postmark expects. From / To /
// ReplyTo / Subject / HtmlBody / TextBody are the only fields we use today;
// MessageStream defaults to "outbound" (the transactional stream) when empty.
type PostmarkMessage struct {
	From          string `json:"From"`
	To            string `json:"To"`
	ReplyTo       string `json:"ReplyTo,omitempty"`
	Subject       string `json:"Subject"`
	HtmlBody      string `json:"HtmlBody,omitempty"`
	TextBody      string `json:"TextBody,omitempty"`
	MessageStream string `json:"MessageStream,omitempty"`
}

type postmarkResponse struct {
	MessageID string `json:"MessageID"`
	ErrorCode int    `json:"ErrorCode"`
	Message   string `json:"Message"`
}

// postmarkHTTPClient is the production PostmarkClient. 5-second connect
// timeout (ADR-0007 / spec §2). Retries ONCE on 5xx — any further retry is
// the dispatcher's job (or, in practice, the next periodic attempt). Anything
// other than a 200 + non-zero ErrorCode is a hard failure for that attempt.
type postmarkHTTPClient struct {
	token  string
	client *http.Client
	// rng-seeded backoff lives in the dispatcher, not here — the client stays
	// stateless so tests can replace `client` with a stub round-tripper.
}

// NewPostmarkClient builds the production client. Token comes from
// POSTMARK_SERVER_TOKEN (per env: _DEV / _PROD); the caller in BuildProxyHandler
// reads the env. Passing an empty token here is a programming error and
// returns nil to crash loudly at boot rather than silently send nothing.
func NewPostmarkClient(token string) PostmarkClient {
	if token == "" {
		return nil
	}
	return &postmarkHTTPClient{
		token: token,
		client: &http.Client{
			Timeout: 5 * time.Second, // total budget incl. dial; ADR-0007
		},
	}
}

func (c *postmarkHTTPClient) Send(ctx context.Context, msg PostmarkMessage) (string, error) {
	if msg.MessageStream == "" {
		msg.MessageStream = "outbound"
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return "", fmt.Errorf("postmark marshal: %w", err)
	}

	attempt := func() (string, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, postmarkURL, bytes.NewReader(body))
		if err != nil {
			return "", 0, fmt.Errorf("postmark new request: %w", err)
		}
		// Postmark requires these exact headers. They are pure-ASCII so we
		// don't need the latin-1 header sanitization the demo runners apply
		// to user-supplied trace headers (lessons.md 40).
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Postmark-Server-Token", c.token)

		resp, err := c.client.Do(req)
		if err != nil {
			return "", 0, fmt.Errorf("postmark send: %w", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)

		// On 5xx, the caller retries once. Treat as recoverable.
		if resp.StatusCode >= 500 {
			return "", resp.StatusCode, fmt.Errorf("postmark %d: %s", resp.StatusCode, truncateForLog(string(raw)))
		}
		var pr postmarkResponse
		_ = json.Unmarshal(raw, &pr)
		// ErrorCode == 0 + 200 OK is the success path. Anything else is a
		// HARD failure — bad credentials, malformed recipient, bounced — and
		// retrying won't help.
		if resp.StatusCode != http.StatusOK || pr.ErrorCode != 0 {
			return "", resp.StatusCode, fmt.Errorf("postmark error_code=%d message=%q status=%d", pr.ErrorCode, pr.Message, resp.StatusCode)
		}
		return pr.MessageID, resp.StatusCode, nil
	}

	id, status, err := attempt()
	if err != nil && status >= 500 {
		// Single retry on 5xx — ADR-0007 explicitly limits retries here so a
		// bad upstream doesn't pin one goroutine for minutes.
		id, _, err = attempt()
	}
	return id, err
}

// truncateForLog keeps error_text bounded so a verbose Postmark error doesn't
// blow up the email_log row size.
func truncateForLog(s string) string {
	const max = 400
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultSlackBaseURL is the production Slack API host. Override via
// OAuthClient.BaseURL in tests so httptest.NewServer can stand in.
const defaultSlackBaseURL = "https://slack.com"

// OAuthClient performs the OAuth code-exchange against Slack. BaseURL is
// the only hook tests need; HTTPClient is exposed so callers can plug in
// a transport with custom timeouts in unusual deploys.
type OAuthClient struct {
	App        *AppConfig
	BaseURL    string       // default: https://slack.com
	HTTPClient *http.Client // default: 10s-timeout client
}

// NewOAuthClient builds a client with production defaults.
func NewOAuthClient(app *AppConfig) *OAuthClient {
	return &OAuthClient{
		App:        app,
		BaseURL:    defaultSlackBaseURL,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// AuthorizeURL constructs the URL we 302 the user to at /oauth/start.
// scope is comma-joined per Slack's v2 expectations. user_scope is empty
// since v1 doesn't request user-level OAuth.
func (c *OAuthClient) AuthorizeURL(state string) string {
	q := url.Values{}
	q.Set("client_id", c.App.ClientID)
	q.Set("scope", strings.Join(RequiredScopes, ","))
	q.Set("user_scope", "")
	q.Set("state", state)
	q.Set("redirect_uri", c.App.OAuthRedirectURL)
	return c.BaseURL + "/oauth/v2/authorize?" + q.Encode()
}

// OAuthAccessResponse is the slim subset of Slack's oauth.v2.access response
// we actually use. Everything else (enterprise, app_id, etc.) is fine to
// receive and ignore.
type OAuthAccessResponse struct {
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	AccessToken string `json:"access_token"` // bot token, xoxb-…
	TokenType   string `json:"token_type"`   // "bot"
	Scope       string `json:"scope"`        // comma-joined granted scopes
	BotUserID   string `json:"bot_user_id"`
	AppID       string `json:"app_id"`
	Team        struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"team"`
	AuthedUser struct {
		ID string `json:"id"`
	} `json:"authed_user"`
	IncomingWebhook struct {
		Channel          string `json:"channel"`
		ChannelID        string `json:"channel_id"`
		ConfigurationURL string `json:"configuration_url"`
		URL              string `json:"url"`
	} `json:"incoming_webhook"`
}

// Errors surfaced by ExchangeCode + ValidateScopes. Distinct so handler
// can map to the right HTTP status (OAuth-4/5/6 in QA's W1.9 test plan).
var (
	ErrOAuthExchange   = errors.New("slack oauth code exchange failed")
	ErrOAuthMalformed  = errors.New("slack oauth response malformed")
	ErrOAuthScopeDrift = errors.New("slack returned fewer scopes than requested")
)

// ExchangeCode posts the authorization code to oauth.v2.access. ctx must
// carry a timeout (caller is responsible for 5-10s bound). Returns the
// parsed response on ok=true; ErrOAuthExchange wrapping the Slack error
// string on ok=false; ErrOAuthMalformed if the body isn't valid JSON.
func (c *OAuthClient) ExchangeCode(ctx context.Context, code string) (*OAuthAccessResponse, error) {
	form := url.Values{}
	form.Set("client_id", c.App.ClientID)
	form.Set("client_secret", c.App.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", c.App.OAuthRedirectURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.BaseURL+"/api/oauth.v2.access", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOAuthExchange, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %v", ErrOAuthExchange, err)
	}

	// OAuth-5: Slack should always return JSON, but a misbehaving proxy or
	// outage page can return HTML. Detect and surface — never let a JSON
	// unmarshal panic crash the proxy.
	var out OAuthAccessResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("%w: %v (body starts: %q)", ErrOAuthMalformed, err, snippet(body, 64))
	}

	// OAuth-4: Slack returned ok=false. Surface its error string so the
	// dashboard can show "invalid_code" or whatever they sent back.
	if !out.OK {
		errMsg := out.Error
		if errMsg == "" {
			errMsg = "unknown"
		}
		return nil, fmt.Errorf("%w: %s", ErrOAuthExchange, errMsg)
	}
	return &out, nil
}

// ValidateScopes checks the granted scope string includes every required
// scope. OAuth-6 in QA's W1.9 test plan. The handler calls this AFTER
// ExchangeCode succeeds and rejects with 400 if drift is detected.
func ValidateScopes(granted string) error {
	have := make(map[string]struct{})
	for _, s := range strings.Split(granted, ",") {
		have[strings.TrimSpace(s)] = struct{}{}
	}
	var missing []string
	for _, want := range RequiredScopes {
		if _, ok := have[want]; !ok {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing %s", ErrOAuthScopeDrift, strings.Join(missing, ","))
	}
	return nil
}

func snippet(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n])
}

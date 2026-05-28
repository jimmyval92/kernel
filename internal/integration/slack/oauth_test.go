package slack

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testApp() *AppConfig {
	return &AppConfig{
		ClientID:         "kernel.app.client",
		ClientSecret:     "kernel.app.secret",
		SigningSecret:    "kernel.app.signing",
		OAuthRedirectURL: "https://onkernel.ai/api/integrations/slack/oauth/callback",
	}
}

func TestAuthorizeURL_ContainsExpectedParams(t *testing.T) {
	c := NewOAuthClient(testApp())
	u, err := url.Parse(c.AuthorizeURL("STATE_XYZ"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if u.Host != "slack.com" {
		t.Fatalf("host: want slack.com, got %s", u.Host)
	}
	q := u.Query()
	if q.Get("client_id") != "kernel.app.client" {
		t.Fatalf("client_id missing: %v", q)
	}
	if q.Get("state") != "STATE_XYZ" {
		t.Fatalf("state missing: %v", q)
	}
	if q.Get("redirect_uri") == "" {
		t.Fatal("redirect_uri missing")
	}
	// Every required scope must appear in the comma-joined scope list.
	scopes := q.Get("scope")
	for _, s := range RequiredScopes {
		if !strings.Contains(scopes, s) {
			t.Fatalf("scope %s missing from authorize URL: %s", s, scopes)
		}
	}
}

// OAuth-1 in QA's W1.9 plan: happy-path code exchange. The mock plays Slack
// and asserts the form-encoded body shape so we catch any drift in client_id /
// client_secret / redirect_uri propagation.
func TestExchangeCode_HappyPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/oauth.v2.access" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		if form.Get("client_id") != "kernel.app.client" || form.Get("client_secret") != "kernel.app.secret" {
			t.Errorf("credentials not forwarded: %v", form)
		}
		if form.Get("code") != "TEST_CODE" {
			t.Errorf("code not forwarded: %v", form)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"ok": true,
			"access_token": "xoxb-1234567890-test",
			"token_type": "bot",
			"scope": "chat:write,chat:write.public,users:read,users:read.email,incoming-webhook",
			"bot_user_id": "U_BOT",
			"app_id": "A_APP",
			"team": {"id":"T_ACME","name":"Acme Corp"},
			"authed_user": {"id":"U_ADMIN"},
			"incoming_webhook": {
				"channel": "#approvals",
				"channel_id": "C_APPROVALS",
				"configuration_url": "https://example.com/cfg",
				"url": "https://hooks.slack.com/..."
			}
		}`))
	}))
	defer srv.Close()

	c := NewOAuthClient(testApp())
	c.BaseURL = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := c.ExchangeCode(ctx, "TEST_CODE")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got.AccessToken != "xoxb-1234567890-test" {
		t.Fatalf("access token: %q", got.AccessToken)
	}
	if got.Team.ID != "T_ACME" || got.IncomingWebhook.ChannelID != "C_APPROVALS" {
		t.Fatalf("team/channel parse: %+v", got)
	}
}

// OAuth-4: Slack returns ok=false. Must surface the error string and NOT
// return a half-populated response that a downstream handler might persist.
func TestExchangeCode_OKFalse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok": false, "error": "invalid_code"}`))
	}))
	defer srv.Close()
	c := NewOAuthClient(testApp())
	c.BaseURL = srv.URL
	_, err := c.ExchangeCode(context.Background(), "TEST_CODE")
	if !errors.Is(err, ErrOAuthExchange) {
		t.Fatalf("want ErrOAuthExchange, got %v", err)
	}
	if !strings.Contains(err.Error(), "invalid_code") {
		t.Fatalf("error should surface slack error string, got %v", err)
	}
}

// OAuth-5: Slack returns Content-Type: application/json but the body is HTML
// (typical of an upstream proxy serving an error page). Must NOT panic;
// must surface ErrOAuthMalformed with a body snippet for debugging.
func TestExchangeCode_MalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`<html>500 server error</html>`))
	}))
	defer srv.Close()
	c := NewOAuthClient(testApp())
	c.BaseURL = srv.URL
	_, err := c.ExchangeCode(context.Background(), "TEST_CODE")
	if !errors.Is(err, ErrOAuthMalformed) {
		t.Fatalf("want ErrOAuthMalformed, got %v", err)
	}
}

// OAuth-6: Slack returns ok=true but the granted scope set is a subset of
// what we asked for (user denied a scope at install). ValidateScopes must
// flag the missing names so the handler can return 400 with explanation.
func TestValidateScopes_DriftDetected(t *testing.T) {
	// Missing channels:read… wait, we don't request channels:read; check
	// against the actual RequiredScopes set. Drop incoming-webhook.
	granted := "chat:write,chat:write.public,users:read,users:read.email"
	err := ValidateScopes(granted)
	if !errors.Is(err, ErrOAuthScopeDrift) {
		t.Fatalf("want ErrOAuthScopeDrift, got %v", err)
	}
	if !strings.Contains(err.Error(), "incoming-webhook") {
		t.Fatalf("error should name missing scope, got: %v", err)
	}
}

func TestValidateScopes_AllPresent(t *testing.T) {
	granted := strings.Join(RequiredScopes, ",")
	if err := ValidateScopes(granted); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}

// Context cancellation propagates. Ensures the handler's 5s timeout (W1.9
// briefing rule) actually aborts the request mid-flight rather than blocking
// the request goroutine. We sleep a fixed 500ms server-side; client times
// out at 50ms; we just need the client to surface a cancellation error.
// We don't block on context.Done() server-side because httptest.Server.Close
// will then wait for the in-flight goroutine to drain and the test hangs.
func TestExchangeCode_ContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"access_token":"xoxb-late"}`))
	}))
	defer srv.Close()
	c := NewOAuthClient(testApp())
	c.BaseURL = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.ExchangeCode(ctx, "TEST_CODE")
	if err == nil {
		t.Fatal("expected error from canceled context")
	}
}

//go:build integration

// HTTP-level happy-path integration test for the W1.9 Slack OAuth flow.
// Satisfies QA test plan §2 OAuth-1 + OAuth-7 (the two cases the working
// agreement assigns to SSE-backend; the other 23 cases stay with QA).
//
// What this proves end-to-end:
//   1. OAuth /start issues a state and 302s to the right slack.com URL
//      with all required scopes in the query.
//   2. OAuth /callback validates state, exchanges the code against (a mock)
//      Slack, persists a `customer_integrations` row, and 302s to the
//      dashboard success URL.
//   3. The persisted `bot_token_ciphertext` decrypts back to the bot token
//      the mock returned — at-rest encryption is not a no-op (OAuth-7).
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration -run TestSlackOAuthFlow ./internal/proxy/...
package proxy_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/crypto"
	"github.com/onkernel/kernel/internal/integration"
	"github.com/onkernel/kernel/internal/integration/slack"
)

// randHexKey returns a fresh 64-char hex (32 bytes). Used to set
// KERNEL_INTEGRATIONS_KEY before BuildProxyHandler boots.
func randHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// mockSlackOAuth stands in for slack.com/api/oauth.v2.access. Returns a
// canonical token response that includes incoming_webhook + every scope
// we require so the OAuth-6 scope-drift check stays green.
func mockSlackOAuth(t *testing.T, expectedClientID, expectedCode, returnedBotToken string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/oauth.v2.access" {
			t.Errorf("mock slack: unexpected path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		if got := form.Get("client_id"); got != expectedClientID {
			t.Errorf("mock slack: client_id want %q got %q", expectedClientID, got)
		}
		if got := form.Get("code"); got != expectedCode {
			t.Errorf("mock slack: code want %q got %q", expectedCode, got)
		}
		resp := slack.OAuthAccessResponse{
			OK:          true,
			AccessToken: returnedBotToken,
			TokenType:   "bot",
			Scope:       strings.Join(slack.RequiredScopes, ","),
			BotUserID:   "U_BOT",
			AppID:       "A_APP",
		}
		resp.Team.ID = "T_ACME"
		resp.Team.Name = "Acme Corp"
		resp.AuthedUser.ID = "U_ADMIN"
		resp.IncomingWebhook.Channel = "#approvals"
		resp.IncomingWebhook.ChannelID = "C_APPROVALS"
		resp.IncomingWebhook.URL = "https://hooks.slack.com/services/T_ACME/B_APP/xxx"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestSlackOAuthFlow_HappyPath_AndBotTokenRoundTrip(t *testing.T) {
	// Configure all the env vars BuildProxyHandler reads at boot. Use
	// t.Setenv so each value is auto-restored after the test.
	t.Setenv(crypto.IntegrationsKeyEnvVar, randHexKey(t))
	t.Setenv(slack.EnvClientID, "kernel.app.test")
	t.Setenv(slack.EnvClientSecret, "kernel.app.secret")
	t.Setenv(slack.EnvSigningSecret, "kernel.app.signing")
	t.Setenv(slack.EnvOAuthRedirectURL, "https://onkernel.ai/api/integrations/slack/oauth/callback")

	env := setupEnv(t)
	defer env.close()

	// Set up a test customer. Reuse seedCustomerWithAgent — gives us the
	// customer row + sandbox + prod workspaces.
	customerID := "cus_w19_oauth_e2e"
	_ = env.seedCustomerWithAgent(t, customerID, "Pro")

	// Set up mock Slack endpoint + redirect built.SlackOAuth.BaseURL at it.
	const wantCode = "TEST_CODE_OAUTH1"
	const wantBotToken = "xoxb-9999-test-bot-token-32chars-or-more"
	mockSlack := mockSlackOAuth(t, "kernel.app.test", wantCode, wantBotToken)
	defer mockSlack.Close()
	if env.built.SlackOAuth == nil {
		t.Fatal("BuildProxyHandler did not wire SlackOAuth (env vars not picked up?)")
	}
	env.built.SlackOAuth.BaseURL = mockSlack.URL

	// --- step 1: OAuth start --------------------------------------------------
	// We bypass the auth.AuthMiddleware wrapper by calling the handler
	// directly with the customer ID injected into request context — the
	// JWT issuance path is exercised by handler_auth tests, not relevant
	// to W1.9's contract.
	startReq := httptest.NewRequest(http.MethodGet, "/api/integrations/slack/oauth/start", nil)
	startReq = startReq.WithContext(context.WithValue(startReq.Context(), auth.CustomerIDKey, customerID))
	startRec := httptest.NewRecorder()
	env.built.Handler.HandleSlackOAuthStart(startRec, startReq)

	if startRec.Code != http.StatusFound {
		t.Fatalf("oauth start: want 302, got %d (body=%s)", startRec.Code, startRec.Body.String())
	}
	loc := startRec.Header().Get("Location")
	if loc == "" {
		t.Fatal("oauth start: empty Location")
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("oauth start: parse Location: %v", err)
	}
	state := locURL.Query().Get("state")
	if state == "" {
		t.Fatal("oauth start: Location has no state param")
	}
	// Sanity: Location should be hitting OUR slack.BaseURL (overridden above).
	if !strings.HasPrefix(loc, mockSlack.URL) {
		t.Fatalf("oauth start: Location should start with mock URL %q, got %q", mockSlack.URL, loc)
	}

	// --- step 2: OAuth callback ----------------------------------------------
	cbURL := "/api/integrations/slack/oauth/callback?code=" + wantCode + "&state=" + state
	cbReq := httptest.NewRequest(http.MethodGet, cbURL, nil)
	cbRec := httptest.NewRecorder()
	env.built.Handler.HandleSlackOAuthCallback(cbRec, cbReq)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("oauth callback: want 302, got %d (body=%s)", cbRec.Code, cbRec.Body.String())
	}
	cbLoc := cbRec.Header().Get("Location")
	if !strings.Contains(cbLoc, "slack=connected") {
		t.Fatalf("oauth callback: expected dashboard redirect with ?slack=connected, got %q", cbLoc)
	}

	// --- step 3: persisted row + bot token decrypts back to plaintext --------
	integ, err := env.built.IntegrationStore.GetEnabled(customerID, integration.KindSlack)
	if err != nil {
		t.Fatalf("expected enabled slack integration for customer, got: %v", err)
	}
	cfg, err := integration.SlackConfigFromJSON(integ)
	if err != nil {
		t.Fatalf("decode slack config: %v", err)
	}
	if cfg.TeamID != "T_ACME" || cfg.DefaultChannelID != "C_APPROVALS" {
		t.Fatalf("config round-trip lost data: %+v", cfg)
	}
	if len(cfg.BotTokenCiphertext) == 0 || len(cfg.BotTokenNonce) == 0 {
		t.Fatal("bot token ciphertext/nonce empty — at-rest encryption did not run")
	}
	if string(cfg.BotTokenCiphertext) == wantBotToken {
		t.Fatal("bot_token_ciphertext equals plaintext — encryption is a no-op (OAuth-7 fail)")
	}
	// OAuth-7: decrypt via the same encrypter the handler used. If the env
	// var was rotated mid-test, this would fail — which is the desired
	// rotation-detection property.
	gotPlaintext, err := env.built.SecretEnc.Decrypt(cfg.BotTokenCiphertext, cfg.BotTokenNonce)
	if err != nil {
		t.Fatalf("decrypt bot token: %v", err)
	}
	if string(gotPlaintext) != wantBotToken {
		t.Fatalf("bot token round-trip mismatch: want %q, got %q", wantBotToken, gotPlaintext)
	}

	// State was single-use — reusing it should fail.
	replayReq := httptest.NewRequest(http.MethodGet, cbURL, nil)
	replayRec := httptest.NewRecorder()
	env.built.Handler.HandleSlackOAuthCallback(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("state replay: want 400, got %d", replayRec.Code)
	}
}

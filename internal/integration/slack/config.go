// Package slack implements the Slack OAuth flow + Block Kit dispatch + Slack
// interaction callback handler for W1.9. v1 ships a single Kernel-owned
// Slack app (per §9.4 — Jimmy didn't override the Kernel-owned-for-v1
// default). The customer-owned-app migration path is sketched at
// kernel-docs/engineering/slack-customer-owned-migration.md so the first
// Enterprise ask is a 1-week task.
package slack

import (
	"errors"
	"fmt"
	"os"
)

// Env var names. Surfaced as constants so logs/errors stay grep-able.
const (
	EnvClientID        = "KERNEL_SLACK_CLIENT_ID"
	EnvClientSecret    = "KERNEL_SLACK_CLIENT_SECRET"
	EnvSigningSecret   = "KERNEL_SLACK_SIGNING_SECRET"
	EnvOAuthRedirectURL = "KERNEL_SLACK_REDIRECT_URL"
)

// AppConfig is the Kernel-owned Slack app's static config, loaded once at
// boot. Values come from env vars; missing values are surfaced as typed
// errors so the OAuth-start handler can return 503 with a clear "Slack
// integration not configured on this deploy" message instead of a 500.
type AppConfig struct {
	ClientID        string
	ClientSecret    string
	SigningSecret   string
	OAuthRedirectURL string
}

// RequiredScopes are the minimal Slack bot scopes we request at install.
// Stay in lockstep with what dispatch + callback actually use:
//   - chat:write          → post the Block Kit approval message
//   - chat:write.public   → post into channels the bot wasn't invited to (UX)
//   - users:read          → look up the approver after callback
//   - users:read.email    → record approver_email per Audit-1 in QA's W1.9 plan
//   - incoming-webhook    → triggers Slack's channel-picker UI at install
//                           and returns {incoming_webhook.channel,channel_id}
//                           which we persist as default_channel_id/name
var RequiredScopes = []string{
	"chat:write",
	"chat:write.public",
	"users:read",
	"users:read.email",
	"incoming-webhook",
}

// ErrNotConfigured is the sentinel returned when one of the env vars is
// missing. Boot can use this to log a soft-warning; the OAuth-start
// handler uses it to return a typed error (Boot-2 in the test plan).
var ErrNotConfigured = errors.New("slack app not configured")

// LoadAppConfigFromEnv reads all four env vars. Returns ErrNotConfigured
// (wrapped) naming the first missing one so misconfig is obvious.
func LoadAppConfigFromEnv() (*AppConfig, error) {
	cfg := &AppConfig{
		ClientID:         os.Getenv(EnvClientID),
		ClientSecret:     os.Getenv(EnvClientSecret),
		SigningSecret:    os.Getenv(EnvSigningSecret),
		OAuthRedirectURL: os.Getenv(EnvOAuthRedirectURL),
	}
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: %s unset", ErrNotConfigured, EnvClientID)
	}
	if cfg.ClientSecret == "" {
		return nil, fmt.Errorf("%w: %s unset", ErrNotConfigured, EnvClientSecret)
	}
	if cfg.SigningSecret == "" {
		return nil, fmt.Errorf("%w: %s unset", ErrNotConfigured, EnvSigningSecret)
	}
	if cfg.OAuthRedirectURL == "" {
		return nil, fmt.Errorf("%w: %s unset", ErrNotConfigured, EnvOAuthRedirectURL)
	}
	return cfg, nil
}

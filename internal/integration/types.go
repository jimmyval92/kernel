// Package integration models customer-connected outbound notification and
// export integrations. v1 consumer: W1.9 Slack approval routing for
// REQUIRE_HUMAN verdicts. Future consumers: D1 SIEM (Datadog / Splunk HEC /
// syslog-CEF), D4 SOAR (Jira / PagerDuty). One row per (customer, kind,
// workspace) lives in `customer_integrations`; per-kind variable config lives
// in the JSONB blob and is typed by the per-kind config struct here.
//
// Routing model for Slack is customer-wide, not per-policy. See ADR-0001 at
// kernel-docs/engineering/adr/0001-slack-routing-customer-wide-v1.md.
package integration

import (
	"errors"
	"time"
)

// Kind enumerates the integration kinds the `customer_integrations.kind`
// CHECK constraint accepts (migration 000023). Stay in sync with the SQL
// CHECK list — adding a kind here without updating the migration is a
// silent INSERT failure at the SQL boundary.
type Kind string

const (
	KindSlack      Kind = "slack"
	KindWebhook    Kind = "webhook"
	KindDatadog    Kind = "datadog"
	KindSplunkHEC  Kind = "splunk_hec"
	KindSyslogCEF  Kind = "syslog_cef"
	KindJira       Kind = "jira"
	KindPagerDuty  Kind = "pagerduty"
)

// AllKinds returns every valid Kind. Used at boot for the CHECK-constraint
// crosscheck and by the dashboard /api/integrations listing.
func AllKinds() []Kind {
	return []Kind{KindSlack, KindWebhook, KindDatadog, KindSplunkHEC, KindSyslogCEF, KindJira, KindPagerDuty}
}

// Integration is one row in `customer_integrations`. ConfigJSON is the raw
// per-kind blob persisted as JSONB; callers decode it via the kind-specific
// helper (e.g. SlackConfigFromJSON).
type Integration struct {
	ID          string    `json:"id"`
	CustomerID  string    `json:"customer_id"`
	WorkspaceID string    `json:"workspace_id,omitempty"`
	Kind        Kind      `json:"kind"`
	ConfigJSON  []byte    `json:"-"` // opaque to callers — decode via kind helpers
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// SlackConfig is the typed shape of `config_json` for kind='slack'. The bot
// token is stored encrypted at rest (see internal/crypto.SecretEncrypter and
// `KERNEL_INTEGRATIONS_KEY`). Callers never persist the plaintext.
//
// Field set is driven by QA's W1.9 test plan (OAuth-1 expectations):
//
//	{ bot_token_ciphertext, bot_token_nonce,
//	  team_id, team_name,
//	  default_channel_id, default_channel_name,
//	  authed_user_id, scopes[] }
type SlackConfig struct {
	BotTokenCiphertext []byte   `json:"bot_token_ciphertext"`
	BotTokenNonce      []byte   `json:"bot_token_nonce"`
	TeamID             string   `json:"team_id"`
	TeamName           string   `json:"team_name"`
	DefaultChannelID   string   `json:"default_channel_id"`
	DefaultChannelName string   `json:"default_channel_name"`
	AuthedUserID       string   `json:"authed_user_id"`
	Scopes             []string `json:"scopes"`
}

// HasScope reports whether the granted scope set includes name. Used at
// callback time for OAuth-6 (scope-drift rejection).
func (s SlackConfig) HasScope(name string) bool {
	for _, sc := range s.Scopes {
		if sc == name {
			return true
		}
	}
	return false
}

// Sentinel errors. Store impls return these where they apply so callers can
// branch (e.g. handler returns 404 on ErrNotFound, 409 on ErrDuplicateKind).
var (
	ErrNotFound      = errors.New("integration not found")
	ErrInvalidKind   = errors.New("invalid integration kind")
	ErrInvalidConfig = errors.New("invalid integration config")
)

// ValidKind returns ErrInvalidKind if k isn't in AllKinds(). Cheap guard at
// the API boundary so we surface a 400 before the SQL CHECK fires.
func ValidKind(k Kind) error {
	for _, valid := range AllKinds() {
		if k == valid {
			return nil
		}
	}
	return ErrInvalidKind
}

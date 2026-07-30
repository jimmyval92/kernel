package proxy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/onkernel/kernel/internal/approval"
	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/circuit"
	"github.com/onkernel/kernel/internal/control"
	"github.com/onkernel/kernel/internal/crypto"
	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/email"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/integration"
	"github.com/onkernel/kernel/internal/integration/notion"
	"github.com/onkernel/kernel/internal/integration/slack"
	"github.com/onkernel/kernel/internal/notification"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/playground"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/session"
	"github.com/onkernel/kernel/internal/token"
	"github.com/onkernel/kernel/internal/webhook"
)

// BuildOpts controls optional behaviour during proxy assembly. Empty values get
// production defaults — tests pass non-zero values where they need to diverge.
type BuildOpts struct {
	// EnablePlayground seeds the public sandbox customer + 4 demo agents and
	// wires their API keys onto the handler. Matches PLAYGROUND_ENABLED=true.
	EnablePlayground bool
	// PlaygroundEcho is the URL the seeded webhook targets ("mock", "postgres")
	// point at. Production uses the proxy's own /internal/playground-echo;
	// tests pass an httptest.Server URL.
	PlaygroundEcho string
	// SkipApprovalWorker omits the approval store's background timeout ticker.
	// Tests set this true to avoid the goroutine leak between runs; production
	// always wants the worker.
	SkipApprovalWorker bool
	// SkipWebhookWorker omits the outbound-webhook delivery goroutine.
	// Sprint 03 §4 — tests that drive the worker manually (processOne)
	// set this true; production wants the polling ticker on.
	SkipWebhookWorker bool

	// EmailDispatcher overrides the default email dispatcher selection
	// (Postmark when POSTMARK_SERVER_TOKEN is set, LogDispatcher otherwise).
	// Tests inject a stub here to assert "Send was called with X" without
	// hitting the network. nil → use default selection.
	EmailDispatcher email.Dispatcher
}

// Built bundles the proxy handler plus the underlying stores. main.go consumes
// .Handler; integration tests consume .Handler for HTTP routing and the
// individual stores for state assertions.
type Built struct {
	Handler        *ProxyHandler
	PlanManager    *plan.Manager
	AgentStore     identity.AgentStore
	AuditStore     *audit.PgAuditStore
	CustomerStore  *customer.Store
	Engine         *policy.Engine
	PolicyStore    *policy.PgPolicyStore
	ApprovalStore  approval.ApprovalStore
	SessionStore   *session.Store
	ControlStore   control.Store
	CircuitManager *circuit.Manager
	TokenStore     *token.TokenStore
	NotifService   *notification.Service
	PlaygroundKeys map[string]string

	// W1.9 — Slack integration plumbing. IntegrationStore is always set;
	// the others are nil if Slack isn't configured on this deploy. The
	// handlers return a typed 503 in that case instead of 500.
	IntegrationStore integration.Store
	SlackOAuth       *slack.OAuthClient
	SlackState       *slack.StateStore
	SlackDispatcher  *slack.Dispatcher
	SecretEnc        *crypto.SecretEncrypter
	// W2.1 — Ed25519 audit signer. The public half is served at
	// /.well-known/kernel-audit-signing-key.pem for offline chain verification.
	AuditSigner audit.AuditSigner

	// Sprint 03 §4 — outbound webhooks.
	WebhookStore      *webhook.PgStore
	WebhookDispatcher *webhook.Dispatcher
	WebhookWorker     *webhook.Worker

	// Sprint 03 §2 / ADR-0007 — transactional email dispatcher. Always non-nil
	// (falls back to LogDispatcher if POSTMARK_SERVER_TOKEN is unset) so
	// trigger sites never have to nil-check before firing.
	EmailDispatcher email.Dispatcher
	EmailLogStore   email.EmailLog

	// Sprint 03 §5 — per-user notification preferences. Exposed on
	// Built so integration tests can write prefs directly without
	// going through the HTTP endpoint when the test only cares about
	// the resolver behaviour.
	NotifPrefStore notification.PreferenceStore
	NotifPrefs     *notification.PreferenceResolver
}

// BuildProxyHandler assembles every store, the policy engine, the circuit
// manager, the optional playground seed, and the final ProxyHandler against the
// supplied *sql.DB and vault config. It sets audit.GlobalStore as a side effect
// (the audit package emits via a package-level global). Migrations must have
// run before this is called.
func BuildProxyHandler(db *sql.DB, vCfg *policy.VaultConfig, opts BuildOpts) (*Built, error) {
	agentStore := identity.NewPgAgentStore(db)

	auditStore := audit.NewPgAuditStore(db)
	// W2.1 — wire the per-customer tamper-evident hash chain. Uses
	// LoadOrGenerateAuditSigner: production deploys set
	// KERNEL_AUDIT_SIGNING_KEY_PRIVATE (PEM-encoded PKCS#8 Ed25519); dev
	// without the env var gets an ephemeral signer + loud warning. The
	// chain serializes audit writes within a customer via Postgres
	// advisory locks; cross-customer writes proceed in parallel.
	auditSigner := audit.LoadOrGenerateAuditSigner()
	auditStore.SetChainComputer(audit.NewChainComputer(db, auditSigner))
	audit.GlobalStore = auditStore

	tokenStore := token.NewTokenStore()

	approvalStore := approval.NewPgApprovalStore(db)
	if !opts.SkipApprovalWorker {
		approvalStore.StartTimeoutWorker()
	}

	sessionStore := session.NewStore()

	policyStore := policy.NewPgPolicyStore(db)
	engine := policy.NewEngine(policyStore)

	controlStore := control.NewPgControlStore(db)

	planManager := plan.NewManager(db)
	customerStore := customer.NewStore(db)
	notifService := notification.NewService()

	cbCfg := vCfg.CircuitBreaker.Defaults
	if cbCfg.ErrorThreshold == 0 {
		cbCfg.ErrorThreshold = 10
	}
	if cbCfg.WindowSeconds == 0 {
		cbCfg.WindowSeconds = 300
	}
	if cbCfg.CooldownSeconds == 0 {
		cbCfg.CooldownSeconds = 60
	}
	if cbCfg.RateLimitHourly == 0 {
		cbCfg.RateLimitHourly = 1000
	}
	circuitManager := circuit.NewManager(circuit.Thresholds{
		ErrorThreshold:  cbCfg.ErrorThreshold,
		WindowSeconds:   cbCfg.WindowSeconds,
		CooldownSeconds: cbCfg.CooldownSeconds,
		RateLimitHourly: cbCfg.RateLimitHourly,
	})

	handler := NewProxyHandler(engine, agentStore, tokenStore, vCfg.Targets, circuitManager, approvalStore, sessionStore, controlStore, planManager, customerStore, notifService, policyStore, auditStore)

	// Sprint 03 §2 / ADR-0007 — wire the email dispatcher. Tests inject a stub
	// via opts.EmailDispatcher; otherwise we pick Postmark (when the token
	// is set) or fall back to LogDispatcher. Either way every send writes to
	// email_log so deliverability stays auditable.
	emailLogStore := email.NewPgLogStore(db)
	var emailDispatcher email.Dispatcher
	if opts.EmailDispatcher != nil {
		emailDispatcher = opts.EmailDispatcher
	} else if token := os.Getenv("POSTMARK_SERVER_TOKEN"); token != "" {
		dashURL := os.Getenv("DASHBOARD_URL")
		if dashURL == "" {
			dashURL = "https://app.onkernel.ai"
		}
		emailDispatcher = email.NewPostmarkDispatcher(email.NewPostmarkClient(token), emailLogStore, dashURL)
	} else {
		emailDispatcher = email.NewLogDispatcher(emailLogStore)
		slog.Warn("POSTMARK_SERVER_TOKEN unset; email dispatcher will skip all sends (rows still recorded in email_log)")
	}
	handler.EmailDispatcher = emailDispatcher

	// Sprint 03 §2 (final wire) — trusted_devices store. Always wired
	// (no env-gate); a nil store would silently suppress the new-device-
	// login email which is the failure mode the alert exists to prevent.
	handler.TrustedDevices = auth.NewPgTrustedDevices(db)

	// Sprint 03 §5 — wire the notification preferences store + resolver.
	// Always constructed (the store is cheap; just wraps *sql.DB), so
	// every dispatch path can consult the resolver without nil-checking.
	// A nil store would mean ShouldSend defaults to "send" — fine in
	// development but obscures bugs where the store wiring drifted.
	notifPrefStore := notification.NewPgPreferenceStore(db)
	handler.NotifPrefStore = notifPrefStore
	handler.NotifPrefs = notification.NewPreferenceResolver(notifPrefStore)

	// Sprint 03 §6 — per-instance audit-stream rate-limit bucket. Each
	// boot gets a fresh bucket so test runs can't share 1Hz state with
	// each other (and certainly not with prod).
	handler.AuditStreamBucket = newAuditStreamRateBucket()

	// W1.9 — wire the Slack integration plumbing. IntegrationStore is always
	// constructed (cheap, just wraps *sql.DB). The Slack-specific pieces are
	// only built if env vars are present; otherwise the handler returns a
	// typed 503 from the OAuth-start endpoint.
	//
	// Boot fail-closed rule (Boot-1 in QA's W1.9 test plan): if any Slack
	// integration rows exist in the DB AND KERNEL_INTEGRATIONS_KEY is unset,
	// refuse to start. Otherwise the dispatch goroutine would panic at first
	// production REQUIRE_HUMAN when it tries to decrypt the bot token.
	integrationStore := integration.NewPgStore(db)
	secretEnc, secretErr := crypto.LoadIntegrationsKeyFromEnv()
	if secretErr != nil && !errors.Is(secretErr, crypto.ErrIntegrationsKeyUnset) {
		return nil, fmt.Errorf("BuildProxyHandler: load integrations key: %w", secretErr)
	}
	if secretEnc == nil {
		// Key is unset. Only fatal if Slack integration rows already exist.
		n, countErr := integrationStore.CountByKind(integration.KindSlack)
		if countErr != nil {
			return nil, fmt.Errorf("BuildProxyHandler: count slack integrations: %w", countErr)
		}
		if n > 0 {
			return nil, fmt.Errorf("BuildProxyHandler: FATAL: %d slack integration row(s) exist but %s is unset — refusing to start",
				n, crypto.IntegrationsKeyEnvVar)
		}
		slog.Warn("integrations encryption key unset; Slack OAuth flow will return 503 until set",
			"env_var", crypto.IntegrationsKeyEnvVar)
	}
	slackApp, slackAppErr := slack.LoadAppConfigFromEnv()
	if slackAppErr != nil && !errors.Is(slackAppErr, slack.ErrNotConfigured) {
		return nil, fmt.Errorf("BuildProxyHandler: load slack app config: %w", slackAppErr)
	}
	var slackOAuth *slack.OAuthClient
	var slackState *slack.StateStore
	var slackDispatcher *slack.Dispatcher
	if slackApp != nil {
		slackOAuth = slack.NewOAuthClient(slackApp)
		slackState = slack.NewStateStore()
		slackDispatcher = slack.NewDispatcher()
	} else {
		slog.Warn("slack app not configured; Slack OAuth flow will return 503 until set",
			"env_vars", []string{slack.EnvClientID, slack.EnvClientSecret, slack.EnvSigningSecret, slack.EnvOAuthRedirectURL})
	}
	handler.IntegrationStore = integrationStore
	handler.SlackOAuth = slackOAuth
	handler.SlackState = slackState
	handler.SlackDispatcher = slackDispatcher
	handler.SecretEnc = secretEnc

	// Internal growth notifier (Notion-as-CRM). nil unless NOTION_TOKEN +
	// NOTION_EVENTS_DB_ID are set — ships dormant, lights up when configured.
	handler.NotionNotifier = notion.NewFromEnv()

	// Sprint 03 §4 — outbound webhook fan-out. Store + dispatcher always
	// wired; the worker only starts when SkipWebhookWorker is false (tests
	// keep it off to avoid goroutine leaks between runs; production wants it).
	webhookStore := webhook.NewPgStore(db)
	webhookDispatcher := webhook.NewDispatcher(webhookStore)
	handler.WebhookStore = webhookStore
	handler.WebhookDispatcher = webhookDispatcher
	// Production wiring: leave Handler.WebhookURLValidator nil so
	// webhookURLValidator() falls back to DefaultValidator (strict). Pass
	// nil to NewWorker for the same default. The relaxed validator is
	// reachable ONLY from test code that explicitly assigns it — there is
	// no env-var or config switch. PSE review 2026-06-05.
	var webhookWorker *webhook.Worker
	if !opts.SkipWebhookWorker {
		webhookWorker = webhook.NewWorker(webhookStore, secretEnc, 0, nil)
		webhookWorker.Start(context.Background())
	}

	built := &Built{
		Handler:           handler,
		PlanManager:       planManager,
		AgentStore:        agentStore,
		AuditStore:        auditStore,
		CustomerStore:     customerStore,
		Engine:            engine,
		PolicyStore:       policyStore,
		ApprovalStore:     approvalStore,
		SessionStore:      sessionStore,
		ControlStore:      controlStore,
		CircuitManager:    circuitManager,
		TokenStore:        tokenStore,
		NotifService:      notifService,
		IntegrationStore:  integrationStore,
		SlackOAuth:        slackOAuth,
		SlackState:        slackState,
		SlackDispatcher:   slackDispatcher,
		SecretEnc:         secretEnc,
		AuditSigner:       auditSigner,
		WebhookStore:      webhookStore,
		WebhookDispatcher: webhookDispatcher,
		WebhookWorker:     webhookWorker,
		EmailDispatcher:   emailDispatcher,
		EmailLogStore:     emailLogStore,
		NotifPrefStore:    notifPrefStore,
		NotifPrefs:        handler.NotifPrefs,
	}

	if opts.EnablePlayground {
		seeded, err := playground.SeedPlayground(customerStore, agentStore, engine, opts.PlaygroundEcho)
		if err != nil {
			return nil, fmt.Errorf("BuildProxyHandler: playground seed: %w", err)
		}
		keys := make(map[string]string, len(seeded.Scenarios))
		for id, sc := range seeded.Scenarios {
			keys[string(id)] = sc.APIKey
		}
		handler.PlaygroundKeys = keys
		handler.PlaygroundDB = db
		built.PlaygroundKeys = keys
		slog.Info("playground enabled", "scenarios", len(seeded.Scenarios))
	}

	return built, nil
}

// Package notion is an INTERNAL growth notifier: it records account-activity
// events (a business registering, a sandbox login, a playground "try") as rows
// in one Notion database, so the team's Notion-as-CRM stays current without a
// human in the loop.
//
// This is deliberately NOT the per-customer Slack-style integration. There is
// one global Notion database and one static integration token (env config),
// shared across all customers. No OAuth, no per-tenant rows.
//
// Contract (mirrors the Slack dispatcher, ADR-0001 fail-open rule): every
// outbound call is time-bounded and best-effort. Notify() is fire-and-forget on
// a DETACHED context, so a slow or erroring Notion can never block or fail the
// originating register/login request. A nil *Notifier (token/db unset) is a
// safe no-op — the feature ships dormant and lights up when the secrets land.
package notion

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	// EnvToken / EnvDatabaseID are the two secrets that configure the notifier.
	EnvToken      = "NOTION_TOKEN"
	EnvDatabaseID = "NOTION_EVENTS_DB_ID"

	apiBaseURL = "https://api.notion.com"
	// Notion requires a pinned API version header on every request.
	apiVersion = "2022-06-28"
	// dispatchTimeout caps every outbound Notion call (Slack uses the same 5s).
	dispatchTimeout = 5 * time.Second
)

// Event kinds — these MUST match the `Event` select options Hugo created in the
// Notion database (see the setup guide). Writing an unknown option still works
// (Notion auto-adds it) but drifts the schema, so keep these in lock-step.
const (
	EventRegistered   = "registered"    // a business signed up (HandleRegisterBusiness)
	EventSandboxLogin = "sandbox_login" // a registered user logged in (HandleLogin)
	EventSandboxTry   = "sandbox_try"   // anonymous playground signup (HandlePlaygroundSignup)
)

// Event is one activity row to write. Email/Business may be empty (the
// anonymous playground try has no business); empty fields are omitted.
type Event struct {
	Type     string
	Email    string
	Business string
	When     time.Time
}

// Notifier writes activity rows to a Notion database.
type Notifier struct {
	token      string
	databaseID string
	baseURL    string
	httpClient *http.Client
}

// NewFromEnv builds a Notifier from NOTION_TOKEN + NOTION_EVENTS_DB_ID. Returns
// nil when either is unset, so callers get a no-op until the secrets are
// configured — the notifier is safe to deploy before Notion is set up.
func NewFromEnv() *Notifier {
	token := strings.TrimSpace(os.Getenv(EnvToken))
	db := normalizeDatabaseID(os.Getenv(EnvDatabaseID))
	if token == "" || db == "" {
		return nil
	}
	slog.Info("notion notifier configured", "database_id", db)
	return &Notifier{
		token:      token,
		databaseID: db,
		baseURL:    apiBaseURL,
		httpClient: &http.Client{Timeout: dispatchTimeout},
	}
}

// Notify records an event as a new Notion row. Fire-and-forget: it spawns a
// detached goroutine with its own timeout, so the originating request never
// waits on (or fails because of) Notion. No-op on a nil receiver.
func (n *Notifier) Notify(ev Event) {
	if n == nil {
		return
	}
	go func() {
		// Detached context: the request's context is already cancelled by the
		// time this runs, so we use Background + our own timeout.
		ctx, cancel := context.WithTimeout(context.Background(), dispatchTimeout)
		defer cancel()
		if err := n.post(ctx, ev); err != nil {
			slog.Warn("notion: notify failed", "event", ev.Type, "error", err)
		}
	}()
}

func (n *Notifier) post(ctx context.Context, ev Event) error {
	body, err := json.Marshal(n.buildPage(ev))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.baseURL+"/v1/pages", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+n.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Notion-Version", apiVersion)

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		// Redact the token in case Notion echoes the Authorization header back.
		return fmt.Errorf("notion api %d: %s", resp.StatusCode, redact(string(b), n.token))
	}
	return nil
}

// buildPage maps an Event to the Notion "create a page" payload. Property keys
// MUST match the database's column names exactly (Name, Event, Email, Business,
// When) — Notion matches properties by name, not position.
func (n *Notifier) buildPage(ev Event) map[string]any {
	when := ev.When
	if when.IsZero() {
		when = time.Now().UTC()
	}
	label := ev.Email
	if label == "" {
		label = "anonymous"
	}

	props := map[string]any{
		"Name":  titleProp(fmt.Sprintf("%s — %s", label, ev.Type)),
		"Event": selectProp(ev.Type),
		"When":  dateProp(when),
	}
	if ev.Email != "" {
		props["Email"] = map[string]any{"email": ev.Email}
	}
	if ev.Business != "" {
		props["Business"] = richTextProp(ev.Business)
	}

	return map[string]any{
		"parent":     map[string]any{"database_id": n.databaseID},
		"properties": props,
	}
}

func titleProp(s string) map[string]any {
	return map[string]any{"title": []map[string]any{{"text": map[string]any{"content": s}}}}
}

func richTextProp(s string) map[string]any {
	return map[string]any{"rich_text": []map[string]any{{"text": map[string]any{"content": s}}}}
}

func selectProp(name string) map[string]any {
	return map[string]any{"select": map[string]any{"name": name}}
}

func dateProp(t time.Time) map[string]any {
	return map[string]any{"date": map[string]any{"start": t.UTC().Format(time.RFC3339)}}
}

// dbIDRe matches a Notion id either as 32 hex chars or as a dashed UUID, so we
// accept a raw id, a dashed id, or a full database URL pasted into the env var.
var dbIDRe = regexp.MustCompile(`[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}`)

func normalizeDatabaseID(s string) string {
	m := dbIDRe.FindString(strings.TrimSpace(s))
	if m == "" {
		return ""
	}
	return strings.ReplaceAll(m, "-", "")
}

func redact(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "ntn_***")
}

package proxy

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/integration/notion"
	"github.com/onkernel/kernel/internal/playground"
)

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

type playgroundSignupRequest struct {
	Email string `json:"email"`
}

type playgroundScenarioOut struct {
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
	APIKey  string `json:"api_key"`
}

type playgroundSignupResponse struct {
	Token     string                  `json:"token"`
	ExpiresAt string                  `json:"expires_at"`
	Scenarios []playgroundScenarioOut `json:"scenarios"`
}

// HandlePlaygroundSignup is the email-gated entry point for the public sandbox.
// It writes a lead row to playground_signups and returns a 1-hour ephemeral JWT
// plus the scenario API keys so the client can fire actions directly against
// /v1/agent-action. NOT a real signup — no password, no user account.
func (h *ProxyHandler) HandlePlaygroundSignup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req playgroundSignupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	email := strings.TrimSpace(strings.ToLower(req.Email))
	if !emailRe.MatchString(email) || len(email) > 255 {
		http.Error(w, "Invalid email", http.StatusBadRequest)
		return
	}

	if h.PlaygroundKeys == nil || h.PlaygroundDB == nil {
		http.Error(w, "Playground not enabled", http.StatusServiceUnavailable)
		return
	}

	// Persist the lead. Failure here should not block the visitor — log and continue.
	id := uuid.New().String()
	ip := clientIP(r)
	ua := r.UserAgent()
	if _, err := h.PlaygroundDB.Exec(
		`INSERT INTO playground_signups (id, email, ip_address, user_agent) VALUES ($1, $2, $3, $4)`,
		id, email, ip, ua,
	); err != nil {
		slog.Warn("playground signup persist failed", "error", err, "email", email)
	} else {
		slog.Info("playground signup", "email", email, "ip", ip)
	}

	// Internal growth notifier — record the sandbox "try" in Notion-as-CRM.
	// Anonymous (no business). Fire-and-forget; no-op unless configured.
	h.NotionNotifier.Notify(notion.Event{
		Type:  notion.EventSandboxTry,
		Email: email,
		When:  time.Now().UTC(),
	})

	// Issue a 1-hour ephemeral JWT scoped to the playground customer.
	ttl := time.Hour
	tok, err := auth.GenerateTokenWithTTL(playground.CustomerID, email, "playground", ttl)
	if err != nil {
		http.Error(w, "Failed to issue token", http.StatusInternalServerError)
		return
	}

	scenarios := make([]playgroundScenarioOut, 0, len(h.PlaygroundKeys))
	for id, key := range h.PlaygroundKeys {
		scenarios = append(scenarios, playgroundScenarioOut{
			ID:      id,
			AgentID: "playground-" + id,
			APIKey:  key,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(playgroundSignupResponse{
		Token:     tok,
		ExpiresAt: time.Now().Add(ttl).UTC().Format(time.RFC3339),
		Scenarios: scenarios,
	})
}

// HandlePlaygroundEcho is the canned-response webhook for playground actions.
// Real customer backends are never called from playground sessions — every
// playground agent has its "mock" target pointing here. Returns scenario-aware
// responses so the demo feels real.
func (h *ProxyHandler) HandlePlaygroundEcho(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var payload map[string]interface{}
	_ = json.NewDecoder(r.Body).Decode(&payload)

	action, _ := payload["action"].(string)

	var result map[string]interface{}
	switch action {
	case "wire_transfer", "transfer", "payment":
		result = map[string]interface{}{
			"transfer_id": "txn_" + uuid.New().String()[:8],
			"status":      "settled",
			"message":     "Mock transfer executed in playground sandbox",
		}
	case "execute_query", "query":
		result = map[string]interface{}{
			"rows":    []map[string]interface{}{{"id": 1, "name": "Mock User"}},
			"message": "Mock query result from playground sandbox",
		}
	default:
		result = map[string]interface{}{
			"status":  "ok",
			"action":  action,
			"message": "Mock response from playground sandbox",
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// clientIP extracts the originating IP, honoring X-Forwarded-For when present.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// First entry is the original client
		if idx := strings.IndexByte(xff, ','); idx > 0 {
			return strings.TrimSpace(xff[:idx])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

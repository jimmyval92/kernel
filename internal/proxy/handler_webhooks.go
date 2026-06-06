package proxy

// Sprint 03 §4 — outbound webhook endpoints. Five operations:
//
//	POST   /api/webhooks                       create
//	GET    /api/webhooks                       list-mine
//	PATCH  /api/webhooks/{id}                  update url/enabled/event-types
//	POST   /api/webhooks/{id}/rotate-secret    new secret (shown once)
//	DELETE /api/webhooks/{id}                  soft-delete (preserves history)
//	GET    /api/webhooks/{id}/deliveries       last 100 attempts
//
// All five require a JWT and refuse to act on endpoints owned by a different
// customer — the store filters by claims.CustomerID inside its WHERE clause,
// so cross-tenant probes return 404 (NOT 403) and can't even confirm the
// endpoint exists. This is the #18-style tenant-isolation pattern PSE locked
// in earlier this sprint cycle.
//
// Webhook secret is the load-bearing field: it's the per-endpoint HMAC key.
// We generate it server-side (32 bytes of crypto/rand, hex-encoded → 64
// chars), seal it with the existing KERNEL_INTEGRATIONS_KEY AES-256-GCM
// encrypter, and return the plaintext exactly once — on the create response
// and on rotate. There is NO endpoint to re-fetch it.

import (
	cryptoRand "crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/webhook"
)

// HandleCreateWebhookEndpoint mints a new endpoint for the authenticated
// customer. Body: { url, enabled_event_types[] }. Response (only once):
// { id, url, enabled_event_types, secret }.
func (h *ProxyHandler) HandleCreateWebhookEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	customerID, ok := h.webhookCustomerID(w, r)
	if !ok {
		return
	}
	var req struct {
		URL               string   `json:"url"`
		EnabledEventTypes []string `json:"enabled_event_types"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" {
		http.Error(w, "url is required", http.StatusBadRequest)
		return
	}
	// Sprint 03 §4 — SSRF guard. Reject non-http(s) and any URL whose host
	// resolves to a private/loopback/link-local address (cloud metadata
	// endpoints are the canonical abuse). The injected validator is
	// DefaultValidator in production and LoopbackAllowingValidator under
	// integration tests; there is intentionally no env-var that toggles
	// this. Worker has its own copy for send-time DNS-rebinding defense —
	// see internal/webhook/url_safety.go's threat-model block.
	if err := h.webhookURLValidator().Validate(r.Context(), req.URL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": webhookURLErrorMessage(err)})
		return
	}
	for _, et := range req.EnabledEventTypes {
		if !webhook.IsValidEventType(et) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "unknown event type: " + et,
			})
			return
		}
	}

	plain, err := mintHexSecret(32)
	if err != nil {
		http.Error(w, "Failed to mint secret", http.StatusInternalServerError)
		return
	}
	if h.SecretEnc == nil {
		http.Error(w, "Encryption key not configured (KERNEL_INTEGRATIONS_KEY)", http.StatusServiceUnavailable)
		return
	}
	sealed, err := sealSecret(h.SecretEnc, plain)
	if err != nil {
		http.Error(w, "Failed to seal secret", http.StatusInternalServerError)
		return
	}

	ep := webhook.Endpoint{
		ID:                uuid.New().String(),
		CustomerID:        customerID,
		URL:               req.URL,
		SecretEncrypted:   sealed,
		EnabledEventTypes: req.EnabledEventTypes,
		Enabled:           true,
	}
	if err := h.WebhookStore.CreateEndpoint(ep); err != nil {
		http.Error(w, "Failed to persist webhook endpoint", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":                  ep.ID,
		"url":                 ep.URL,
		"enabled_event_types": ep.EnabledEventTypes,
		"enabled":             true,
		"secret":              plain,
		"message":             "Save the secret — it will NOT be shown again. Use it to verify the X-Kernel-Signature header on incoming deliveries.",
	})
}

// HandleListWebhookEndpoints returns every endpoint for the authenticated
// customer. Secrets are never included; the response surfaces id + url +
// flags + event subscription only.
func (h *ProxyHandler) HandleListWebhookEndpoints(w http.ResponseWriter, r *http.Request) {
	customerID, ok := h.webhookCustomerID(w, r)
	if !ok {
		return
	}
	eps, err := h.WebhookStore.ListEndpointsForCustomer(customerID)
	if err != nil {
		http.Error(w, "Failed to list endpoints", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]interface{}, 0, len(eps))
	for _, e := range eps {
		out = append(out, map[string]interface{}{
			"id":                  e.ID,
			"url":                 e.URL,
			"enabled":             e.Enabled,
			"enabled_event_types": e.EnabledEventTypes,
			"created_at":          e.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// HandlePatchWebhookEndpoint updates url / enabled / enabled_event_types.
// Cannot rotate secret here — use rotate-secret.
func (h *ProxyHandler) HandlePatchWebhookEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, customerID, ok := h.parseWebhookID(w, r, "/api/webhooks/")
	if !ok {
		return
	}
	var req struct {
		URL                *string   `json:"url,omitempty"`
		Enabled            *bool     `json:"enabled,omitempty"`
		EnabledEventTypes  *[]string `json:"enabled_event_types,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid body", http.StatusBadRequest)
		return
	}
	// Sprint 03 §4 — same SSRF guard as POST. Skipping this on PATCH would
	// let a customer create a clean URL then mutate it to an internal one.
	if req.URL != nil {
		if err := h.webhookURLValidator().Validate(r.Context(), *req.URL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": webhookURLErrorMessage(err)})
			return
		}
	}
	if req.EnabledEventTypes != nil {
		for _, et := range *req.EnabledEventTypes {
			if !webhook.IsValidEventType(et) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown event type: " + et})
				return
			}
		}
	}
	err := h.WebhookStore.UpdateEndpointFields(id, customerID, webhook.EndpointUpdate{
		URL: req.URL, Enabled: req.Enabled, EnabledEventTypes: req.EnabledEventTypes,
	})
	if err == sql.ErrNoRows {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Failed to update endpoint", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// HandleRotateWebhookSecret mints + persists a fresh secret. Old deliveries
// still in-flight will be re-signed with the NEW secret on their next
// attempt — surface that in the FE so the customer knows to update their
// verifier before re-enabling.
func (h *ProxyHandler) HandleRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, customerID, ok := h.parseWebhookID(w, r, "/api/webhooks/")
	if !ok {
		return
	}
	if h.SecretEnc == nil {
		http.Error(w, "Encryption key not configured", http.StatusServiceUnavailable)
		return
	}
	plain, err := mintHexSecret(32)
	if err != nil {
		http.Error(w, "Failed to mint secret", http.StatusInternalServerError)
		return
	}
	sealed, err := sealSecret(h.SecretEnc, plain)
	if err != nil {
		http.Error(w, "Failed to seal secret", http.StatusInternalServerError)
		return
	}
	if err := h.WebhookStore.RotateSecret(id, customerID, sealed); err == sql.ErrNoRows {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, "Failed to rotate secret", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"secret": plain,
		"message": "New secret minted — old secret is invalidated. Update your verifier with the new secret BEFORE the next delivery, " +
			"or in-flight deliveries (and all future retries) will 401 at your receiver. Kernel signs every delivery with whatever " +
			"secret is current at SIGN TIME, not at enqueue time — there is no grace window for the old secret.",
	})
}

// HandleDeleteWebhookEndpoint soft-deletes (flips enabled=false) so the
// delivery history is preserved for the dashboard.
func (h *ProxyHandler) HandleDeleteWebhookEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, customerID, ok := h.parseWebhookID(w, r, "/api/webhooks/")
	if !ok {
		return
	}
	if err := h.WebhookStore.SoftDeleteEndpoint(id, customerID); err == sql.ErrNoRows {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, "Failed to delete", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

// HandleListWebhookDeliveries returns the last 100 attempts for an endpoint
// the caller owns. Path: /api/webhooks/{id}/deliveries.
func (h *ProxyHandler) HandleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	customerID, ok := h.webhookCustomerID(w, r)
	if !ok {
		return
	}
	// Path: /api/webhooks/{id}/deliveries — strip prefix + suffix.
	rest := strings.TrimPrefix(r.URL.Path, "/api/webhooks/")
	id := strings.TrimSuffix(rest, "/deliveries")
	if id == "" || strings.Contains(id, "/") {
		http.Error(w, "Invalid id", http.StatusBadRequest)
		return
	}
	rows, err := h.WebhookStore.ListDeliveriesForEndpoint(id, customerID)
	if err != nil {
		http.Error(w, "Failed to list deliveries", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]interface{}, 0, len(rows))
	for _, d := range rows {
		row := map[string]interface{}{
			"id":                    d.ID,
			"event_type":            d.EventType,
			"event_id":              d.EventID,
			"attempt_count":         d.AttemptCount,
			"created_at":            d.CreatedAt.UTC().Format(time.RFC3339),
			"delivered":             d.DeliveredAt != nil,
			"failed_permanently":    d.FailedPermanentlyAt != nil,
			"last_response_status":  d.LastResponseStatus,
		}
		if d.LastResponseBody != "" {
			row["last_response_body"] = d.LastResponseBody
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, out)
}

// --- helpers --------------------------------------------------------------

// webhookCustomerID requires a JWT and returns its CustomerID, or false +
// 401 response.
func (h *ProxyHandler) webhookCustomerID(w http.ResponseWriter, r *http.Request) (string, bool) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return "", false
	}
	if claims.CustomerID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no customer scope"})
		return "", false
	}
	return claims.CustomerID, true
}

// parseWebhookID extracts the id from a /api/webhooks/{id}[/...] URL and
// returns it along with the authenticated customer id. Returns false +
// writes the failing response on any error.
func (h *ProxyHandler) parseWebhookID(w http.ResponseWriter, r *http.Request, prefix string) (string, string, bool) {
	customerID, ok := h.webhookCustomerID(w, r)
	if !ok {
		return "", "", false
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	rest = strings.TrimSuffix(rest, "/rotate-secret")
	id := strings.SplitN(rest, "/", 2)[0]
	if id == "" {
		http.Error(w, "Invalid id", http.StatusBadRequest)
		return "", "", false
	}
	return id, customerID, true
}

// mintHexSecret returns n random bytes hex-encoded. 32 bytes → 64-char hex
// is ~256 bits of HMAC key strength, well above the OWASP recommendation.
func mintHexSecret(n int) (string, error) {
	b := make([]byte, n)
	if _, err := cryptoRand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// sealSecret packs the secret as nonce || ciphertext (single BYTEA column),
// matching the storage shape used for TOTP secrets and Slack OAuth tokens.
func sealSecret(enc interface {
	Encrypt([]byte) ([]byte, []byte, error)
}, plain string) ([]byte, error) {
	ct, nonce, err := enc.Encrypt([]byte(plain))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// webhookURLValidator returns the injected validator, falling back to
// DefaultValidator (strict — production semantics). Production wiring in
// builder.go leaves the field nil because the default is correct;
// integration tests mutate it to LoopbackAllowingValidator.
//
// The only way to reach LoopbackAllowingValidator is for caller code to
// explicitly assign it — production binaries never do. PSE's review item
// from 2026-06-05: "an env-var that disables a security control in
// production is the wrong abstraction." See url_safety.go.
func (h *ProxyHandler) webhookURLValidator() webhook.URLValidator {
	if h == nil || h.WebhookURLValidator == nil {
		return webhook.DefaultValidator
	}
	return h.WebhookURLValidator
}

// webhookURLErrorMessage maps the webhook URL validation errors to the
// JSON body the customer sees on a 400. Distinct messages for SSRF vs.
// bad-scheme vs. DNS-failure so the dashboard can highlight the right
// fix without the customer having to guess.
func webhookURLErrorMessage(err error) string {
	switch {
	case errors.Is(err, webhook.ErrURLPrivateAddr):
		return "url resolves to a private or internal address (cloud metadata, loopback, RFC1918, link-local) — not allowed for outbound webhooks"
	case errors.Is(err, webhook.ErrURLBadScheme):
		return "url must use http or https"
	case errors.Is(err, webhook.ErrURLMissingHost):
		return "url must include a host"
	case webhook.IsDNSLookupError(err):
		return "url host could not be resolved (DNS lookup failed)"
	default:
		return "url validation failed"
	}
}

// Ensure the auth import is referenced even if a future refactor drops the
// `claims` consumer — the JWT validator lives there.
var _ = auth.CustomerIDKey

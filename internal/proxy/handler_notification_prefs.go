package proxy

// Sprint 03 §5 — per-user notification preferences endpoints.
//
//   GET   /api/users/me/notification-preferences     list mine
//   PUT   /api/users/me/notification-preferences     bulk replace
//   PATCH /api/users/me/notification-preferences     single update
//
// All three require a JWT and ALWAYS derive the user_id from the claim's
// email — never from the request body, never from a query param, never
// from a custom header. Cross-tenant writes are structurally impossible:
// user A cannot pass `{"user_id": "user-b"}` and overwrite user B's
// matrix because we ignore any user_id field on the wire.
//
// The endpoints accept writes for `tamper_detected` (the schema CHECK
// permits it; the resolver floors it at dispatch). We don't 400 those
// writes because the customer's UI may still want to render "intent"
// (someone toggled it off, and we acknowledge the click), and a future
// product decision may yield a more granular floor (e.g. "tamper_detected
// can be email-OR-slack but cannot be both off"). Keeping the schema
// permissive lets us iterate the policy without a migration.

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/onkernel/kernel/internal/notification"
)

// preferencesUser returns the resolved *customer.User for the JWT caller,
// or false + a 401/500 response if the claim is malformed or the lookup
// fails. Centralised so all 3 endpoints stay identical at this layer.
func (h *ProxyHandler) preferencesUser(w http.ResponseWriter, r *http.Request) (userID string, ok bool) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return "", false
	}
	if claims.Email == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "token missing email claim"})
		return "", false
	}
	user, err := h.CustomerStore.GetUserByEmail(claims.Email)
	if err != nil || user == nil {
		// 401 not 404: the JWT is bearer evidence the user existed at
		// token-issue time, so missing-now means the account was deleted
		// or disabled. Either way the caller's session is no longer valid.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "user not found for token"})
		return "", false
	}
	return user.ID, true
}

// HandleListNotificationPreferences — GET /api/users/me/notification-preferences.
// Returns every explicit row for the caller's user. Missing (event, channel)
// tuples should be RENDERED as "enabled" on the FE — that's the default-on
// model from the migration. We don't pad the response with synthetic rows
// because (a) the cross-product is 6 × 4 = 24 rows of mostly nothing and
// (b) the FE already needs to know the full event × channel matrix to
// render the toggles. Sending only the explicit rows keeps the wire small
// and makes "user has never touched prefs" surface cleanly as `[]`.
func (h *ProxyHandler) HandleListNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	userID, ok := h.preferencesUser(w, r)
	if !ok {
		return
	}
	if h.NotifPrefStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "notification preferences not configured"})
		return
	}
	prefs, err := h.NotifPrefStore.ListForUser(r.Context(), userID)
	if err != nil {
		slog.Error("notification prefs list failed", "user", userID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list preferences"})
		return
	}
	out := make([]map[string]interface{}, 0, len(prefs))
	for _, p := range prefs {
		out = append(out, map[string]interface{}{
			"event_type": p.EventType,
			"channel":    p.Channel,
			"enabled":    p.Enabled,
			"updated_at": p.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// HandleBulkUpdateNotificationPreferences — PUT /api/users/me/notification-
// preferences. Body: `[{event_type, channel, enabled}, ...]`.
//
// Semantics: each row is upserted; rows NOT in the body are left alone.
// We intentionally don't do "replace the whole matrix" because the FE's
// PUT may not include unchanged rows (saves bandwidth), and a true
// replace would risk silently re-defaulting events that the FE forgot
// to send.
func (h *ProxyHandler) HandleBulkUpdateNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	userID, ok := h.preferencesUser(w, r)
	if !ok {
		return
	}
	if h.NotifPrefStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "notification preferences not configured"})
		return
	}
	var input []notification.PreferenceUpdate
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be an array of {event_type, channel, enabled}"})
		return
	}
	if len(input) == 0 {
		writeJSON(w, http.StatusOK, map[string]int{"updated": 0})
		return
	}
	// Validate each row at the Go boundary before hitting the DB CHECK.
	// Distinct errors so the customer's UI can surface which row failed.
	for i, pref := range input {
		if !notification.IsValidChannel(string(pref.Channel)) {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"error":         "invalid channel",
				"index":         i,
				"valid_channels": notification.AllChannels,
			})
			return
		}
		if pref.EventType == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"error": "event_type required",
				"index": i,
			})
			return
		}
	}
	if err := h.NotifPrefStore.BulkUpsert(r.Context(), userID, input); err != nil {
		slog.Error("notification prefs bulk upsert failed", "user", userID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save preferences"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"updated": len(input)})
}

// HandlePatchNotificationPreference — PATCH /api/users/me/notification-
// preferences. Body: `{event_type, channel, enabled}`. Single-row variant
// of PUT — handy for the FE's "toggle one switch" interaction where
// re-sending the whole matrix on each click would be wasteful.
//
// Same tenant-scoping discipline: user_id comes from the JWT email
// lookup; the body's user_id (if any) is ignored.
func (h *ProxyHandler) HandlePatchNotificationPreference(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	userID, ok := h.preferencesUser(w, r)
	if !ok {
		return
	}
	if h.NotifPrefStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "notification preferences not configured"})
		return
	}
	var input notification.PreferenceUpdate
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be {event_type, channel, enabled}"})
		return
	}
	if !notification.IsValidChannel(string(input.Channel)) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":          "invalid channel",
			"valid_channels": notification.AllChannels,
		})
		return
	}
	if input.EventType == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "event_type required"})
		return
	}
	pref, err := h.NotifPrefStore.UpsertOne(r.Context(), userID, input.EventType, input.Channel, input.Enabled)
	if err != nil {
		slog.Error("notification pref upsert failed", "user", userID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save preference"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"event_type": pref.EventType,
		"channel":    pref.Channel,
		"enabled":    pref.Enabled,
		"updated_at": pref.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}

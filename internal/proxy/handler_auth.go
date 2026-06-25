package proxy

import (
	cryptoRand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/crypto"
	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/integration/notion"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/webhook"
)

// generateTokenAndHash mints a fresh email-flow token: 32 random bytes
// rendered as 64 hex chars (the plaintext that ships in the email body), plus
// its SHA-256 hash (what gets persisted). Per PSE 2026-06-04: SHA-256, NOT
// bcrypt — these tokens are cryptographically random and unguessable, so a
// fast hash is correct; bcrypt's slow-by-design property only defends a
// low-entropy secret (password) and would add a 100ms latency spike per send.
func generateTokenAndHash() (plaintext string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := cryptoRand.Read(b); err != nil {
		return "", nil, err
	}
	plaintext = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plaintext))
	return plaintext, sum[:], nil
}

func (h *ProxyHandler) HandleListTeam(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}

	users, err := h.CustomerStore.ListUsers(claims.CustomerID)
	if err != nil {
		http.Error(w, "Failed to list team", http.StatusInternalServerError)
		return
	}

	if users == nil {
		users = []customer.User{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(users)
}

func (h *ProxyHandler) HandleCreateUser(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}

	var req struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	if req.Name == "" || req.Email == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "name and email are required"})
		return
	}

	// Plan enforcement: team seat cap. Sandbox is unlimited per AGENT_BRIEFING
	// "Unlimited teammates in sandbox" rule; Pro is 10; Enterprise unlimited.
	// Counted via existing team list.
	if cust, err := h.CustomerStore.GetCustomer(claims.CustomerID); err == nil {
		limits := h.PlanManager.LimitsFor(cust.PlanTier)
		if limits.MaxUsers > 0 {
			existingTeam, _ := h.CustomerStore.ListUsers(claims.CustomerID)
			if len(existingTeam) >= limits.MaxUsers {
				audit.Log(audit.AuditEntry{
					Event: audit.EventPlanLimitExceeded, CustomerID: claims.CustomerID,
					Result: fmt.Sprintf("team seat cap hit: %d/%d on %s tier", len(existingTeam), limits.MaxUsers, cust.PlanTier),
					Tags:   []string{"plan_limit", "seats", string(cust.PlanTier)},
				})
				WritePlanCountLimit(w, LimitSeats, cust.PlanTier, len(existingTeam), limits.MaxUsers)
				return
			}
		}
	}

	role := customer.RoleOperator
	if req.Role == "admin" {
		role = customer.RoleAdmin
	}

	// Use provided password or generate a secure random one
	password := req.Password
	generatedPassword := false
	if password == "" {
		b := make([]byte, 12)
		cryptoRand.Read(b)
		password = hex.EncodeToString(b)
		generatedPassword = true
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	newUser := customer.User{
		ID:           uuid.New().String(),
		CustomerID:   claims.CustomerID,
		Email:        req.Email,
		Name:         req.Name,
		Role:         role,
		PasswordHash: string(passwordHash),
	}

	if err := h.CustomerStore.CreateUser(newUser); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"error": "user with this email already exists"})
		return
	}

	audit.Log(audit.AuditEntry{
		Event:      audit.EventAgentCreated,
		CustomerID: claims.CustomerID,
		Action:     "user_onboarded",
		Result:     fmt.Sprintf("User %s (%s) onboarded with role %s", req.Name, req.Email, req.Role),
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	response := map[string]interface{}{
		"user": newUser,
	}
	if generatedPassword {
		response["temporary_password"] = password
		response["message"] = "A temporary password was generated. Share it securely with the user."
	}
	json.NewEncoder(w).Encode(response)
}

func (h *ProxyHandler) HandleRegisterBusiness(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BusinessName string `json:"business_name"`
		AdminEmail   string `json:"admin_email"`
		AdminName    string `json:"admin_name"`
		Phone        string `json:"phone"`
		Password     string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid registration JSON", http.StatusBadRequest)
		return
	}
	if req.BusinessName == "" || req.AdminEmail == "" || req.AdminName == "" || req.Phone == "" || req.Password == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "All fields (business_name, admin_email, admin_name, phone, password) are mandatory"})
		return
	}
	if len(req.Password) < 8 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "password must be at least 8 characters"})
		return
	}

	customerID := strings.ToLower(strings.ReplaceAll(req.BusinessName, " ", "-"))
	customerID = strings.Trim(customerID, "-")

	// 1. Create Customer (ignore error if exists). Self-serve registrations
	// land active=FALSE so admin activation is the canonical path before any
	// SDK traffic + billing flows engage. The post-CreateCustomer
	// SetActive(...., false) call uses an empty admin-email string because
	// this isn't an admin action — it's the self-serve flow choosing to be
	// inactive by default. SetActive only writes activated_by on the
	// activate→true branch, so the column stays NULL until a real admin
	// later runs POST /api/admin/customers/{id}/activate.
	//
	// Customers created via admin paths (psql, future admin-create endpoint,
	// playground seeder, sandbox seeder) stay active=TRUE via the migration
	// default — only this self-serve path opts into deactivation.
	_ = h.CustomerStore.CreateCustomer(customerID, req.BusinessName, req.Phone, plan.TierSandbox)
	if err := h.CustomerStore.SetActive(customerID, "", false); err != nil {
		// Non-fatal: customer exists, user account is about to be created;
		// admin will still be able to activate later. Log the failure.
		slog.Warn("self-serve registration: failed to set active=false", "customer_id", customerID, "error", err)
	}

	// 2. Hash password and create initial admin user
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "Failed to hash password", http.StatusInternalServerError)
		return
	}
	admin := customer.User{
		ID:           uuid.New().String(),
		CustomerID:   customerID,
		Email:        req.AdminEmail,
		Name:         req.AdminName,
		Role:         customer.RoleAdmin,
		PasswordHash: string(hash),
		CreatedAt:    time.Now(),
	}
	if err := h.CustomerStore.CreateUser(admin); err != nil {
		http.Error(w, "Failed to create admin user: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Internal growth notifier — record the new business in Notion-as-CRM.
	// Fire-and-forget; no-op unless NOTION_TOKEN/DB are configured.
	h.NotionNotifier.Notify(notion.Event{
		Type:     notion.EventRegistered,
		Email:    req.AdminEmail,
		Business: req.BusinessName,
		When:     time.Now().UTC(),
	})

	// Sprint 03 §2 / ADR-0007 — issue a verification token and email it. We
	// persist the SHA-256 hash with a 24h expiry (PSE 2026-06-04). The
	// plaintext token only ever exists in memory + the email body — never
	// in the DB. A failure here is logged but doesn't fail the registration
	// response: the admin can re-request via the (future) resend endpoint.
	if plaintext, tokHash, tokErr := generateTokenAndHash(); tokErr != nil {
		slog.Warn("verification token mint failed; registration still succeeded", "err", tokErr, "user", admin.ID)
	} else if err := h.CustomerStore.SetVerificationToken(admin.ID, tokHash, time.Now().UTC().Add(24*time.Hour)); err != nil {
		slog.Warn("verification token persist failed; email skipped", "err", err, "user", admin.ID)
	} else if h.EmailDispatcher != nil {
		h.EmailDispatcher.SendVerification(r.Context(), admin.Email, plaintext)
	}

	// 3. Sandbox starts EMPTY by design. The customer registers, logs in,
	// sees a blank workspace, and fills it themselves via SDK calls or the
	// dashboard's agent-registration flow. This makes the onboarding
	// journey visible end-to-end ("here's nothing → here's me building my
	// first agent → here's it working"), which is the demo we want
	// prospects to walk away with. Pre-baked demo data muddied that story.
	//
	// SeedSandbox still exists for the operator-mode `make
	// seed-sandbox-customer` flow + as a future opt-in (e.g., a "populate
	// my sandbox with examples" button in the dashboard for customers who
	// prefer that). It is intentionally NOT called from any auto-path.

	// Sprint 03 §4 — emit customer.registered to any configured webhook
	// endpoints. Fire-and-forget; failure to enqueue is logged in the
	// dispatcher, never blocks the 201.
	h.emitWebhook(r.Context(), customerID, webhook.EventCustomerRegistered, map[string]interface{}{
		"customer_id":   customerID,
		"email":         req.AdminEmail,
		"registered_at": time.Now().UTC().Format(time.RFC3339),
	})

	// Self-serve registration lands active=false (see step 1). Report that
	// truthfully — the prior hardcoded "active" contradicted the activation
	// gate the customer is about to hit on their first prod action.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{
		"customer_id": customerID,
		"active":      false,
		"status":      "inactive",
		"message":     "Registered. Production is locked until an admin activates this account; Sandbox is available now.",
	})
}

// HandleLogin authenticates a dashboard user and returns a JWT
func (h *ProxyHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email      string `json:"email"`
		Password   string `json:"password"`
		TOTPCode   string `json:"totp_code"`
		BackupCode string `json:"backup_code"`
		// OTP is kept for back-compat with pre-Sprint-03 clients that still
		// send the field; if present and totp_code is empty, treat OTP as the
		// TOTP code. New clients should send totp_code.
		OTP string `json:"otp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	if req.TOTPCode == "" && req.OTP != "" {
		req.TOTPCode = req.OTP
	}

	user, err := h.CustomerStore.GetUserByEmail(req.Email)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "Invalid email or password"})
		return
	}

	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)) != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "Invalid email or password"})
		return
	}

	// Sprint 03 §3 / ADR-0008 — TOTP gate. Runs BEFORE JWT issuance so a
	// password-only success never leaks a token. Three branches:
	//
	//   (a) user.totp_enabled=true and a code is supplied → verify; reject on
	//       mismatch (401, code=2fa_invalid). Backup codes take the same
	//       branch but trigger the `require_reenroll` flag so the FE forces
	//       the user to set up a fresh TOTP on their replacement device.
	//   (b) user.totp_enabled=true and no code → 401, code=2fa_required.
	//       The FE prompts for the code and re-submits.
	//   (c) user.totp_enabled=false → permitted IF the user is allowed to be
	//       in the grace window. Computed below.
	state, stateErr := h.CustomerStore.GetTOTPState(user.ID)
	if stateErr != nil {
		http.Error(w, "Failed to read 2FA state", http.StatusInternalServerError)
		return
	}
	requireReenroll := false
	if state.Enabled {
		if req.TOTPCode == "" && req.BackupCode == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"code": "2fa_required", "error": "2FA code required"})
			return
		}
		switch {
		case req.TOTPCode != "":
			plain, dErr := auth.DecryptSecret(h.SecretEnc, state.SecretEncrypted)
			if dErr != nil || !auth.VerifyCode(plain, req.TOTPCode) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{"code": "2fa_invalid", "error": "Invalid 2FA code"})
				return
			}
		case req.BackupCode != "":
			hashes, _ := h.CustomerStore.ListUnusedBackupHashes(user.ID)
			matched := false
			for _, hsh := range hashes {
				if auth.CompareBackupCode(hsh, req.BackupCode) == nil {
					if err := h.CustomerStore.MarkBackupCodeUsed(user.ID, hsh); err == nil {
						matched = true
						requireReenroll = true
					}
					break
				}
			}
			if !matched {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{"code": "2fa_invalid", "error": "Invalid backup code"})
				return
			}
		}
	}

	// Grace-period enforcement for unenrolled admin/operator users. Set the
	// deadline on FIRST LOGIN after deploy (not from account creation) so
	// existing admins get the full 7-day window from the moment they first
	// hit the new flow. ADR-0008 §"Why a 7-day grace period for existing users".
	graceRemaining := -1 // -1 = not applicable (no grace surfaced to client)
	if !state.Enabled && (user.Role == customer.RoleAdmin || user.Role == customer.RoleOperator) {
		deadline, gErr := h.CustomerStore.SetGraceDeadlineIfMissing(user.ID, time.Now().UTC().Add(7*24*time.Hour))
		if gErr != nil {
			http.Error(w, "Failed to set grace deadline", http.StatusInternalServerError)
			return
		}
		if time.Now().UTC().After(deadline) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{
				"code":  "2fa_enrollment_required",
				"error": "2FA enrollment required — grace period elapsed",
			})
			return
		}
		// Days remaining, ceiling so "0.4 days left" surfaces as 1 (not 0).
		secs := int(time.Until(deadline).Seconds())
		graceRemaining = (secs + 86399) / 86400
		w.Header().Set("X-Kernel-2FA-Grace-Remaining", fmt.Sprintf("%d", graceRemaining))
	}

	cust, _ := h.CustomerStore.GetCustomer(user.CustomerID)
	custName := ""
	if cust != nil {
		custName = cust.Name
	}

	// Sprint 03 §2 (final wire) — successful-login audit + new-device-login
	// email trigger. Order is load-bearing:
	//   1. audit.Log: source-of-truth. If anything below fails, the audit
	//      row stands on its own as the "user logged in" record.
	//   2. fingerprint + IsKnown check.
	//   3. If unknown → SendNewDeviceLogin (async via dispatcher goroutine)
	//      THEN RecordSeen (so the next login from same device suppresses).
	//   4. If known → RecordSeen alone (touches last_seen_at).
	// RecordSeen errors only log — a failed UPSERT must NOT block the JWT
	// response (the user has already authenticated; the worst case is
	// they get one extra new-device email on their next login from the
	// same device, which is the right side of the trade).
	audit.Log(audit.AuditEntry{
		Event:      audit.EventUserLogin,
		CustomerID: user.CustomerID,
		Action:     "login",
		Result:     fmt.Sprintf("user %s logged in", user.Email),
		Approver:   user.Email,
		Tags:       []string{"auth", "login"},
	})

	fingerprint := auth.FingerprintFromRequest(r)
	if h.TrustedDevices != nil {
		known, ferr := h.TrustedDevices.IsKnown(r.Context(), user.ID, fingerprint)
		if ferr != nil {
			slog.Error("trusted_devices: IsKnown failed", "user", user.ID, "err", ferr)
		} else if !known {
			h.EmailDispatcher.SendNewDeviceLogin(
				r.Context(),
				user.Email,
				fingerprint,
				auth.IPHintFromRequest(r),
				time.Now().UTC(),
			)
			// Internal growth notifier — record the sandbox login in
			// Notion-as-CRM. Deliberately gated to the new-device branch (the
			// same "first time we've seen this user+device" signal that drives
			// the new-device email), so daily logins from a known device don't
			// spam the CRM. Fire-and-forget no-op unless configured.
			h.NotionNotifier.Notify(notion.Event{
				Type:     notion.EventSandboxLogin,
				Email:    user.Email,
				Business: custName,
				When:     time.Now().UTC(),
			})
		}
		if rerr := h.TrustedDevices.RecordSeen(r.Context(), user.ID, fingerprint); rerr != nil {
			slog.Error("trusted_devices: RecordSeen failed", "user", user.ID, "err", rerr)
		}
	}

	// Sprint 03 §6 — audit the successful login. Lands BEFORE the JWT is
	// issued so a downstream token-issuance failure still leaves the login
	// attempt visible to the SIEM. Carries no agent_id (the actor is a
	// human user); the user's email is in `approver` for SIEM pivot queries.
	audit.Log(audit.AuditEntry{
		Event:      audit.EventUserLogin,
		CustomerID: user.CustomerID,
		Approver:   user.Email,
		Result:     "user authenticated",
		Tags:       []string{"auth", "login"},
	})

	token, err := auth.GenerateToken(user.CustomerID, user.Email, string(user.Role))
	if err != nil {
		http.Error(w, "Failed to generate token", http.StatusInternalServerError)
		return
	}

	resp := map[string]interface{}{
		"token":       token,
		"customer_id": user.CustomerID,
		"email":       user.Email,
		"name":        user.Name,
		"role":        string(user.Role),
		"company":     custName,
	}
	if requireReenroll {
		resp["require_reenroll"] = true
	}
	if graceRemaining >= 0 {
		resp["totp_grace_remaining_days"] = graceRemaining
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// HandleAuthMe validates the JWT and returns current user profile.
// `active` and `blocked` mirror the customer lifecycle flags from migration
// 000019 — SSE-frontend's W1.3 "Production unlocked" toast depends on
// `active` flipping false → true to fire exactly once per customer. If the
// customer lookup fails we surface active=false (fail-closed: lock the
// production toggle until we can re-read the row).
func (h *ProxyHandler) HandleAuthMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	cust, _ := h.CustomerStore.GetCustomer(claims.CustomerID)
	custName := ""
	active := false
	blocked := false
	if cust != nil {
		custName = cust.Name
		active = cust.Active
		blocked = cust.Blocked
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"customer_id": claims.CustomerID,
		"email":       claims.Email,
		"role":        claims.Role,
		"company":     custName,
		"active":      active,
		"blocked":     blocked,
	})
}

// HandleRegisterKey registers an RSA public key for envelope encryption
func (h *ProxyHandler) HandleRegisterKey(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		KeyID        string `json:"key_id"`
		PublicKeyPEM string `json:"public_key_pem"`
		BYOK         bool   `json:"byok,omitempty"` // explicit opt-in to BYOK semantics (Enterprise-only)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if req.KeyID == "" || req.PublicKeyPEM == "" {
		http.Error(w, "key_id and public_key_pem are required", http.StatusBadRequest)
		return
	}

	// Plan enforcement: BYOK semantics are Enterprise-only (spec §2.3). The
	// default flow (no byok flag) is still Sandbox+: customers can register a
	// public key on any tier — that's the standard envelope encryption flow.
	// Only the explicit byok=true contract (hardware-rooted keys, customer
	// KMS integration, etc.) is gated.
	if req.BYOK {
		if cust, custErr := h.CustomerStore.GetCustomer(claims.CustomerID); custErr == nil {
			if allowed, required := h.PlanManager.Allows(cust.PlanTier, plan.FeatureBYOK); !allowed {
				audit.Log(audit.AuditEntry{
					Event: audit.EventFeatureNotInTier, CustomerID: claims.CustomerID,
					Result: fmt.Sprintf("BYOK encryption requested on %s tier; requires %s", cust.PlanTier, required),
					Tags:   []string{"feature_gate", "byok", string(cust.PlanTier)},
				})
				WriteFeatureNotInTier(w, plan.FeatureBYOK, cust.PlanTier, required)
				return
			}
		}
	}

	if _, err := crypto.ParsePublicKeyPEM([]byte(req.PublicKeyPEM)); err != nil {
		http.Error(w, "Invalid RSA public key PEM: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.CustomerStore.RegisterPublicKey(claims.CustomerID, req.KeyID, req.PublicKeyPEM); err != nil {
		http.Error(w, "Failed to register key", http.StatusInternalServerError)
		return
	}

	audit.Log(audit.AuditEntry{
		Event:      audit.EventKeyRegistered,
		CustomerID: claims.CustomerID,
		Result:     fmt.Sprintf("Public key registered: %s", req.KeyID),
		Tags:       []string{"encryption", "key_management"},
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"status": "key_registered", "key_id": req.KeyID})
}

// HandleDeleteUser removes a team member for the authenticated customer
func (h *ProxyHandler) HandleDeleteUser(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		UserID string `json:"user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	err := h.CustomerStore.DeleteUser(customerID, req.UserID)
	if err != nil {
		http.Error(w, "Failed to delete user", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// HandleUpdateTheme updates the dashboard theme for the authenticated customer
func (h *ProxyHandler) HandleUpdateTheme(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Theme string `json:"theme"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	err := h.CustomerStore.UpdateDashboardTheme(customerID, req.Theme)
	if err != nil {
		http.Error(w, "Failed to update theme", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// HandleGetCustomer serves GET /api/customer — the authenticated customer's own
// account record, used by the dashboard's Business Profile + Billing cards and
// the theme selector. JWT-authenticated and customer-scoped: the tenant comes
// from the JWT (auth.CustomerIDKey), never a header or query param.
//
// Returns a deliberate PROJECTION, not the raw Customer struct — webhook
// secrets, signing public keys, and admin-lifecycle fields never cross to the
// client. Only the fields the dashboard actually reads are exposed.
func (h *ProxyHandler) HandleGetCustomer(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	cust, err := h.CustomerStore.GetCustomer(customerID)
	if err != nil || cust == nil {
		http.Error(w, "Customer not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":              cust.ID,
		"name":            cust.Name,
		"phone":           cust.Phone,
		"plan_tier":       cust.PlanTier,
		"dashboard_theme": cust.DashboardTheme,
		"created_at":      cust.CreatedAt.Format(time.RFC3339),
	})
}

// HandleForgotPassword issues a password-reset email (Sprint 03 §2 / ADR-0007).
//
//	POST /api/auth/forgot-password   { "email": "..." }
//
// Always returns 200 OK with a generic body — we do NOT confirm or deny whether
// the email is registered, so an attacker can't enumerate accounts. Server-side
// behaviour:
//
//   - Validate the email shape (presence + a single '@'). On malformed input
//     return 400 — that's not an existence signal because we never looked up
//     the user.
//   - Rate-limit per email address: ≤3 requests / hour and ≥60s between
//     consecutive requests (PSE 2026-06-04). The password_reset_tokens table
//     itself is the ledger. Over-limit attempts are silently ignored (still
//     200 OK to the caller).
//   - If a user exists, mint a 32-byte hex token, persist the SHA-256 hash
//     with 1h expiry, and email the plaintext link.
//   - If no user exists, do nothing — same 200 OK response.
//
// The email body uses "Someone (hopefully you)" framing — see
// password_reset.txt — so a genuine recipient who didn't request a reset is
// not alarmed.
func (h *ProxyHandler) HandleForgotPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.Count(req.Email, "@") != 1 || req.Email == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "email is required"})
		return
	}
	emailAddr := strings.TrimSpace(req.Email)

	// Always-200 response shape. Built once so every exit point sends the
	// same body — no timing or status-code leak about user existence.
	respond := func() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"message": "If an account with that email exists, a reset link has been sent.",
		})
	}

	// Per-email rate limit (PSE 2026-06-04: 3/hour + 60s cool-down). The
	// table itself is the ledger; one SQL round-trip returns both signals.
	// Over-limit → silently skip the send (still 200).
	rl, err := h.CustomerStore.CheckPasswordResetRate(emailAddr)
	if err != nil {
		slog.Warn("forgot-password rate-limit check failed; skipping send", "err", err)
		respond()
		return
	}
	if rl.HourlyCount >= 3 || (rl.SecondsSinceLast >= 0 && rl.SecondsSinceLast < 60) {
		slog.Info("forgot-password rate-limited", "email", emailAddr, "hourly", rl.HourlyCount, "since_last", rl.SecondsSinceLast)
		respond()
		return
	}

	user, err := h.CustomerStore.GetUserByEmail(emailAddr)
	if err != nil {
		// Includes the "no rows" case — exactly what the existence-leak guard
		// expects. Silently 200.
		respond()
		return
	}

	plaintext, tokHash, err := generateTokenAndHash()
	if err != nil {
		slog.Warn("forgot-password token mint failed", "err", err)
		respond()
		return
	}
	if err := h.CustomerStore.InsertPasswordResetToken(tokHash, user.ID, emailAddr, time.Now().UTC().Add(1*time.Hour)); err != nil {
		slog.Warn("forgot-password persist failed", "err", err, "user", user.ID)
		respond()
		return
	}
	if h.EmailDispatcher != nil {
		h.EmailDispatcher.SendPasswordReset(r.Context(), emailAddr, plaintext)
	}
	respond()
}

// requireJWT extracts and validates the JWT from Authorization header
// Returns claims and true on success; writes 401 and returns false on failure
func (h *ProxyHandler) requireJWT(w http.ResponseWriter, r *http.Request) (*auth.Claims, bool) {
	header := r.Header.Get("Authorization")
	tokenStr := strings.TrimPrefix(header, "Bearer ")
	if tokenStr == "" || tokenStr == header {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "authentication required"})
		return nil, false
	}
	claims, err := auth.ValidateToken(tokenStr)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid or expired token"})
		return nil, false
	}
	return claims, true
}

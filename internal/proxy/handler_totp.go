package proxy

// Sprint 03 §3 / ADR-0008 — 4 TOTP endpoints (enroll, verify, disable,
// regenerate-backup-codes). All four require a valid JWT; the per-endpoint
// safety properties (refuse to re-enroll an already-enabled user, require
// current TOTP + password to mutate, etc.) are enforced here, NOT in a
// middleware. Keeps the policy local + greppable.
//
// The plaintext TOTP secret leaves this package twice:
//   1. POST /api/auth/2fa/enroll — in the response body so the FE can render
//      the QR. After this response, the plaintext exists only on the
//      authenticator app's device + our encrypted column.
//   2. internal/auth.VerifyCode — called inside HandleVerifyTOTP, the disable
//      flow, and HandleLogin's TOTP branch. Plaintext is decrypted, used,
//      and goes out of scope when the handler returns. NEVER logged.

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"golang.org/x/crypto/bcrypt"

	"github.com/onkernel/kernel/internal/auth"
)

// HandleEnrollTOTP mints a fresh TOTP secret + 10 backup codes for the
// authenticated user. Returns:
//
//	{ secret, provisioning_uri, qr_png_data_uri, backup_codes[] }
//
// `qr_png_data_uri` is a `data:image/png;base64,…` URI the FE drops into
// `<img src="…">`. The previous spec draft called this field `qr_svg`; PSE
// renamed it 2026-06-04 to match what we actually return (PNG, not SVG) —
// see internal/auth/totp.go::QRDataURI. Backup codes are displayed ONCE —
// the bcrypt hashes go to user_backup_codes, the plaintext is in this
// response and never retrievable again.
//
// Refuses (409 Conflict) if the user already has totp_enabled=true. Disable
// first via the disable endpoint if re-enrollment is wanted (regenerate
// backup codes alone is a separate endpoint).
func (h *ProxyHandler) HandleEnrollTOTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	user, err := h.CustomerStore.GetUserByEmail(claims.Email)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	state, err := h.CustomerStore.GetTOTPState(user.ID)
	if err != nil {
		http.Error(w, "Failed to read 2FA state", http.StatusInternalServerError)
		return
	}
	if state.Enabled {
		writeJSON(w, http.StatusConflict, map[string]string{
			"code":  "2fa_already_enabled",
			"error": "TOTP is already enabled. Disable it first, or regenerate backup codes.",
		})
		return
	}

	secret, err := auth.GenerateSecret(claims.Email)
	if err != nil {
		http.Error(w, "Failed to generate 2FA secret", http.StatusInternalServerError)
		return
	}
	sealed, err := auth.EncryptSecret(h.SecretEnc, secret.Plaintext)
	if err != nil {
		slog.Error("totp enroll: encrypt failed", "err", err, "user", user.ID)
		http.Error(w, "Failed to seal 2FA secret", http.StatusInternalServerError)
		return
	}
	if err := h.CustomerStore.StoreTOTPSecret(user.ID, sealed); err != nil {
		slog.Error("totp enroll: persist failed", "err", err, "user", user.ID)
		http.Error(w, "Failed to persist 2FA secret", http.StatusInternalServerError)
		return
	}

	// Mint + persist 10 backup codes. Plaintext is in the response body,
	// hashes go to user_backup_codes. After this point the plaintext can
	// never be recovered server-side — exactly the ADR-0008 promise.
	plain, err := auth.GenerateBackupCodes()
	if err != nil {
		http.Error(w, "Failed to generate backup codes", http.StatusInternalServerError)
		return
	}
	hashes := make([][]byte, 0, len(plain))
	for _, code := range plain {
		hsh, hErr := auth.HashBackupCode(code)
		if hErr != nil {
			http.Error(w, "Failed to hash backup codes", http.StatusInternalServerError)
			return
		}
		hashes = append(hashes, hsh)
	}
	if err := h.CustomerStore.ReplaceBackupCodes(user.ID, hashes); err != nil {
		http.Error(w, "Failed to persist backup codes", http.StatusInternalServerError)
		return
	}

	qrURI, _ := auth.QRDataURI(secret.ProvisioningURI)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"secret":           secret.Plaintext,
		"provisioning_uri": secret.ProvisioningURI,
		"qr_png_data_uri": qrURI, // PSE 2026-06-04 rename — was qr_svg; we serve PNG, not SVG.
		"backup_codes":     plain,
		"message":          "Save the backup codes — they will NOT be shown again.",
	})
}

// HandleVerifyTOTP is the second step of enrollment: the user submits the
// first 6-digit code from their authenticator, we validate it against the
// stored secret, and flip totp_enabled=true. Idempotent — re-verifying once
// already enabled returns 200 (no-op).
func (h *ProxyHandler) HandleVerifyTOTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" {
		http.Error(w, "code is required", http.StatusBadRequest)
		return
	}
	user, err := h.CustomerStore.GetUserByEmail(claims.Email)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	state, err := h.CustomerStore.GetTOTPState(user.ID)
	if err != nil {
		http.Error(w, "Failed to read 2FA state", http.StatusInternalServerError)
		return
	}
	if state.SecretEncrypted == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"code":  "2fa_not_enrolled",
			"error": "No pending TOTP enrollment. Call /api/auth/2fa/enroll first.",
		})
		return
	}
	plain, err := auth.DecryptSecret(h.SecretEnc, state.SecretEncrypted)
	if err != nil {
		slog.Error("totp verify: decrypt failed", "err", err, "user", user.ID)
		http.Error(w, "Failed to read 2FA secret", http.StatusInternalServerError)
		return
	}
	if !auth.VerifyCode(plain, req.Code) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"code":  "2fa_invalid",
			"error": "Invalid code",
		})
		return
	}
	if err := h.CustomerStore.EnableTOTP(user.ID); err != nil {
		http.Error(w, "Failed to enable 2FA", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "2fa_enabled"})
}

// HandleDisableTOTP requires the current TOTP code AND the password — two
// independent factors so a stolen JWT alone can't disable 2FA on an account.
// Nukes secret + flag + all backup codes (transactional via DisableTOTP).
func (h *ProxyHandler) HandleDisableTOTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" || req.TOTPCode == "" {
		http.Error(w, "password and totp_code are required", http.StatusBadRequest)
		return
	}
	user, err := h.CustomerStore.GetUserByEmail(claims.Email)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)) != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid password"})
		return
	}
	state, err := h.CustomerStore.GetTOTPState(user.ID)
	if err != nil || !state.Enabled || state.SecretEncrypted == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "TOTP is not currently enabled"})
		return
	}
	plain, err := auth.DecryptSecret(h.SecretEnc, state.SecretEncrypted)
	if err != nil || !auth.VerifyCode(plain, req.TOTPCode) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "2fa_invalid", "error": "Invalid 2FA code"})
		return
	}
	if err := h.CustomerStore.DisableTOTP(user.ID); err != nil {
		http.Error(w, "Failed to disable 2FA", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "2fa_disabled"})
}

// HandleRegenerateBackupCodes also requires password + current TOTP. Returns
// a fresh 10 codes shown once; the old codes are nuked (ReplaceBackupCodes
// does the DELETE + INSERT in a single tx).
func (h *ProxyHandler) HandleRegenerateBackupCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" || req.TOTPCode == "" {
		http.Error(w, "password and totp_code are required", http.StatusBadRequest)
		return
	}
	user, err := h.CustomerStore.GetUserByEmail(claims.Email)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)) != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid password"})
		return
	}
	state, err := h.CustomerStore.GetTOTPState(user.ID)
	if err != nil || !state.Enabled || state.SecretEncrypted == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "TOTP is not enabled"})
		return
	}
	plain, err := auth.DecryptSecret(h.SecretEnc, state.SecretEncrypted)
	if err != nil || !auth.VerifyCode(plain, req.TOTPCode) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "2fa_invalid", "error": "Invalid 2FA code"})
		return
	}

	codes, err := auth.GenerateBackupCodes()
	if err != nil {
		http.Error(w, "Failed to generate backup codes", http.StatusInternalServerError)
		return
	}
	hashes := make([][]byte, 0, len(codes))
	for _, c := range codes {
		hsh, hErr := auth.HashBackupCode(c)
		if hErr != nil {
			http.Error(w, "Failed to hash backup codes", http.StatusInternalServerError)
			return
		}
		hashes = append(hashes, hsh)
	}
	if err := h.CustomerStore.ReplaceBackupCodes(user.ID, hashes); err != nil {
		http.Error(w, "Failed to persist backup codes", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"backup_codes": codes,
		"message":      "Save these codes — old codes are invalidated and new ones will NOT be shown again.",
	})
}

// writeJSON is a tiny helper for the 4 TOTP handlers — keeps the
// Content-Type set + status code + body in a single call. Defined here to
// avoid a wider refactor of the proxy package.
func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

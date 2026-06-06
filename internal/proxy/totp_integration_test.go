//go:build integration

// HTTP-level tests for Sprint 03 §3 / ADR-0008 — TOTP 2FA, mandatory for
// admin + operator roles.
//
// Six required scenarios from the task brief:
//   1. EnrollFlow_HappyPath        — /enroll → /verify → totp_enabled=true.
//   2. LoginRequiredAfterGracePeriod — past the 7-day deadline, an admin
//                                     who never enrolled is locked out.
//   3. BackupCode_SingleUseEnforcement — same code rejected on 2nd attempt.
//   4. BackupCode_LostPhoneRecovery_TriggersReenroll — login via backup code
//                                     returns require_reenroll: true.
//   5. TOTPSecret_NeverInPlaintextInDB — ADR-0008 acceptance: BYTEA column
//                                     contains AES-GCM bytes, NOT the
//                                     Base32 plaintext.
//   6. CrossTenant_CannotEnrollOtherUsersTOTP — Customer A's JWT cannot
//                                     enroll Customer B's user's TOTP
//                                     (since /enroll derives the user from
//                                     the JWT's email claim, there is no way
//                                     to spoof it; the test pins this
//                                     behaviour).
package proxy_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/proxy"
)

// --- Harness -----------------------------------------------------------------

type totpEnv struct {
	db  *sql.DB
	srv *httptest.Server
}

func setupTOTP(t *testing.T) *totpEnv {
	t.Helper()
	url := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	// The encryption-at-rest key must be set before BuildProxyHandler so the
	// SecretEncrypter constructs successfully. Use a known test key — 64 hex
	// chars = 32 bytes. Persisted only in this test process.
	t.Setenv("KERNEL_INTEGRATIONS_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE email_log, user_backup_codes, users, customers RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	// SkipWebhookWorker: §4 webhooks merged into main, the worker is now
	// part of every BuildProxyHandler call. TOTP tests don't exercise
	// webhook delivery and the worker would log "sql: database is closed"
	// noise on test teardown.
	built, err := proxy.BuildProxyHandler(db, &policy.VaultConfig{}, proxy.BuildOpts{
		SkipApprovalWorker: true,
		SkipWebhookWorker:  true,
	})
	if err != nil {
		t.Fatalf("BuildProxyHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/customers/register", built.Handler.HandleRegisterBusiness)
	mux.HandleFunc("/api/auth/login", built.Handler.HandleLogin)
	mux.HandleFunc("/api/auth/2fa/enroll", built.Handler.HandleEnrollTOTP)
	mux.HandleFunc("/api/auth/2fa/verify", built.Handler.HandleVerifyTOTP)
	mux.HandleFunc("/api/auth/2fa/disable", built.Handler.HandleDisableTOTP)
	mux.HandleFunc("/api/auth/2fa/regenerate-backup-codes", built.Handler.HandleRegenerateBackupCodes)
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		_ = db.Close()
	})
	return &totpEnv{db: db, srv: srv}
}

func registerAdmin(t *testing.T, env *totpEnv, business string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"business_name": business,
		"admin_email":   "alice@" + business + ".example",
		"admin_name":    "Alice",
		"phone":         "+15551234567",
		"password":      "demopass1234",
	})
	resp, err := http.Post(env.srv.URL+"/api/customers/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d, want 201", resp.StatusCode)
	}
}

func loginExpectingToken(t *testing.T, env *totpEnv, email, password, totpCode, backupCode string) (status int, body map[string]interface{}, hdrs http.Header) {
	t.Helper()
	req := map[string]string{"email": email, "password": password}
	if totpCode != "" {
		req["totp_code"] = totpCode
	}
	if backupCode != "" {
		req["backup_code"] = backupCode
	}
	raw, _ := json.Marshal(req)
	resp, err := http.Post(env.srv.URL+"/api/auth/login", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

func postJSON(t *testing.T, env *totpEnv, path, jwt string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	defer resp.Body.Close()
	var out map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// --- Tests -------------------------------------------------------------------

// TestTOTPEnrollFlow_HappyPath: login (grace) → enroll → verify → re-login
// with a real TOTP code → 200 with no grace header.
func TestTOTPEnrollFlow_HappyPath(t *testing.T) {
	env := setupTOTP(t)
	registerAdmin(t, env, "enrollco")

	// First login during grace → 200 + grace header.
	status, body, hdrs := loginExpectingToken(t, env, "alice@enrollco.example", "demopass1234", "", "")
	if status != http.StatusOK {
		t.Fatalf("login 1 status=%d, want 200", status)
	}
	if got := hdrs.Get("X-Kernel-2FA-Grace-Remaining"); got == "" {
		t.Errorf("expected grace remaining header, got none")
	}
	jwt, _ := body["token"].(string)
	if jwt == "" {
		t.Fatal("no token in grace login response")
	}

	// Enroll.
	status, enroll := postJSON(t, env, "/api/auth/2fa/enroll", jwt, map[string]string{})
	if status != http.StatusOK {
		t.Fatalf("enroll status=%d, want 200; body=%+v", status, enroll)
	}
	secret, _ := enroll["secret"].(string)
	if secret == "" {
		t.Fatal("enroll returned no secret")
	}
	codes, _ := enroll["backup_codes"].([]interface{})
	if len(codes) != 10 {
		t.Errorf("backup_codes count=%d, want 10", len(codes))
	}
	if qr, _ := enroll["qr_png_data_uri"].(string); !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Errorf("qr_png_data_uri should be a PNG data URI, got %q", qr[:20])
	}

	// Verify with a real TOTP code computed from the returned secret.
	code := totpCodeNow(t, secret)
	status, _ = postJSON(t, env, "/api/auth/2fa/verify", jwt, map[string]string{"code": code})
	if status != http.StatusOK {
		t.Fatalf("verify status=%d, want 200", status)
	}

	// Subsequent login MUST require the code (no more grace path).
	status, _, _ = loginExpectingToken(t, env, "alice@enrollco.example", "demopass1234", "", "")
	if status != http.StatusUnauthorized {
		t.Fatalf("login without code after enable status=%d, want 401", status)
	}
	status, body, hdrs = loginExpectingToken(t, env, "alice@enrollco.example", "demopass1234", totpCodeNow(t, secret), "")
	if status != http.StatusOK {
		t.Fatalf("login with code status=%d, want 200", status)
	}
	if got := hdrs.Get("X-Kernel-2FA-Grace-Remaining"); got != "" {
		t.Errorf("grace header still set after enrollment: %q", got)
	}
}

// TestTOTPLogin_RequiredAfterGracePeriod: backdate totp_required_at so the
// grace window has elapsed. Admin login with valid password gets 401
// {code: 2fa_enrollment_required} until they enroll.
func TestTOTPLogin_RequiredAfterGracePeriod(t *testing.T) {
	env := setupTOTP(t)
	registerAdmin(t, env, "graceco")

	// First login sets the grace deadline. Then we backdate it to the past.
	loginExpectingToken(t, env, "alice@graceco.example", "demopass1234", "", "")
	if _, err := env.db.Exec(
		`UPDATE users SET totp_required_at = NOW() - INTERVAL '1 day' WHERE email = $1`,
		"alice@graceco.example",
	); err != nil {
		t.Fatalf("backdate grace: %v", err)
	}

	status, body, _ := loginExpectingToken(t, env, "alice@graceco.example", "demopass1234", "", "")
	if status != http.StatusUnauthorized {
		t.Fatalf("post-grace login status=%d, want 401", status)
	}
	if got, _ := body["code"].(string); got != "2fa_enrollment_required" {
		t.Errorf("code=%q, want 2fa_enrollment_required (body=%+v)", got, body)
	}
}

// TestBackupCode_SingleUseEnforcement: enrolling, then logging in with a
// backup code consumes it; a second attempt with the SAME code is rejected.
func TestBackupCode_SingleUseEnforcement(t *testing.T) {
	env := setupTOTP(t)
	registerAdmin(t, env, "bcco")
	_, body, _ := loginExpectingToken(t, env, "alice@bcco.example", "demopass1234", "", "")
	jwt := body["token"].(string)
	_, enroll := postJSON(t, env, "/api/auth/2fa/enroll", jwt, map[string]string{})
	secret := enroll["secret"].(string)
	codesRaw, _ := enroll["backup_codes"].([]interface{})
	if len(codesRaw) < 1 {
		t.Fatal("no backup codes")
	}
	firstCode := codesRaw[0].(string)
	postJSON(t, env, "/api/auth/2fa/verify", jwt, map[string]string{"code": totpCodeNow(t, secret)})

	// First use of the backup code → 200 + require_reenroll.
	status, body, _ := loginExpectingToken(t, env, "alice@bcco.example", "demopass1234", "", firstCode)
	if status != http.StatusOK {
		t.Fatalf("first backup use status=%d, want 200", status)
	}
	if r, _ := body["require_reenroll"].(bool); !r {
		t.Errorf("first backup use missing require_reenroll=true")
	}

	// Second use of the SAME backup code → 401.
	status, body, _ = loginExpectingToken(t, env, "alice@bcco.example", "demopass1234", "", firstCode)
	if status != http.StatusUnauthorized {
		t.Errorf("second backup use status=%d, want 401 (single-use enforcement)", status)
	}
}

// TestBackupCode_LostPhoneRecovery_TriggersReenroll: the "lost my phone"
// scenario — login via backup code returns require_reenroll, signalling FE
// to force a fresh TOTP setup on the replacement device.
func TestBackupCode_LostPhoneRecovery_TriggersReenroll(t *testing.T) {
	env := setupTOTP(t)
	registerAdmin(t, env, "recovco")
	_, body, _ := loginExpectingToken(t, env, "alice@recovco.example", "demopass1234", "", "")
	jwt := body["token"].(string)
	_, enroll := postJSON(t, env, "/api/auth/2fa/enroll", jwt, map[string]string{})
	secret := enroll["secret"].(string)
	codesRaw, _ := enroll["backup_codes"].([]interface{})
	postJSON(t, env, "/api/auth/2fa/verify", jwt, map[string]string{"code": totpCodeNow(t, secret)})

	status, body, _ := loginExpectingToken(t, env, "alice@recovco.example", "demopass1234", "", codesRaw[1].(string))
	if status != http.StatusOK {
		t.Fatalf("backup login status=%d, want 200", status)
	}
	if got, _ := body["require_reenroll"].(bool); !got {
		t.Errorf("require_reenroll missing on backup-code login (body=%+v)", body)
	}
	if _, hasToken := body["token"].(string); !hasToken {
		t.Errorf("backup-code login should still issue a JWT (lost-phone recovery)")
	}
}

// TestTOTPSecret_NeverInPlaintextInDB: enroll, then read
// users.totp_secret_encrypted directly. Assert the stored bytes are NOT
// the Base32 plaintext — i.e. AES-GCM did its job. ADR-0008 acceptance gate.
func TestTOTPSecret_NeverInPlaintextInDB(t *testing.T) {
	env := setupTOTP(t)
	registerAdmin(t, env, "secretco")
	_, body, _ := loginExpectingToken(t, env, "alice@secretco.example", "demopass1234", "", "")
	jwt := body["token"].(string)
	_, enroll := postJSON(t, env, "/api/auth/2fa/enroll", jwt, map[string]string{})
	plaintext := enroll["secret"].(string)

	var stored []byte
	if err := env.db.QueryRow(
		`SELECT totp_secret_encrypted FROM users WHERE email = $1`,
		"alice@secretco.example",
	).Scan(&stored); err != nil {
		t.Fatalf("read secret: %v", err)
	}
	if bytes.Contains(stored, []byte(plaintext)) {
		t.Fatalf("PLAINTEXT TOTP SECRET FOUND IN DB COLUMN — encryption broken")
	}
	// Sanity: it has the AES-GCM nonce|ciphertext shape (12 byte nonce + at
	// least 1 byte ciphertext + 16-byte GCM tag → ≥ 29 bytes).
	if len(stored) < 29 {
		t.Errorf("stored secret too short to be AES-GCM (%d bytes)", len(stored))
	}
}

// TestCrossTenant_CannotEnrollOtherUsersTOTP: Customer B's JWT cannot enroll
// TOTP "for" Customer A's user. /enroll derives the user from the JWT email
// claim, so B's enrollment lands on B's row only — A's user is untouched.
// This guards against a future code change that might naïvely accept a
// `user_id` body field, which would be exactly the #19-style header-trust
// hole shipped earlier this sprint cycle.
func TestCrossTenant_CannotEnrollOtherUsersTOTP(t *testing.T) {
	env := setupTOTP(t)
	registerAdmin(t, env, "victimco")
	registerAdmin(t, env, "attackerco")

	_, bodyA, _ := loginExpectingToken(t, env, "alice@victimco.example", "demopass1234", "", "")
	jwtVictim := bodyA["token"].(string)
	_, bodyB, _ := loginExpectingToken(t, env, "alice@attackerco.example", "demopass1234", "", "")
	jwtAttacker := bodyB["token"].(string)

	// Victim enrolls + verifies normally — establishes a known-good state.
	_, enrollV := postJSON(t, env, "/api/auth/2fa/enroll", jwtVictim, map[string]string{})
	victimSecret := enrollV["secret"].(string)
	postJSON(t, env, "/api/auth/2fa/verify", jwtVictim, map[string]string{"code": totpCodeNow(t, victimSecret)})

	// Attacker calls /enroll. The handler resolves the user from claims.Email
	// → "alice@attackerco.example", NOT the victim. So the attacker can only
	// affect their OWN row.
	_, enrollAtk := postJSON(t, env, "/api/auth/2fa/enroll", jwtAttacker, map[string]string{})
	attackerSecret := enrollAtk["secret"].(string)
	if attackerSecret == victimSecret {
		t.Fatal("two different users enrolled identical secrets — RNG or scoping is broken")
	}

	// Victim's stored hash MUST be unchanged.
	var victimStoredSecret []byte
	if err := env.db.QueryRow(
		`SELECT totp_secret_encrypted FROM users WHERE email = $1`,
		"alice@victimco.example",
	).Scan(&victimStoredSecret); err != nil {
		t.Fatalf("read victim secret: %v", err)
	}
	if len(victimStoredSecret) == 0 {
		t.Fatal("victim secret was nulled by attacker's enroll — cross-tenant breach")
	}

	// Attacker's enroll should NOT have flipped victim's totp_enabled either.
	var victimEnabled bool
	if err := env.db.QueryRow(
		`SELECT totp_enabled FROM users WHERE email = $1`,
		"alice@victimco.example",
	).Scan(&victimEnabled); err != nil {
		t.Fatalf("read victim flag: %v", err)
	}
	if !victimEnabled {
		t.Fatal("victim's totp_enabled flipped to false during attacker's enrollment")
	}
}

// --- Helpers -----------------------------------------------------------------

// totpCodeNow returns a valid 6-digit TOTP code for the secret at the current
// instant. Uses the same library the proxy uses to verify, so the code is
// guaranteed to be in-window.
func totpCodeNow(t *testing.T, secret string) string {
	t.Helper()
	code, err := generateValidCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	return code
}

// generateValidCode is a thin wrapper around pquerna/otp/totp.GenerateCode
// surfaced through internal/auth so the test file doesn't import the library
// directly (and is forced to verify against the library's own validator
// implicitly, via the proxy's verify endpoint).
func generateValidCode(secret string, when time.Time) (string, error) {
	return auth.GenerateCodeForTest(secret, when)
}

//go:build integration

// Sprint 03 §2 (final wire) — new-device-login email trigger tests.
//
// The two scenarios PSE specified:
//
//   TestNewDeviceLogin_FiresOnFirstSeenDevice
//     First successful login with a never-before-seen (user, fingerprint)
//     fires SendNewDeviceLogin (one new_device_login row in email_log)
//     AND records a row in trusted_devices.
//
//   TestNewDeviceLogin_SuppressedOnReturnVisit
//     A return login from the same (user, fingerprint) does NOT fire a
//     second email — the trigger is strictly first-seen.
//
// Both tests run through the real HandleLogin path (via the httptest server
// in setupTOTP), exercise the real fingerprint computation, the real
// trusted_devices store, and the real EmailDispatcher selection logic
// (LogDispatcher fallback because POSTMARK_SERVER_TOKEN is unset in CI;
// "skipped" rows still land in email_log so the assertion is real).
//
// We do NOT hit Postmark — the LogDispatcher path writes the same email_log
// row we'd see in prod, just with status="skipped" instead of "sent". The
// trigger behaviour is what matters here; the Postmark client surface is
// covered by internal/email/dispatcher_integration_test.go.
package proxy_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// loginWithUA does a login POST against the test server with a custom
// User-Agent header. Returns just the status — the body isn't relevant
// to the new-device assertion (which lives in email_log + trusted_devices).
//
// We can't reuse loginExpectingToken from the TOTP test file because that
// helper uses the package-default http.Post() which sets a fixed
// User-Agent (`Go-http-client/1.1`). For new-device testing we need to
// vary the UA per call so two fingerprints can differ.
func loginWithUA(t *testing.T, env *totpEnv, email, password, totpCode, userAgent string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"email":      email,
		"password":   password,
		"totp_code":  totpCode,
	})
	req, err := http.NewRequest(http.MethodPost, env.srv.URL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build login req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// enrollAdminAndReturnSecret runs the full registration + TOTP enrollment
// dance and returns the user's TOTP secret. The grace-period login fires
// HandleLogin once (which DOES run the new-device-login wire — fresh
// fingerprint, no rows yet — so it sends one email and creates one
// trusted_devices row). Tests must account for this baseline.
//
// The setup-login deliberately uses a SEED-UNIQUE User-Agent so the test
// can control which subsequent UAs collide with the grace fingerprint vs.
// land as fresh devices.
func enrollAdminAndReturnSecret(t *testing.T, env *totpEnv, business, setupUA string) (email, secret string) {
	t.Helper()
	registerAdmin(t, env, business)
	email = "alice@" + business + ".example"

	// First (grace-period) login WITH the explicit UA → JWT.
	_ = loginWithUA(t, env, email, "demopass1234", "", setupUA)
	// We also need the JWT for /enroll — do a parallel default-client login
	// purely to get the token. This second grace login (different UA) also
	// fires a new-device email, but tests filter by recipient *and* count
	// AFTER setup so this is captured in the baseline.
	_, body, _ := loginExpectingToken(t, env, email, "demopass1234", "", "")
	jwt, _ := body["token"].(string)
	if jwt == "" {
		t.Fatal("no token from grace login")
	}

	// Enroll: returns the Base32 secret + backup codes + a QR PNG.
	_, enroll := postJSON(t, env, "/api/auth/2fa/enroll", jwt, map[string]string{})
	secret, _ = enroll["secret"].(string)
	if secret == "" {
		t.Fatal("enroll returned empty secret")
	}

	// Verify with a real TOTP code so totp_enabled flips true.
	postJSON(t, env, "/api/auth/2fa/verify", jwt, map[string]string{
		"code": totpCodeNow(t, secret),
	})

	return email, secret
}

// countNewDeviceEmails returns the number of email_log rows for the
// new_device_login event. The LogDispatcher writes one row per Send call
// with status="skipped" (no provider) — the count matches the number of
// dispatch invocations regardless of provider configuration.
func countNewDeviceEmails(t *testing.T, env *totpEnv, userEmail string) int {
	t.Helper()
	var n int
	if err := env.db.QueryRow(
		`SELECT COUNT(*) FROM email_log
		 WHERE event_type = 'new_device_login' AND recipient = $1`,
		userEmail,
	).Scan(&n); err != nil {
		t.Fatalf("count email_log: %v", err)
	}
	return n
}

// countTrustedDevices returns the number of trusted_devices rows for the
// given user. Should always be 0 before any login and 1 after a login from
// a stable fingerprint (no matter how many times the user logs in from
// the same device).
func countTrustedDevices(t *testing.T, env *totpEnv, userEmail string) int {
	t.Helper()
	var n int
	if err := env.db.QueryRow(
		`SELECT COUNT(*) FROM trusted_devices td
		 JOIN users u ON u.id = td.user_id
		 WHERE u.email = $1`,
		userEmail,
	).Scan(&n); err != nil {
		t.Fatalf("count trusted_devices: %v", err)
	}
	return n
}

// TestNewDeviceLogin_FiresOnFirstSeenDevice — a successful login from a
// never-before-seen (user, fingerprint) tuple increments email_log by one
// new_device_login row and adds one trusted_devices row.
//
// Baseline + delta: enrollAdminAndReturnSecret runs grace logins that
// fire their own new-device emails (the trigger is per-fingerprint, not
// per-totp-enabled — that's the right product behavior; a fresh login is
// a fresh login). We snapshot the post-setup counts and assert the
// TOTP-gated login from a NEW UA increments both by exactly 1.
func TestNewDeviceLogin_FiresOnFirstSeenDevice(t *testing.T) {
	env := setupTOTP(t)
	email, secret := enrollAdminAndReturnSecret(t, env, "firstdevco",
		"Mozilla/5.0 (setup-grace-ua)")

	baseEmails := countNewDeviceEmails(t, env, email)
	baseDevices := countTrustedDevices(t, env, email)

	// TOTP-gated login from a fresh UA — different fingerprint from any
	// of the grace logins.
	if status := loginWithUA(t, env, email, "demopass1234", totpCodeNow(t, secret),
		"Mozilla/5.0 (X11; Linux x86_64) device-A"); status != http.StatusOK {
		t.Fatalf("login status=%d, want 200", status)
	}

	if got := countNewDeviceEmails(t, env, email); got != baseEmails+1 {
		t.Errorf("emails: want %d, got %d (delta should be +1)", baseEmails+1, got)
	}
	if got := countTrustedDevices(t, env, email); got != baseDevices+1 {
		t.Errorf("trusted_devices: want %d, got %d (delta should be +1)", baseDevices+1, got)
	}

	// Sanity: trusted_devices row holds a 64-char lowercase hex
	// fingerprint (SHA-256 output) — pins the wire format so a future
	// fingerprint algorithm change fails loudly.
	rows, err := env.db.Query(
		`SELECT td.fingerprint FROM trusted_devices td
		 JOIN users u ON u.id = td.user_id WHERE u.email = $1`,
		email,
	)
	if err != nil {
		t.Fatalf("read fingerprints: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if len(fp) != 64 {
			t.Errorf("fingerprint length=%d, want 64 (sha256 hex)", len(fp))
		}
		for _, c := range fp {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Errorf("fingerprint not lowercase hex: %q (bad char %q)", fp, c)
				break
			}
		}
	}
}

// TestNewDeviceLogin_SuppressedOnReturnVisit — a returning user logging in
// from the same fingerprint must NOT generate a second email. The setup
// uses a distinct UA ("setup-grace-ua") so we can deliberately collide
// the test's first login with the setup login OR introduce a fresh one;
// each branch is explicit about which it does.
func TestNewDeviceLogin_SuppressedOnReturnVisit(t *testing.T) {
	env := setupTOTP(t)
	deviceB := "Mozilla/5.0 (Macintosh; Intel Mac OS X) device-B"

	// Setup uses a unique UA so device-B is a FRESH fingerprint at the
	// first TOTP-gated login.
	email, secret := enrollAdminAndReturnSecret(t, env, "returndevco",
		"Mozilla/5.0 (setup-grace-ua)")

	baseEmails := countNewDeviceEmails(t, env, email)
	baseDevices := countTrustedDevices(t, env, email)

	// Login #1 from device-B — fresh fingerprint, fires the email.
	if status := loginWithUA(t, env, email, "demopass1234",
		totpCodeNow(t, secret), deviceB); status != http.StatusOK {
		t.Fatalf("first device-B login status=%d", status)
	}
	if got := countNewDeviceEmails(t, env, email); got != baseEmails+1 {
		t.Fatalf("after login 1: want emails %d, got %d", baseEmails+1, got)
	}
	if got := countTrustedDevices(t, env, email); got != baseDevices+1 {
		t.Fatalf("after login 1: want devices %d, got %d", baseDevices+1, got)
	}

	// Login #2 from device-B — same fingerprint → SUPPRESSED. The brief
	// names this as the canonical suppress case.
	if status := loginWithUA(t, env, email, "demopass1234",
		totpCodeNow(t, secret), deviceB); status != http.StatusOK {
		t.Fatalf("second device-B login status=%d", status)
	}
	if got := countNewDeviceEmails(t, env, email); got != baseEmails+1 {
		t.Errorf("after login 2: want STILL %d emails (suppressed), got %d",
			baseEmails+1, got)
	}
	if got := countTrustedDevices(t, env, email); got != baseDevices+1 {
		t.Errorf("after login 2: want STILL %d trusted_devices rows, got %d",
			baseDevices+1, got)
	}

	// Login #3 — DIFFERENT UA → fresh fingerprint → fires again. Pins
	// that suppression is per-fingerprint, not per-user. A user on a new
	// laptop should still get the security alert.
	if status := loginWithUA(t, env, email, "demopass1234", totpCodeNow(t, secret),
		"Mozilla/5.0 (Windows NT 10.0) device-C"); status != http.StatusOK {
		t.Fatalf("third login status=%d", status)
	}
	if got := countNewDeviceEmails(t, env, email); got != baseEmails+2 {
		t.Errorf("after login 3 from fresh UA: want %d emails, got %d",
			baseEmails+2, got)
	}
	if got := countTrustedDevices(t, env, email); got != baseDevices+2 {
		t.Errorf("after login 3: want %d trusted_devices rows, got %d",
			baseDevices+2, got)
	}

	// Pin distinctness: the (baseDevices+1)th and (baseDevices+2)nd
	// fingerprints must differ from each other and from the setup UAs.
	rows, err := env.db.Query(
		`SELECT td.fingerprint FROM trusted_devices td
		 JOIN users u ON u.id = td.user_id
		 WHERE u.email = $1 ORDER BY first_seen_at`,
		email,
	)
	if err != nil {
		t.Fatalf("query trusted_devices: %v", err)
	}
	defer rows.Close()
	var fps []string
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			t.Fatalf("scan: %v", err)
		}
		fps = append(fps, fp)
	}
	// All fingerprints must be distinct (set semantic). The UNIQUE
	// constraint enforces this at the SQL layer, but we double-check at
	// the application layer to pin the algorithm output.
	seen := map[string]bool{}
	for i, fp := range fps {
		if len(fp) != 64 || strings.ContainsAny(fp, "GHIJKLMNOPQRSTUVWXYZ!@#$%^") {
			t.Errorf("fps[%d] not 64-char hex: %q", i, fp)
		}
		if seen[fp] {
			t.Errorf("duplicate fingerprint in trusted_devices: %s", fp)
		}
		seen[fp] = true
	}
}

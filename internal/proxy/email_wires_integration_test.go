//go:build integration

// HTTP-level tests for the two NEW email wires (Sprint 03 §2 / ADR-0007):
//
//   - HandleRegisterBusiness mints a verification token, persists its hash,
//     and fires SendVerification with the plaintext.
//   - POST /api/auth/forgot-password always returns 200, persists a
//     password_reset_tokens row when the user exists, respects the per-email
//     rate limit (3/hour, 60s cool-down), and does NOT leak account existence.
//
// Stub email dispatcher records every Send* call so we can assert recipient
// + token shape without a live Postmark. The DB persistence (email_log +
// password_reset_tokens + users.verify_token_hash) goes through real Postgres
// because that's where the row-per-attempt guarantee lives.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/email"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/proxy"
)

// --- Stub email dispatcher -------------------------------------------------

type stubVerifyCall struct {
	UserEmail string
	Token     string
}
type stubResetCall struct {
	UserEmail string
	Token     string
}

type recordingDispatcher struct {
	mu      sync.Mutex
	verify  []stubVerifyCall
	reset   []stubResetCall
}

func (r *recordingDispatcher) SendVerification(_ context.Context, userEmail, token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verify = append(r.verify, stubVerifyCall{UserEmail: userEmail, Token: token})
}
func (r *recordingDispatcher) SendPasswordReset(_ context.Context, userEmail, token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reset = append(r.reset, stubResetCall{UserEmail: userEmail, Token: token})
}
func (r *recordingDispatcher) SendHITLPending(_ context.Context, _, _ string, _ email.HITLRationale, _ []string) {
}
func (r *recordingDispatcher) SendHITLResolved(_ context.Context, _, _, _, _ string, _ []string) {}
func (r *recordingDispatcher) SendNewDeviceLogin(_ context.Context, _, _, _ string, _ time.Time) {}
func (r *recordingDispatcher) SendTamperDetected(_ context.Context, _ string, _ int64, _, _ string, _ []string) {
}

func (r *recordingDispatcher) verifySnapshot() []stubVerifyCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]stubVerifyCall, len(r.verify))
	copy(out, r.verify)
	return out
}
func (r *recordingDispatcher) resetSnapshot() []stubResetCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]stubResetCall, len(r.reset))
	copy(out, r.reset)
	return out
}

// --- Harness ---------------------------------------------------------------

// emailWiresEnv builds a fresh proxy stack with a recording dispatcher and
// wires the two auth handlers under test onto an httptest mux. Independent of
// setupEnv so we don't perturb the other integration tests.
type emailWiresEnv struct {
	db   *sql.DB
	srv  *httptest.Server
	stub *recordingDispatcher
}

func setupEmailWires(t *testing.T) *emailWiresEnv {
	t.Helper()
	url := mustEnvDBURL(t)
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE email_log, password_reset_tokens, users, customers RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	stub := &recordingDispatcher{}
	built, err := proxy.BuildProxyHandler(db, &policy.VaultConfig{}, proxy.BuildOpts{
		SkipApprovalWorker: true,
		EmailDispatcher:    stub,
	})
	if err != nil {
		t.Fatalf("BuildProxyHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/customers/register", built.Handler.HandleRegisterBusiness)
	mux.HandleFunc("/api/auth/forgot-password", built.Handler.HandleForgotPassword)
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		_ = db.Close()
	})
	return &emailWiresEnv{db: db, srv: srv, stub: stub}
}

// mustEnvDBURL skips when TEST_DATABASE_URL is unset.
func mustEnvDBURL(t *testing.T) string {
	t.Helper()
	url := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	return url
}

// --- Tests -----------------------------------------------------------------

func registerBody(business string) []byte {
	body, _ := json.Marshal(map[string]string{
		"business_name": business,
		"admin_email":   "alice@" + business + ".example",
		"admin_name":    "Alice",
		"phone":         "+15551234567",
		"password":      "demopass1234",
	})
	return body
}

// TestRegisterBusiness_FiresVerificationEmail: a fresh registration mints a
// token, stores its SHA-256 hash on the new admin user, and dispatches
// SendVerification with the plaintext. The plaintext is NEVER stored.
func TestRegisterBusiness_FiresVerificationEmail(t *testing.T) {
	env := setupEmailWires(t)

	resp, err := http.Post(env.srv.URL+"/api/customers/register", "application/json", bytes.NewReader(registerBody("verifyco")))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d, want 201", resp.StatusCode)
	}

	// One verification dispatch with the new admin's email and a 64-char
	// hex token (32 bytes encoded).
	calls := env.stub.verifySnapshot()
	if len(calls) != 1 {
		t.Fatalf("verification calls=%d, want 1", len(calls))
	}
	got := calls[0]
	if got.UserEmail != "alice@verifyco.example" {
		t.Errorf("verify To=%q, want alice@verifyco.example", got.UserEmail)
	}
	if len(got.Token) != 64 {
		t.Errorf("verify token len=%d, want 64", len(got.Token))
	}

	// The DB stores the SHA-256 HASH of the plaintext, never the plaintext.
	want := sha256.Sum256([]byte(got.Token))
	var storedHash []byte
	var storedExpires time.Time
	if err := env.db.QueryRow(
		`SELECT verify_token_hash, verify_token_expires_at FROM users WHERE email = $1`,
		"alice@verifyco.example",
	).Scan(&storedHash, &storedExpires); err != nil {
		t.Fatalf("read user row: %v", err)
	}
	if !bytes.Equal(storedHash, want[:]) {
		t.Errorf("stored hash != SHA-256(plaintext) — token persistence is wrong")
	}
	if got, want := time.Until(storedExpires).Round(time.Hour), 24*time.Hour; got > want+time.Hour || got < want-2*time.Hour {
		t.Errorf("expiry %v, want ~24h", time.Until(storedExpires))
	}
}

// TestForgotPassword_HappyPath: with a registered email, the endpoint returns
// 200, persists a password_reset_tokens row keyed by SHA-256 hash, and fires
// SendPasswordReset with the plaintext.
func TestForgotPassword_HappyPath(t *testing.T) {
	env := setupEmailWires(t)
	// Register a real account first so the email exists.
	registerOK(t, env, "fpco")

	resp, err := http.Post(env.srv.URL+"/api/auth/forgot-password", "application/json",
		bytes.NewReader([]byte(`{"email":"alice@fpco.example"}`)))
	if err != nil {
		t.Fatalf("forgot-password: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}

	resets := env.stub.resetSnapshot()
	if len(resets) != 1 {
		t.Fatalf("reset dispatches=%d, want 1", len(resets))
	}
	if got := resets[0]; got.UserEmail != "alice@fpco.example" || len(got.Token) != 64 {
		t.Errorf("reset call wrong: %+v", got)
	}

	// password_reset_tokens row exists, keyed by SHA-256 hash, 1h expiry.
	want := sha256.Sum256([]byte(resets[0].Token))
	var expires time.Time
	if err := env.db.QueryRow(
		`SELECT expires_at FROM password_reset_tokens WHERE token_hash = $1`,
		want[:],
	).Scan(&expires); err != nil {
		t.Fatalf("read reset token row: %v", err)
	}
	if got, ideal := time.Until(expires).Round(time.Minute), 1*time.Hour; got > ideal+5*time.Minute || got < ideal-5*time.Minute {
		t.Errorf("reset expiry %v, want ~1h", time.Until(expires))
	}
}

// TestForgotPassword_UnknownEmail_NoLeak: an unregistered email gets the same
// 200 OK as a real one. No token row is created, no dispatcher call fires —
// but the response is indistinguishable from the happy path.
func TestForgotPassword_UnknownEmail_NoLeak(t *testing.T) {
	env := setupEmailWires(t)

	resp, err := http.Post(env.srv.URL+"/api/auth/forgot-password", "application/json",
		bytes.NewReader([]byte(`{"email":"ghost@nowhere.example"}`)))
	if err != nil {
		t.Fatalf("forgot-password: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200 (no enumeration)", resp.StatusCode)
	}
	if got := env.stub.resetSnapshot(); len(got) != 0 {
		t.Errorf("dispatched %d reset emails to unknown address; want 0", len(got))
	}
	var n int
	if err := env.db.QueryRow(`SELECT COUNT(*) FROM password_reset_tokens`).Scan(&n); err != nil {
		t.Fatalf("count reset rows: %v", err)
	}
	if n != 0 {
		t.Errorf("password_reset_tokens has %d row(s); want 0 (no row for unknown email)", n)
	}
}

// TestForgotPassword_RateLimited: the per-email rate limit (3/hour, 60s
// cool-down) kicks in by the 2nd consecutive request. We fire two requests
// back-to-back and assert only the first one persisted + dispatched. The
// second one still returns 200 (no leak) but is silently dropped.
func TestForgotPassword_RateLimited(t *testing.T) {
	env := setupEmailWires(t)
	registerOK(t, env, "rlco")

	for i := 0; i < 3; i++ {
		resp, err := http.Post(env.srv.URL+"/api/auth/forgot-password", "application/json",
			bytes.NewReader([]byte(`{"email":"alice@rlco.example"}`)))
		if err != nil {
			t.Fatalf("forgot-password call %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d status=%d, want 200", i, resp.StatusCode)
		}
	}

	// 60-second cool-down → only the FIRST of the three rapid requests gets
	// through. The rate limit makes calls 2 and 3 a silent no-op.
	resets := env.stub.resetSnapshot()
	if len(resets) != 1 {
		t.Fatalf("dispatched %d reset emails to a rapid-fire requester; want 1 (rate-limit)", len(resets))
	}
	var n int
	if err := env.db.QueryRow(`SELECT COUNT(*) FROM password_reset_tokens WHERE email = 'alice@rlco.example'`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("password_reset_tokens row count=%d, want 1 (only the first request persisted)", n)
	}
}

// --- Helpers ---------------------------------------------------------------

func registerOK(t *testing.T, env *emailWiresEnv, business string) {
	t.Helper()
	resp, err := http.Post(env.srv.URL+"/api/customers/register", "application/json", bytes.NewReader(registerBody(business)))
	if err != nil {
		t.Fatalf("register %q: %v", business, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register %q status=%d, want 201", business, resp.StatusCode)
	}
}

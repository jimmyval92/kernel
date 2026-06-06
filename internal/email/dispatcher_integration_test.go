//go:build integration

// Integration tests for Sprint 03 §2 transactional emails. We never hit the
// live Postmark API — every test injects a stub PostmarkClient that records
// the outbound shape and (where the test cares) returns a synthetic error.
// The email_log persistence path goes through real Postgres so the
// "one row per attempt" guarantee is genuinely tested.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/email/...
package email

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
)

// stubPostmarkClient is the test double. It records every Send call so tests
// can assert recipients + subjects without going on-network, and can be told
// to return an error from Send to exercise the failed path.
type stubPostmarkClient struct {
	mu      sync.Mutex
	calls   []PostmarkMessage
	failErr error
}

func (s *stubPostmarkClient) Send(_ context.Context, msg PostmarkMessage) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return "", s.failErr
	}
	s.calls = append(s.calls, msg)
	return "stub-msg-" + fmt.Sprintf("%d", len(s.calls)), nil
}

func (s *stubPostmarkClient) snapshot() []PostmarkMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]PostmarkMessage, len(s.calls))
	copy(cp, s.calls)
	return cp
}

// testDB connects to TEST_DATABASE_URL, runs migrations, truncates the
// tenant-data tables this package touches. Skips when the env var is unset
// (matches the convention used by other internal/<pkg>_integration tests).
func testDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE email_log, users, customers RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// seedCustomer + seedAdmin: minimal fixtures to exercise the dispatcher
// against a real DB. We bypass customer.Store.CreateCustomer here because the
// dispatcher tests don't need workspaces, default guardrails, or any of the
// downstream wiring — just a customers row and one or more users rows.
func seedCustomer(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO customers (id, name, plan_tier) VALUES ($1, $2, 'Sandbox') ON CONFLICT (id) DO NOTHING`,
		id, "Test "+id,
	); err != nil {
		t.Fatalf("seed customer %q: %v", id, err)
	}
}

func seedAdmin(t *testing.T, db *sql.DB, customerID, email string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO users (id, customer_id, email, name, role, status, password_hash, created_at)
		 VALUES ($1, $2, $3, $4, 'admin', 'active', '$2a$10$dummybcrypthashreplaceifgetting', now())`,
		"u-"+email, customerID, email, "Admin "+email,
	); err != nil {
		t.Fatalf("seed admin %q: %v", email, err)
	}
}

// countEmailLog returns the number of rows in email_log matching the given
// event_type + status (either may be "" to skip that filter).
func countEmailLog(t *testing.T, db *sql.DB, eventType, status string) int {
	t.Helper()
	q := `SELECT COUNT(*) FROM email_log WHERE ($1 = '' OR event_type = $1) AND ($2 = '' OR status = $2)`
	var n int
	if err := db.QueryRow(q, eventType, status).Scan(&n); err != nil {
		t.Fatalf("count email_log: %v", err)
	}
	return n
}

// fanOutSettled waits a brief window for all goroutines spawned by Send* to
// finish their HTTP call + email_log INSERT. Tests use this because Send is
// fire-and-forget by contract — the assertion has to come AFTER the goroutine
// has landed its row. The stub client + an in-process Postgres make this
// reliably <100ms; we give a generous timeout to keep CI calm.
func fanOutSettled(t *testing.T, db *sql.DB, eventType string, wantRows int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if countEmailLog(t, db, eventType, "") >= wantRows {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d %q rows in email_log (have %d)",
		wantRows, eventType, countEmailLog(t, db, eventType, ""))
}

// --- Tests ----------------------------------------------------------------

// TestSendVerification_HappyPath: the dispatcher renders a verification email
// pointing at the dashboard with the supplied token, fires Postmark, and
// records a single "sent" row in email_log.
func TestSendVerification_HappyPath(t *testing.T) {
	db := testDB(t)
	stub := &stubPostmarkClient{}
	d := NewPostmarkDispatcher(stub, NewPgLogStore(db), "https://app.example")

	d.SendVerification(context.Background(), "alice@acme.com", "v-token-123")
	fanOutSettled(t, db, string(EventVerification), 1, 2*time.Second)

	calls := stub.snapshot()
	if len(calls) != 1 {
		t.Fatalf("postmark calls=%d, want 1", len(calls))
	}
	got := calls[0]
	if got.To != "alice@acme.com" {
		t.Errorf("To=%q, want alice@acme.com", got.To)
	}
	if !strings.Contains(got.From, "noreply@onkernel.ai") {
		t.Errorf("From=%q, want noreply@onkernel.ai", got.From)
	}
	if !strings.Contains(got.TextBody, "v-token-123") || !strings.Contains(got.HtmlBody, "v-token-123") {
		t.Errorf("verify token missing from body:\n  text=%q\n  html=%q", got.TextBody, got.HtmlBody)
	}
	if got.Subject == "" {
		t.Errorf("empty subject")
	}
	if n := countEmailLog(t, db, string(EventVerification), "sent"); n != 1 {
		t.Errorf("email_log sent rows=%d, want 1", n)
	}
}

// TestSendHITLPending_AllAdminsReceive: seed 3 admins for a customer; dispatch
// SendHITLPending → all 3 receive one email each.
func TestSendHITLPending_AllAdminsReceive(t *testing.T) {
	db := testDB(t)
	seedCustomer(t, db, "cust-multi")
	seedAdmin(t, db, "cust-multi", "a1@example.com")
	seedAdmin(t, db, "cust-multi", "a2@example.com")
	seedAdmin(t, db, "cust-multi", "a3@example.com")

	stub := &stubPostmarkClient{}
	d := NewPostmarkDispatcher(stub, NewPgLogStore(db), "https://app.example")

	rat := HITLRationale{ControlID: "GOV-P-01", Layer: "policy", MatchedHint: "(redacted)"}
	d.SendHITLPending(context.Background(), "cust-multi", "appr-1", rat,
		[]string{"a1@example.com", "a2@example.com", "a3@example.com"})

	fanOutSettled(t, db, string(EventHITLPending), 3, 2*time.Second)

	calls := stub.snapshot()
	if len(calls) != 3 {
		t.Fatalf("postmark calls=%d, want 3", len(calls))
	}
	seen := map[string]bool{}
	for _, c := range calls {
		seen[c.To] = true
		if !strings.Contains(c.HtmlBody, "GOV-P-01") {
			t.Errorf("HTML body to %s missing control id", c.To)
		}
		if !strings.Contains(c.HtmlBody, "appr-1") {
			t.Errorf("HTML body to %s missing approval id", c.To)
		}
	}
	for _, who := range []string{"a1@example.com", "a2@example.com", "a3@example.com"} {
		if !seen[who] {
			t.Errorf("admin %s not emailed", who)
		}
	}
	if n := countEmailLog(t, db, string(EventHITLPending), "sent"); n != 3 {
		t.Errorf("email_log sent rows for hitl_pending=%d, want 3", n)
	}
}

// TestHITLEmailScopedToCustomer: customer A and customer B both have admins;
// a HITL on A's customer fans out ONLY to A's admins. No B admin receives it.
// This guards the tenant-isolation property: the recipient list comes from
// the caller (the trigger site), which derives it from the customer that
// owns the agent — never from a request header.
func TestHITLEmailScopedToCustomer(t *testing.T) {
	db := testDB(t)
	seedCustomer(t, db, "cust-A")
	seedCustomer(t, db, "cust-B")
	seedAdmin(t, db, "cust-A", "a-admin1@example.com")
	seedAdmin(t, db, "cust-A", "a-admin2@example.com")
	seedAdmin(t, db, "cust-B", "b-admin1@example.com")

	stub := &stubPostmarkClient{}
	d := NewPostmarkDispatcher(stub, NewPgLogStore(db), "https://app.example")

	// Simulate what the trigger site does: build the recipient list from
	// the OWNING customer's admins only. We assert the dispatcher honors
	// that scoping and never widens it.
	d.SendHITLPending(context.Background(), "cust-A", "appr-A1",
		HITLRationale{ControlID: "GOV-D-02", Layer: "scanner"},
		[]string{"a-admin1@example.com", "a-admin2@example.com"})

	fanOutSettled(t, db, string(EventHITLPending), 2, 2*time.Second)

	for _, c := range stub.snapshot() {
		if strings.HasPrefix(c.To, "b-admin") {
			t.Fatalf("CROSS-TENANT LEAK: customer B admin %q received customer A's HITL", c.To)
		}
	}
	if n := countEmailLog(t, db, string(EventHITLPending), "sent"); n != 2 {
		t.Errorf("email_log sent rows=%d, want 2 (A's admins only)", n)
	}
}

// TestTamperDetected_FiresEmailToAllAdmins: every admin of the affected
// customer receives a tamper alert; the From address is security@; the body
// names the bad seq + customer id.
func TestTamperDetected_FiresEmailToAllAdmins(t *testing.T) {
	db := testDB(t)
	seedCustomer(t, db, "cust-tamper")
	seedAdmin(t, db, "cust-tamper", "ciso@example.com")
	seedAdmin(t, db, "cust-tamper", "ops@example.com")

	stub := &stubPostmarkClient{}
	d := NewPostmarkDispatcher(stub, NewPgLogStore(db), "https://app.example")
	d.SendTamperDetected(context.Background(), "cust-tamper", 42, "ffeedd", "aabbcc",
		[]string{"ciso@example.com", "ops@example.com"})

	fanOutSettled(t, db, string(EventTamperDetected), 2, 2*time.Second)

	calls := stub.snapshot()
	if len(calls) != 2 {
		t.Fatalf("postmark calls=%d, want 2", len(calls))
	}
	for _, c := range calls {
		if !strings.Contains(c.From, "security@onkernel.ai") {
			t.Errorf("From=%q, want security@onkernel.ai", c.From)
		}
		if !strings.Contains(c.Subject, "TAMPER DETECTED") {
			t.Errorf("Subject=%q, want to mention TAMPER DETECTED", c.Subject)
		}
		if !strings.Contains(c.TextBody, "cust-tamper") || !strings.Contains(c.TextBody, "42") {
			t.Errorf("body to %s missing customer/seq:\n%s", c.To, c.TextBody)
		}
	}
	if n := countEmailLog(t, db, string(EventTamperDetected), "sent"); n != 2 {
		t.Errorf("email_log sent rows=%d, want 2", n)
	}
}

// TestEmailLog_RowPerAttempt: every dispatch writes exactly one email_log row
// regardless of success or failure. The failure path persists status="failed"
// + the truncated error text, never silently drops.
func TestEmailLog_RowPerAttempt(t *testing.T) {
	db := testDB(t)
	stubOK := &stubPostmarkClient{}
	d := NewPostmarkDispatcher(stubOK, NewPgLogStore(db), "https://app.example")

	d.SendVerification(context.Background(), "ok@example.com", "tk-ok")
	fanOutSettled(t, db, string(EventVerification), 1, 2*time.Second)

	// Same dispatcher pattern but the client returns an error → failed row.
	stubBad := &stubPostmarkClient{failErr: errors.New("simulated postmark 503")}
	dBad := NewPostmarkDispatcher(stubBad, NewPgLogStore(db), "https://app.example")
	dBad.SendVerification(context.Background(), "fail@example.com", "tk-fail")
	fanOutSettled(t, db, string(EventVerification), 2, 2*time.Second)

	if n := countEmailLog(t, db, string(EventVerification), "sent"); n != 1 {
		t.Errorf("sent rows=%d, want 1", n)
	}
	if n := countEmailLog(t, db, string(EventVerification), "failed"); n != 1 {
		t.Errorf("failed rows=%d, want 1", n)
	}

	// And the failed row's error_text carries the underlying message.
	var errText sql.NullString
	if err := db.QueryRow(
		`SELECT error_text FROM email_log WHERE recipient = 'fail@example.com' AND status = 'failed' LIMIT 1`,
	).Scan(&errText); err != nil {
		t.Fatalf("read failed row: %v", err)
	}
	if !errText.Valid || !strings.Contains(errText.String, "simulated postmark 503") {
		t.Errorf("error_text=%q, want it to contain the underlying message", errText.String)
	}
}

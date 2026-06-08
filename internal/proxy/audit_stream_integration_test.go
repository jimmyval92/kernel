//go:build integration

// Sprint 03 §6 — SIEM NDJSON audit-stream integration tests.
//
// Six scenarios pinning the briefing's acceptance criteria:
//
//   TestAuditStream_PaginatesCursorStably
//     5000 rows in, consumed in pages of 1000, exactly 5000 unique ids and
//     zero overlap come out. Cursor is stable across pages.
//
//   TestAuditStream_RequiresAuditReadScope
//     full_access key → 200. audit:read-only key → 200. Empty-scope key
//     → 403. Empty bearer → 401. limit=0/99999 → 400.
//
//   TestAuditStream_CrossTenant
//     Customer A's key cannot stream customer B's events. THE pin test.
//     Forged cursor referencing B's real (chain_seq, id) → 0 rows, NOT 403.
//
//   TestAuditStream_RateLimited
//     >1 req/sec/customer returns 429 with Retry-After: 1.
//
//   TestAuditStream_CursorSurvivesRestart
//     Consume page 1. Close DB. Re-open + rebuild store. Resume from
//     returned cursor. No gap, no duplicate.
//
//   TestAuditStream_IncludesUserLogin
//     EventUserLogin lands in the stream (Sprint 03 §6 added it).
//
// Run with:
//   TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//     go test -tags=integration -run TestAuditStream ./internal/proxy/...
package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/proxy"
)

type streamEnv struct {
	db    *sql.DB
	built *proxy.Built
	srv   *httptest.Server
}

func (e *streamEnv) close() {
	e.srv.Close()
	_ = e.db.Close()
}

func setupStreamEnv(t *testing.T) *streamEnv {
	t.Helper()
	base := setupEnv(t)
	// Tear down setupEnv's HTTP servers — we want a single-route mux.
	base.proxySrv.Close()
	base.mockSrv.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/audit/stream", base.built.Handler.HandleAuditStream)
	mux.HandleFunc("/api/auth/login", base.built.Handler.HandleLogin)
	srv := httptest.NewServer(mux)

	return &streamEnv{db: base.db, built: base.built, srv: srv}
}

func seedAgent(t *testing.T, e *streamEnv, customerID string, scopes []string) string {
	t.Helper()
	if err := e.built.CustomerStore.CreateCustomer(customerID, "Test "+customerID, "", plan.TierSandbox); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}
	apiKey, keyHash := identity.GenerateAPIKey(identity.KeyEnvProduction, customerID, "siem")
	agent := identity.Agent{
		ID:          customerID + "-siem",
		Name:        "SIEM Shipper",
		CustomerID:  customerID,
		WorkspaceID: customerID + "-prod",
		KeyHash:     keyHash,
		Scopes:      scopes,
	}
	if err := e.built.AgentStore.Register(agent, customerID); err != nil {
		t.Fatalf("Register agent: %v", err)
	}
	return apiKey
}

func fireAudit(t *testing.T, e *streamEnv, customerID string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := e.built.AuditStore.LogEvent(audit.AuditEntry{
			CustomerID: customerID,
			AgentID:    customerID + "-siem",
			Event:      audit.EventActionExecuted,
			Action:     fmt.Sprintf("test-action-%d", i),
			Result:     map[string]interface{}{"i": i},
			Tags:       []string{"siem-test"},
		}); err != nil {
			t.Fatalf("LogEvent %d: %v", i, err)
		}
	}
}

func fetchStream(t *testing.T, e *streamEnv, apiKey, cursor string, limit int) (int, []audit.StreamRow, string) {
	t.Helper()
	q := ""
	if cursor != "" {
		q += "since=" + cursor
	}
	if limit > 0 {
		if q != "" {
			q += "&"
		}
		q += fmt.Sprintf("limit=%d", limit)
	}
	url := e.srv.URL + "/api/audit/stream"
	if q != "" {
		url += "?" + q
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, resp.Header.Get("X-Kernel-Audit-Next-Cursor")
	}

	var rows []audit.StreamRow
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r audit.StreamRow
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("non-JSON line in NDJSON body: %q (err=%v)", string(line), err)
		}
		rows = append(rows, r)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan body: %v", err)
	}
	return resp.StatusCode, rows, resp.Header.Get("X-Kernel-Audit-Next-Cursor")
}

// -----------------------------------------------------------------------------
// 1. Cursor stability: 5000 rows consumed in pages of 1000 → exactly 5000.
// -----------------------------------------------------------------------------

func TestAuditStream_PaginatesCursorStably(t *testing.T) {
	e := setupStreamEnv(t)
	defer e.close()
	apiKey := seedAgent(t, e, "cust-page", []string{identity.ScopeAuditRead})
	fireAudit(t, e, "cust-page", 5000)

	seen := make(map[string]int, 5000)
	cursor := ""
	pages := 0
	for {
		// One request per second to dodge the rate limit. The test takes
		// ~5s but pins real behaviour; faster polling would 429.
		time.Sleep(1100 * time.Millisecond)
		status, rows, next := fetchStream(t, e, apiKey, cursor, 1000)
		if status != http.StatusOK {
			t.Fatalf("page %d: status %d", pages, status)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if prev, dup := seen[r.ID]; dup {
				t.Fatalf("duplicate id %s on pages %d and %d", r.ID, prev, pages)
			}
			seen[r.ID] = pages
		}
		cursor = next
		pages++
		if pages > 10 {
			t.Fatalf("too many pages (%d); cursor not advancing?", pages)
		}
	}
	if len(seen) != 5000 {
		t.Fatalf("expected 5000 unique rows; got %d", len(seen))
	}
	if pages != 5 {
		t.Fatalf("expected exactly 5 pages of 1000; got %d", pages)
	}
}

// -----------------------------------------------------------------------------
// 2. Scope gate: audit:read works, full_access works, no-scope 403, no-auth 401.
// -----------------------------------------------------------------------------

func TestAuditStream_RequiresAuditReadScope(t *testing.T) {
	e := setupStreamEnv(t)
	defer e.close()

	fullKey := seedAgent(t, e, "cust-full", []string{identity.ScopeFullAccess})
	readKey := seedAgent(t, e, "cust-read", []string{identity.ScopeAuditRead})
	fireAudit(t, e, "cust-full", 3)
	fireAudit(t, e, "cust-read", 3)

	if status, _, _ := fetchStream(t, e, fullKey, "", 10); status != http.StatusOK {
		t.Errorf("full_access: want 200, got %d", status)
	}
	time.Sleep(1100 * time.Millisecond)
	if status, _, _ := fetchStream(t, e, readKey, "", 10); status != http.StatusOK {
		t.Errorf("audit:read: want 200, got %d", status)
	}

	// A key whose scopes get manually stripped to '{}' (impossible under
	// normal Register path thanks to the nil-coalesce, but pin it anyway).
	noScopeKey := seedAgent(t, e, "cust-nope", []string{identity.ScopeAuditRead})
	if _, err := e.db.Exec(`UPDATE agents SET scopes = '{}' WHERE customer_id = $1`, "cust-nope"); err != nil {
		t.Fatalf("strip scopes: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if status, _, _ := fetchStream(t, e, noScopeKey, "", 10); status != http.StatusForbidden {
		t.Errorf("empty scopes: want 403, got %d", status)
	}

	// No Authorization header → 401.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+"/api/audit/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("no-auth: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no-auth: want 401, got %d", resp.StatusCode)
	}

	// limit=0 → 400. Use a fresh agent so the per-customer rate limit
	// isn't already exhausted by the success cases above.
	limitKey := seedAgent(t, e, "cust-limit", []string{identity.ScopeAuditRead})
	time.Sleep(1100 * time.Millisecond)
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+"/api/audit/stream?limit=0", nil)
	req2.Header.Set("Authorization", "Bearer "+limitKey)
	resp0, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("limit=0: %v", err)
	}
	defer resp0.Body.Close()
	if resp0.StatusCode != http.StatusBadRequest {
		t.Errorf("limit=0: want 400, got %d", resp0.StatusCode)
	}

	// limit=99999 → 400.
	time.Sleep(1100 * time.Millisecond)
	req3, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+"/api/audit/stream?limit=99999", nil)
	req3.Header.Set("Authorization", "Bearer "+limitKey)
	respBig, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("limit=99999: %v", err)
	}
	defer respBig.Body.Close()
	if respBig.StatusCode != http.StatusBadRequest {
		t.Errorf("limit=99999: want 400, got %d", respBig.StatusCode)
	}
}

// -----------------------------------------------------------------------------
// 3. THE cross-tenant pin: A's key cannot stream B's events. Forged cursor
//    pointing at B's chain_seq → 0 rows (NOT 403).
// -----------------------------------------------------------------------------

func TestAuditStream_CrossTenant(t *testing.T) {
	e := setupStreamEnv(t)
	defer e.close()

	keyA := seedAgent(t, e, "cust-A", []string{identity.ScopeAuditRead})
	_ = seedAgent(t, e, "cust-B", []string{identity.ScopeAuditRead})
	fireAudit(t, e, "cust-A", 5)
	fireAudit(t, e, "cust-B", 5)

	status, rows, _ := fetchStream(t, e, keyA, "", 100)
	if status != http.StatusOK {
		t.Fatalf("A read: status %d", status)
	}
	if len(rows) != 5 {
		t.Fatalf("A read: want 5 rows, got %d", len(rows))
	}
	for _, r := range rows {
		if r.CustomerID != "cust-A" {
			t.Errorf("A read returned cust=%q (not cust-A) — cross-tenant leak", r.CustomerID)
		}
	}

	// Forge a cursor pointing at B's (chain_seq, id). A passes it as
	// `since`. Must return 200 with rows scoped to A (NOT 403).
	var bSeq int64
	var bID string
	if err := e.db.QueryRow(
		`SELECT chain_seq, id FROM audit_events WHERE customer_id = 'cust-B' ORDER BY chain_seq ASC LIMIT 1`,
	).Scan(&bSeq, &bID); err != nil {
		t.Fatalf("read B seq: %v", err)
	}
	forged := proxy.EncodeAuditStreamCursor(bSeq, bID)

	time.Sleep(1100 * time.Millisecond)
	status, rows, _ = fetchStream(t, e, keyA, forged, 100)
	if status != http.StatusOK {
		t.Fatalf("A with forged cursor: want 200, got %d (must NOT 403)", status)
	}
	for _, r := range rows {
		if r.CustomerID != "cust-A" {
			t.Errorf("forged cursor leaked cust=%q to A", r.CustomerID)
		}
	}
}

// -----------------------------------------------------------------------------
// 4. Rate limit: >1 req/sec/customer → 429 + Retry-After: 1.
// -----------------------------------------------------------------------------

func TestAuditStream_RateLimited(t *testing.T) {
	e := setupStreamEnv(t)
	defer e.close()
	apiKey := seedAgent(t, e, "cust-rate", []string{identity.ScopeAuditRead})
	fireAudit(t, e, "cust-rate", 3)

	status, _, _ := fetchStream(t, e, apiKey, "", 10)
	if status != http.StatusOK {
		t.Fatalf("first call: want 200, got %d", status)
	}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+"/api/audit/stream", nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("second call: want 429, got %d", resp.StatusCode)
	}
	if ra := resp.Header.Get("Retry-After"); ra != "1" {
		t.Errorf("Retry-After: want 1, got %q", ra)
	}

	time.Sleep(1100 * time.Millisecond)
	status, _, _ = fetchStream(t, e, apiKey, "", 10)
	if status != http.StatusOK {
		t.Errorf("after 1s: want 200, got %d", status)
	}
}

// -----------------------------------------------------------------------------
// 5. Cursor survives a restart of the audit store.
// -----------------------------------------------------------------------------

func TestAuditStream_CursorSurvivesRestart(t *testing.T) {
	e := setupStreamEnv(t)
	defer e.close()
	apiKey := seedAgent(t, e, "cust-restart", []string{identity.ScopeAuditRead})
	fireAudit(t, e, "cust-restart", 30)

	status, page1, cursor := fetchStream(t, e, apiKey, "", 10)
	if status != http.StatusOK {
		t.Fatalf("page 1: %d", status)
	}
	if len(page1) != 10 {
		t.Fatalf("page 1: want 10 rows, got %d", len(page1))
	}

	// Simulate a proxy restart: close DB + http server, re-open + rebuild.
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL unset; cannot restart")
	}
	e.srv.Close()
	_ = e.db.Close()
	// Prevent the outer defer from double-closing.
	e.srv = httptest.NewServer(http.NotFoundHandler())

	db2, err := database.Connect(url)
	if err != nil {
		t.Fatalf("reopen DB: %v", err)
	}
	defer db2.Close()
	built2, err := proxy.BuildProxyHandler(db2, &policy.VaultConfig{}, proxy.BuildOpts{SkipApprovalWorker: true})
	if err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/audit/stream", built2.Handler.HandleAuditStream)
	srv2 := httptest.NewServer(mux)
	defer srv2.Close()

	url2 := srv2.URL + "/api/audit/stream?since=" + cursor + "&limit=100"
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url2, nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resume: status %d", resp.StatusCode)
	}

	var rest []audit.StreamRow
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r audit.StreamRow
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("non-JSON line: %q", string(line))
		}
		rest = append(rest, r)
	}

	if len(rest) != 20 {
		t.Fatalf("resume: want 20 rows, got %d", len(rest))
	}

	all := append([]audit.StreamRow{}, page1...)
	all = append(all, rest...)
	if len(all) != 30 {
		t.Fatalf("total: want 30, got %d", len(all))
	}
	seen := make(map[string]bool, 30)
	for i, r := range all {
		if seen[r.ID] {
			t.Fatalf("dup id %s at index %d across restart", r.ID, i)
		}
		seen[r.ID] = true
	}
	for i := 1; i < len(all); i++ {
		if all[i].ChainSeq <= all[i-1].ChainSeq {
			t.Fatalf("chain_seq not monotonic across restart at %d: %d <= %d",
				i, all[i].ChainSeq, all[i-1].ChainSeq)
		}
	}
}

// -----------------------------------------------------------------------------
// 6. user_login event surfaces in the stream (Sprint 03 §6 addition).
// -----------------------------------------------------------------------------

func TestAuditStream_IncludesUserLogin(t *testing.T) {
	e := setupStreamEnv(t)
	defer e.close()
	apiKey := seedAgent(t, e, "cust-login", []string{identity.ScopeAuditRead})

	hash, _ := bcrypt.GenerateFromPassword([]byte("hunter2"), bcrypt.DefaultCost)
	if _, err := e.db.Exec(
		`INSERT INTO users (id, customer_id, email, name, role, status, password_hash, created_at)
		 VALUES ('user-login-1', 'cust-login', 'login@example.com', 'Login User', 'admin', 'active', $1, now())`,
		string(hash),
	); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	loginBody := strings.NewReader(`{"email":"login@example.com","password":"hunter2"}`)
	resp, err := http.Post(e.srv.URL+"/api/auth/login", "application/json", loginBody)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: want 200, got %d", resp.StatusCode)
	}

	time.Sleep(1100 * time.Millisecond)
	status, rows, _ := fetchStream(t, e, apiKey, "", 100)
	if status != http.StatusOK {
		t.Fatalf("stream: %d", status)
	}
	var found bool
	for _, r := range rows {
		if r.Event == string(audit.EventUserLogin) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("stream did not include user_login event among %d rows", len(rows))
	}
}

package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/onkernel/kernel/internal/identity"
)

// Sprint 03 §6 — SIEM pull-based NDJSON audit stream.
//
// Customers point a log shipper (Vector / Fluent Bit / Datadog Agent /
// Splunk UF) at GET /api/audit/stream with an API key carrying the
// `audit:read` scope and a cursor. The handler returns one audit_events
// row per line (newline-delimited JSON) so the shipper streams straight
// into a SIEM without re-parsing a JSON array.
//
// Auth: Bearer ok_live_… or ok_sand_… (NOT JWT — shipper machines, not
// the dashboard).
// Scope: requires `audit:read` OR `full_access` on the bearer key.
// Customer scoping: agent.customer_id is the ONLY audit filter. A forged
// cursor referencing another customer's chain_seq returns 0 rows (NOT
// 403 — see audit.ListForStream comment for why).
//
// Rate limit: 1 request / second / customer. >1 returns 429 with
// Retry-After: 1. In-process per-binary bucket.
//
// Cursor: opaque, base64url("<chain_seq>:<id>") without padding. Customer
// echoes back what we returned; we can change the encoding in v2 without
// breaking contract.

const auditStreamLimitDefault = 1000
const auditStreamLimitMax = 5000

// auditStreamRateBucket implements a per-customer 1-req/sec bucket. No
// goroutine; bucket is a single timestamp updated under mu. Take returns
// false when called more than once per second for the same customer.
type auditStreamRateBucket struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func newAuditStreamRateBucket() *auditStreamRateBucket {
	return &auditStreamRateBucket{last: make(map[string]time.Time)}
}

// Take consumes a token for `key`. Returns true if allowed (last
// consumption >= 1s ago), false otherwise. The clock `now` is injected
// so tests can drive the bucket without time.Sleep.
func (b *auditStreamRateBucket) Take(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, seen := b.last[key]
	if seen && now.Sub(prev) < time.Second {
		return false
	}
	b.last[key] = now
	return true
}

// EncodeAuditStreamCursor returns the opaque cursor for (chainSeq, id).
// Format: base64url("chain_seq:id") without padding. Exposed so tests can
// forge cursors for the cross-tenant pin without depending on the encoding
// surviving across the process boundary (the §4 webhook tests use the
// same trick).
func EncodeAuditStreamCursor(chainSeq int64, id string) string {
	if chainSeq < 0 {
		chainSeq = 0
	}
	raw := fmt.Sprintf("%d:%s", chainSeq, id)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeAuditStreamCursor parses the opaque cursor back to (chainSeq, id).
// Empty input is treated as "start from the beginning" — (0, ""). A
// malformed cursor returns (0, "", error); the handler does NOT 4xx in
// that case but silently returns 0 rows. Distinguishing "garbage" from
// "no new rows" is info we don't owe a misbehaving caller.
func DecodeAuditStreamCursor(s string) (int64, string, error) {
	if s == "" {
		return 0, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, "", err
	}
	idx := strings.IndexByte(string(raw), ':')
	if idx < 0 {
		return 0, "", fmt.Errorf("cursor: missing separator")
	}
	seq, err := strconv.ParseInt(string(raw[:idx]), 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("cursor: bad seq: %w", err)
	}
	return seq, string(raw[idx+1:]), nil
}

// defaultAuditStreamBucket covers integration tests that route the handler
// directly without going through BuildProxyHandler. Production wiring sets
// the per-instance bucket so tests and prod never share state.
var defaultAuditStreamBucket = newAuditStreamRateBucket()

// HandleAuditStream serves the §6 SIEM NDJSON pull endpoint.
//
// Status codes:
//   200 — NDJSON body. Cache-Control: no-store.
//   400 — limit out of range, or method not GET.
//   401 — no Authorization / not Bearer / bad API key.
//   403 — key authenticated but lacks audit:read / full_access scope.
//   429 — rate limit (>1/sec/customer). Retry-After: 1.
//
// Cursor lives in the `since` query param; an empty cursor streams from
// the start of the chain. The next cursor is returned in the
// `X-Kernel-Audit-Next-Cursor` response header — customers MUST echo it
// back on the next call. Empty page → header echoes the input cursor so
// the caller keeps polling from the same position.
func (h *ProxyHandler) HandleAuditStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	apiKey := extractAuth(r)
	if apiKey == "" {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	agent, err := h.AgentStore.Authenticate(apiKey)
	if err != nil {
		http.Error(w, "Invalid API key", http.StatusUnauthorized)
		return
	}
	if agent.CustomerID == "" {
		// Defensive: a key with no customer_id (legacy seed, broken
		// migration) can't scope a query. 403, not 500: the key
		// authenticated; we're refusing to act on it.
		http.Error(w, "Key has no customer scope", http.StatusForbidden)
		return
	}

	// Scope gate. audit:read OR full_access (HasScope transparently allows
	// full_access keys through).
	if !agent.HasScope(identity.ScopeAuditRead) {
		http.Error(w, "Key lacks audit:read scope", http.StatusForbidden)
		return
	}

	// Rate limit — per-customer (NOT per-key) so a customer with two
	// shipper keys can't double the cadence.
	bucket := h.auditStreamBucket()
	if !bucket.Take(agent.CustomerID, time.Now()) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Rate limit: 1 req/sec/customer", http.StatusTooManyRequests)
		return
	}

	// Parse limit. Default 1000, max 5000. Out of range → 400 (spec).
	limit := auditStreamLimitDefault
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > auditStreamLimitMax {
			http.Error(w, fmt.Sprintf("limit must be in [1, %d]", auditStreamLimitMax), http.StatusBadRequest)
			return
		}
		limit = n
	}

	cursor := r.URL.Query().Get("since")
	afterSeq, afterID, _ := DecodeAuditStreamCursor(cursor)

	rows, err := h.AuditStore.ListForStream(agent.CustomerID, afterSeq, afterID, limit)
	if err != nil {
		http.Error(w, "Failed to read audit stream", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")

	// Compute next cursor BEFORE writing the body so a serialisation error
	// doesn't strand the client. Empty page → echo input cursor.
	nextCursor := cursor
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		nextCursor = EncodeAuditStreamCursor(last.ChainSeq, last.ID)
	}
	w.Header().Set("X-Kernel-Audit-Next-Cursor", nextCursor)

	// NDJSON: one JSON object per line, no enclosing array, no commas.
	enc := json.NewEncoder(w)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			return
		}
	}
}

// auditStreamBucket returns the per-instance bucket, falling back to the
// package-level default for tests that wire the handler directly.
func (h *ProxyHandler) auditStreamBucket() *auditStreamRateBucket {
	if h.AuditStreamBucket != nil {
		return h.AuditStreamBucket
	}
	return defaultAuditStreamBucket
}

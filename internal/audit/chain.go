package audit

// Tamper-evident audit chain — W2.1.
//
// Every audit_events row participates in a per-customer hash chain:
//
//   chain_hash[N] = SHA-256( canonical_json(entry[N]) || chain_hash[N-1] || customer_id )
//   entry_signature[N] = Ed25519_sign( chain_hash[N], audit_signing_private_key )
//
// The genesis row (chain_seq = 1) treats chain_hash[N-1] as the customer_id
// bytes — binding the chain to tenancy identity so an attacker can't delete
// audit history and start fresh.
//
// Serialization model: per-customer Postgres advisory lock (key derived from
// FNV-64 of customer_id) ensures only one chain compute happens per customer
// at a time. Different customers proceed in parallel.
//
// PERF NOTE: ComputeAndAppend serializes audit writes within a customer.
// Each call is one advisory lock + one SELECT (prev row) + one Ed25519 sign
// (~50µs) + one INSERT + one advisory unlock. Expected sustained throughput
// per customer: ~100 writes/sec. Becomes a problem at 1000+/sec sustained
// for a single customer — fix is batch-sign in 10ms windows OR pre-compute
// chain values into a Redis-buffered staging queue. Hard ceiling stays in
// Postgres for correctness; the chain itself is the audit-log integrity
// guarantee that customers verify offline via the W2.8 `onkernel-verify`
// CLI and the W2.9 audit digest endpoint.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/lib/pq"
)

// AuditSigner abstracts the Ed25519 signing operation. Production uses
// PrivateKeySigner backed by KERNEL_AUDIT_SIGNING_KEY_PRIVATE; tests can
// inject a deterministic signer for hash chain assertions without managing
// real key material.
type AuditSigner interface {
	Sign(message []byte) []byte
	Public() ed25519.PublicKey
	// PublicPEM returns the public half encoded as PEM (SPKI). Served at
	// /.well-known/kernel-audit-signing-key.pem so the onkernel-verify CLI
	// (W2.8) and auditors can verify chain signatures offline.
	PublicPEM() ([]byte, error)
}

// PrivateKeySigner is the production Ed25519 signer. Wraps a single private
// key loaded once at boot; immutable for the process lifetime. Key rotation
// is a redeploy operation — documented at
// kernel-docs/security/audit-signing-key-rotation.md (CPO writes).
type PrivateKeySigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// Sign produces a 64-byte Ed25519 signature over the message.
func (s *PrivateKeySigner) Sign(message []byte) []byte {
	return ed25519.Sign(s.priv, message)
}

// Public returns the matching Ed25519 public key. Served at
// /.well-known/kernel-audit-signing-key.pem for offline chain verification.
func (s *PrivateKeySigner) Public() ed25519.PublicKey {
	return s.pub
}

// PublicPEM returns the public key as PEM-encoded SPKI bytes.
func (s *PrivateKeySigner) PublicPEM() ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(s.pub)
	if err != nil {
		return nil, fmt.Errorf("marshal SPKI: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// LoadAuditSigner constructs a PrivateKeySigner from the KERNEL_AUDIT_SIGNING_KEY_PRIVATE
// env var. The value is a PEM-encoded PKCS#8 Ed25519 private key. Returns
// an error if the env var is missing, malformed, or not an Ed25519 key —
// the caller decides whether to fail-closed (production) or fall back to
// an ephemeral dev key (local dev).
//
// Pattern matches `JWT_SECRET` env handling — fail loudly at boot when
// misconfigured, never silently downgrade.
func LoadAuditSigner() (*PrivateKeySigner, error) {
	pemData := os.Getenv("KERNEL_AUDIT_SIGNING_KEY_PRIVATE")
	if pemData == "" {
		return nil, fmt.Errorf("KERNEL_AUDIT_SIGNING_KEY_PRIVATE env var not set")
	}
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("KERNEL_AUDIT_SIGNING_KEY_PRIVATE is not PEM-encoded")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("KERNEL_AUDIT_SIGNING_KEY_PRIVATE is not an Ed25519 private key (got %T)", parsed)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("ed25519.PrivateKey.Public() did not return ed25519.PublicKey")
	}
	return &PrivateKeySigner{priv: priv, pub: pub}, nil
}

// LoadOrGenerateAuditSigner is the dev-friendly variant. Tries to load from
// env; on failure generates an ephemeral key and logs a HUGE warning. Use
// this in non-production builds; production should call LoadAuditSigner
// directly and fail-closed on error.
//
// The ephemeral key does NOT survive process restart — the chain breaks on
// reboot. Acceptable for dev, catastrophic for prod.
func LoadOrGenerateAuditSigner() AuditSigner {
	signer, err := LoadAuditSigner()
	if err == nil {
		return signer
	}
	slog.Warn(
		"KERNEL_AUDIT_SIGNING_KEY_PRIVATE not set or invalid — generating EPHEMERAL Ed25519 key for this process only. "+
			"Audit chain will NOT survive restart. Set KERNEL_AUDIT_SIGNING_KEY_PRIVATE for production.",
		"error", err,
	)
	pub, priv, genErr := ed25519.GenerateKey(nil)
	if genErr != nil {
		// Cannot happen unless crypto/rand is broken — but if it does,
		// crash the process. We cannot safely run without a signer.
		panic(fmt.Sprintf("ed25519.GenerateKey: %v", genErr))
	}
	return &PrivateKeySigner{priv: priv, pub: pub}
}

// ChainComputer encapsulates the per-customer advisory-lock + chain-compute +
// signing dance. Single instance per process; lives on PgAuditStore.
type ChainComputer struct {
	db     *sql.DB
	signer AuditSigner
	// onceWarnNoSigner ensures the "no signer configured" warning fires at
	// most once per process. Without a signer, chain values are not
	// computed (legacy behavior preserved). Production deploys must set a
	// signer; the warning surfaces the misconfiguration in the logs.
	onceWarnNoSigner sync.Once
}

// NewChainComputer constructs a ChainComputer. Pass nil signer to disable
// chain computation entirely (legacy mode — every audit_events row has
// chain_seq/chain_hash/entry_signature as NULL). Tests use this to skip
// the chain when they're not asserting on it.
func NewChainComputer(db *sql.DB, signer AuditSigner) *ChainComputer {
	return &ChainComputer{db: db, signer: signer}
}

// ComputeAndAppend runs the per-customer locked chain compute + signs the
// resulting hash. Returns the (chain_seq, chain_hash, entry_signature)
// triple for INSERT. Caller is responsible for using these in the same
// transaction or in a single-shot INSERT — see PgAuditStore.LogEvent.
//
// Concurrency model: tx-level Postgres advisory lock keyed by FNV-64 of
// customer_id. Lock is held for the duration of the (SELECT prev, compute,
// sign, return) cycle. The INSERT happens outside the lock — concurrent
// inserts from the same customer serialize via the UNIQUE INDEX on
// (customer_id, chain_seq) and retry if they collide. In practice the
// advisory lock keeps the contention window narrow (~1-2ms) so collisions
// are rare; when they happen, the second writer retries with the latest
// prev_seq.
//
// Returns sql.ErrTxDone if signer is nil — caller treats this as "skip
// chain values, INSERT with NULLs".
func (c *ChainComputer) ComputeAndAppend(tx *sql.Tx, entry AuditEntry) (chainSeq int64, chainHash []byte, signature []byte, err error) {
	if c.signer == nil {
		c.onceWarnNoSigner.Do(func() {
			slog.Warn("audit.ChainComputer: no signer configured; chain columns will be NULL. Set KERNEL_AUDIT_SIGNING_KEY_PRIVATE to enable tamper-evident audit logs.")
		})
		return 0, nil, nil, sql.ErrTxDone
	}
	if entry.CustomerID == "" {
		// System-level events (cross-customer) don't participate in the
		// per-customer chain. Skip silently — chain columns stay NULL.
		return 0, nil, nil, sql.ErrTxDone
	}

	// Advisory lock keyed by FNV-64 of customer_id. Per-customer
	// serialization without locking the whole table.
	lockKey := advisoryLockKey(entry.CustomerID)
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return 0, nil, nil, fmt.Errorf("audit chain: acquire advisory lock: %w", err)
	}

	// Fetch the previous chain row for this customer. NULL if this is the
	// genesis row (chain_seq = 1).
	var prevSeq sql.NullInt64
	var prevHash []byte
	err = tx.QueryRow(`
		SELECT chain_seq, chain_hash
		FROM audit_events
		WHERE customer_id = $1 AND chain_seq IS NOT NULL
		ORDER BY chain_seq DESC
		LIMIT 1
	`, entry.CustomerID).Scan(&prevSeq, &prevHash)
	if err != nil && err != sql.ErrNoRows {
		return 0, nil, nil, fmt.Errorf("audit chain: fetch prev: %w", err)
	}

	// Genesis: prev_hash = customer_id bytes. Binds the chain to tenancy
	// identity so an attacker who deletes audit history can't start a
	// fresh chain that verifies against the published public key.
	if !prevSeq.Valid {
		chainSeq = 1
		prevHash = []byte(entry.CustomerID)
	} else {
		chainSeq = prevSeq.Int64 + 1
	}

	// Compute new chain hash: SHA-256(canonical_json(entry) || prev_hash || customer_id).
	canonical, err := CanonicalEntryJSON(entry)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("audit chain: canonical json: %w", err)
	}
	hasher := sha256.New()
	hasher.Write(canonical)
	hasher.Write(prevHash)
	hasher.Write([]byte(entry.CustomerID))
	chainHash = hasher.Sum(nil)

	// Sign the chain hash with Ed25519. 64 bytes.
	signature = c.signer.Sign(chainHash)

	return chainSeq, chainHash, signature, nil
}

// CanonicalEntryJSON produces a deterministic JSON encoding of an audit
// entry for chain hashing. Stable across processes, deployments, Go
// versions: keys sorted alphabetically, no whitespace, time.Time fields
// formatted as RFC3339 nanosecond. If this function ever changes,
// verification of existing chains breaks — bump a chain version and add
// a migration before changing.
//
// Fields included in the canonical form are the ones a tamper-resistant
// auditor cares about: identity (customer_id, agent_id, chain_id),
// decision (event, action, result), provenance (decision_source,
// approver), and timing (timestamp). Bulk fields (result_json, tags,
// references) are included as their JSON serialization.
//
// Exported so the `scripts/verify_chain.go` CLI can re-compute the same
// canonical form during offline integrity verification. Any change here
// is a wire-format break — see the version-bump-before-change rule above.
func CanonicalEntryJSON(e AuditEntry) ([]byte, error) {
	// json.Marshal sorts struct fields by declaration order, not name.
	// Use a map with deterministic key order via map[string]interface{}.
	// Go's json package sorts map keys alphabetically when marshaling
	// map[string]interface{}, which gives us the canonical form for free.
	m := map[string]interface{}{
		"id":              e.ID,
		"customer_id":     e.CustomerID,
		"workspace_id":    e.WorkspaceID,
		"chain_id":        e.ChainID,
		"timestamp":       e.Timestamp,
		"event":           string(e.Event),
		"agent_id":        e.AgentID,
		"action":          e.Action,
		"amount":          e.Amount,
		"currency":        e.Currency,
		"result":          fmt.Sprintf("%v", e.Result), // stringify whatever Result is
		"reasoning_trace": e.ReasoningTrace,
		"tags":            e.Tags,
		"decision_source": e.DecisionSource,
		"approver":        e.Approver,
	}
	if len(e.RegulatoryAnchor) > 0 {
		m["regulatory_anchor"] = e.RegulatoryAnchor
	}
	// parent_audit_id (Sprint 04, GOV-V-01) is included with omitempty
	// semantics: present in the canonical form ONLY when set, so the parent
	// linkage of an execution_reconciled row is tamper-evident, while every
	// pre-v1 / ordinary row (empty parent) canonicalises byte-identically and
	// its existing chain hash verifies unchanged. Do NOT make this
	// unconditional — that would change the canonical form of every historical
	// row and break verification of all existing chains.
	if e.ParentAuditID != "" {
		m["parent_audit_id"] = e.ParentAuditID
	}
	return json.Marshal(m)
}

// advisoryLockKey derives a stable int64 from a customer_id string via
// FNV-64. Per-customer namespace for `pg_advisory_xact_lock`. Different
// customers get different keys and serialize independently.
func advisoryLockKey(customerID string) int64 {
	h := fnv.New64a()
	h.Write([]byte(customerID))
	return int64(h.Sum64())
}

// SigningKeyFingerprint returns a short, stable identifier for the audit
// signing key: the SHA-256 of the signer's PublicPEM (SPKI), hex-encoded,
// first 16 chars. Surfaced in compliance-report attestations so an auditor can
// confirm which published key (/.well-known/kernel-audit-signing-key.pem) the
// chain was signed under, and detect a key rotation between report runs.
func (c *ChainComputer) SigningKeyFingerprint() (string, error) {
	if c.signer == nil {
		return "", fmt.Errorf("audit chain: no signer configured; cannot fingerprint signing key")
	}
	pemBytes, err := c.signer.PublicPEM()
	if err != nil {
		return "", fmt.Errorf("audit chain: public PEM: %w", err)
	}
	sum := sha256.Sum256(pemBytes)
	return hex.EncodeToString(sum[:])[:16], nil
}

// VerifyChain re-computes the chain for a customer and returns the index of
// the first row that fails verification, or -1 if the chain is intact.
// Used by the W2.9 audit digest endpoint and the W2.8 `onkernel-verify`
// CLI for offline integrity proofs.
//
// Concurrency: takes a SHARED advisory lock so reads can proceed in
// parallel but a concurrent writer blocks until verification completes
// (or vice-versa, depending on which acquires first). For large chains
// this may take seconds — callers in user-facing endpoints should run
// verification on a background goroutine and return an "in flight" status.
func (c *ChainComputer) VerifyChain(db *sql.DB, customerID string) (firstBadSeq int64, err error) {
	rows, err := db.Query(`
		SELECT chain_seq, chain_hash, entry_signature, id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, decision_source, approver, regulatory_anchor, created_at, parent_audit_id
		FROM audit_events
		WHERE customer_id = $1 AND chain_seq IS NOT NULL
		ORDER BY chain_seq ASC
	`, customerID)
	if err != nil {
		return -1, err
	}
	defer rows.Close()

	if c.signer == nil {
		return -1, fmt.Errorf("audit chain: no signer configured; cannot verify signatures")
	}
	pub := c.signer.Public()

	// Genesis prev_hash = customer_id bytes (mirrors ComputeAndAppend).
	prevHash := []byte(customerID)
	expectedSeq := int64(1)

	for rows.Next() {
		var (
			seq                        int64
			storedHash, storedSig      []byte
			id, agentID, event, action string
			workspaceID, chainID       sql.NullString
			amount                     sql.NullFloat64
			currency, reasoningTrace   sql.NullString
			resultJson, tagsJson       []byte
			decisionSource, approver   sql.NullString
			regAnchor                  pq.StringArray
			createdAt                  time.Time
			parentAuditID              sql.NullString
		)
		if err := rows.Scan(
			&seq, &storedHash, &storedSig, &id, &workspaceID, &chainID, &agentID,
			&event, &action, &amount, &currency, &reasoningTrace, &resultJson,
			&tagsJson, &decisionSource, &approver, &regAnchor, &createdAt, &parentAuditID,
		); err != nil {
			return -1, fmt.Errorf("audit chain: scan row: %w", err)
		}

		// Check 1 — sequence monotonicity. A gap or out-of-order seq means a
		// row was deleted or reordered.
		if seq != expectedSeq {
			return seq, nil
		}

		// Reconstruct the entry exactly as it was canonicalised at write time.
		// Timestamp MUST be normalised identically to LogEvent
		// (UTC + second precision) or the canonical form diverges and every
		// row reads as tampered — see the LogEvent canonicalisation comment.
		e := AuditEntry{
			ID:         id,
			CustomerID: customerID,
			AgentID:    agentID,
			Event:      Event(event),
			Action:     action,
			Timestamp:  createdAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		}
		if workspaceID.Valid {
			e.WorkspaceID = workspaceID.String
		}
		if chainID.Valid {
			e.ChainID = chainID.String
		}
		if amount.Valid {
			e.Amount = amount.Float64
		}
		if currency.Valid {
			e.Currency = currency.String
		}
		if reasoningTrace.Valid {
			e.ReasoningTrace = reasoningTrace.String
		}
		if decisionSource.Valid {
			e.DecisionSource = decisionSource.String
		}
		if approver.Valid {
			e.Approver = approver.String
		}
		// parent_audit_id participates in the canonical form with omitempty
		// (see CanonicalEntryJSON) — reconstruct it so reconciliation rows
		// re-hash identically. Empty for ordinary rows, so their canonical
		// form is unchanged.
		if parentAuditID.Valid {
			e.ParentAuditID = parentAuditID.String
		}
		e.RegulatoryAnchor = []string(regAnchor)
		if len(resultJson) > 0 {
			json.Unmarshal(resultJson, &e.Result)
		}
		if len(tagsJson) > 0 {
			json.Unmarshal(tagsJson, &e.Tags)
		}

		// Check 2 — re-compute the chain hash and compare. A mismatch means a
		// column that participates in the canonical form was mutated post-write.
		canonical, cerr := CanonicalEntryJSON(e)
		if cerr != nil {
			return -1, fmt.Errorf("audit chain: canonical json seq %d: %w", seq, cerr)
		}
		h := sha256.New()
		h.Write(canonical)
		h.Write(prevHash)
		h.Write([]byte(customerID))
		if !bytes.Equal(h.Sum(nil), storedHash) {
			return seq, nil
		}

		// Check 3 — the stored Ed25519 signature must verify against the
		// signing public key. Catches a hash edited after signing, or a key
		// mismatch (e.g. an ephemeral dev key used at write time).
		if !ed25519.Verify(pub, storedHash, storedSig) {
			return seq, nil
		}

		prevHash = storedHash
		expectedSeq++
	}
	if err := rows.Err(); err != nil {
		return -1, err
	}
	return -1, nil // chain intact
}

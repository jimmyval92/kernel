//go:build ignore

// Verify a customer's audit hash chain end-to-end.
//
// This is the prototype of the W2.8 `onkernel-verify` npm CLI. It re-computes
// every row's chain_hash using the canonical-JSON form the proxy used, then
// verifies the stored Ed25519 entry_signature against the published public
// key. Exits 0 if the chain is intact; exits non-zero with the offending
// chain_seq on tamper.
//
// USAGE:
//   go run scripts/verify_chain.go -customer playground
//   go run scripts/verify_chain.go -customer acme -pubkey ./tmp/audit-pub.pem
//   go run scripts/verify_chain.go -customer acme -pubkey-url http://localhost:8080/.well-known/kernel-audit-signing-key.pem
//
// The default mode fetches the public key from the running proxy's
// /.well-known endpoint — same flow an external auditor would use to
// verify a chain without trusting our infra.
//
// DEMO RECIPE (the headline tamper-evident proof):
//   1. make seed-prod-customer NAME=acme EMAIL=admin@acme.com PASSWORD=demopass12
//   2. <curl a few /v1/agent-action calls as agent acme-demo-bot>
//   3. make verify-chain CUSTOMER=acme           → "✓ chain intact"
//   4. psql onkernel_db -c "UPDATE audit_events SET result_json='{\"tampered\":1}' WHERE customer_id='acme' AND chain_seq=3"
//   5. make verify-chain CUSTOMER=acme           → "✗ TAMPER DETECTED at chain_seq=3"

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/lib/pq"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/email"
)

func main() {
	customerID := flag.String("customer", "", "Customer ID to verify.")
	pubKeyPath := flag.String("pubkey", "", "Path to PEM-encoded Ed25519 public key. Mutually exclusive with -pubkey-url.")
	pubKeyURL := flag.String("pubkey-url", "http://localhost:8080/.well-known/kernel-audit-signing-key.pem", "URL to fetch the PEM public key from. Default = locally-running proxy.")
	alertOnTamper := flag.Bool("alert", false, "On any tamper-detection exit, fire a tamper_detected email to all active admins of the affected customer (Sprint 03 §2). Uses POSTMARK_SERVER_TOKEN if set; otherwise records a skipped row in email_log. Meant for the periodic-job runner — a Cloud Run scheduled invocation polls each customer's chain and fires this with -alert.")
	flag.Parse()

	if *customerID == "" {
		log.Fatal("-customer is required")
	}

	pubKey, err := loadPublicKey(*pubKeyPath, *pubKeyURL)
	if err != nil {
		log.Fatalf("load public key: %v", err)
	}
	fmt.Printf("✓ loaded Ed25519 public key (%d bytes)\n", len(pubKey))

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL not set")
	}
	db, err := database.Connect(dbURL)
	if err != nil {
		log.Fatalf("db connect: %v", err)
	}
	defer db.Close()

	// Fetch every chain row for this customer, ordered by seq. We want
	// columns that participate in the canonical form + the persisted
	// chain_hash / entry_signature for comparison.
	rows, err := db.Query(`
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action,
		       amount, currency, reasoning_trace, result_json, tags,
		       decision_source, approver, regulatory_anchor,
		       chain_seq, chain_hash, entry_signature, created_at
		FROM audit_events
		WHERE customer_id = $1 AND chain_seq IS NOT NULL
		ORDER BY chain_seq ASC
	`, *customerID)
	if err != nil {
		log.Fatalf("query: %v", err)
	}
	defer rows.Close()

	// Genesis prev_hash = customer_id bytes (matches the chain.go genesis rule).
	prevHash := []byte(*customerID)
	expectedSeq := int64(1)
	count := 0

	for rows.Next() {
		var (
			e                            audit.AuditEntry
			resultJSON, tagsJSON         []byte
			amount                       sql.NullFloat64
			currency, reasoningTrace     sql.NullString
			chainID, workspaceID         sql.NullString
			decisionSource, approver     sql.NullString
			regAnchor                    pq.StringArray
			storedHash, storedSig        []byte
			storedSeq                    int64
			createdAt                    time.Time
		)
		if err := rows.Scan(
			&e.ID, &e.CustomerID, &workspaceID, &chainID, &e.AgentID, &e.Event, &e.Action,
			&amount, &currency, &reasoningTrace, &resultJSON, &tagsJSON,
			&decisionSource, &approver, &regAnchor,
			&storedSeq, &storedHash, &storedSig, &createdAt,
		); err != nil {
			log.Fatalf("scan row: %v", err)
		}

		// Reconstruct the AuditEntry the way it was when the proxy wrote it.
		// The canonical-JSON form must match exactly, so we populate every
		// field the canonical form looks at. Critically: UTC + second-
		// precision to match LogEvent's canonicalisation (see the long
		// comment in pg_store.go LogEvent for the 3 TZ/precision pitfalls).
		e.Timestamp = createdAt.UTC().Truncate(time.Second).Format(time.RFC3339)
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
		e.RegulatoryAnchor = []string(regAnchor)
		if len(resultJSON) > 0 {
			json.Unmarshal(resultJSON, &e.Result)
		}
		if len(tagsJSON) > 0 {
			json.Unmarshal(tagsJSON, &e.Tags)
		}

		// Check 1: sequence monotonicity.
		if storedSeq != expectedSeq {
			fmt.Printf("✗ SEQUENCE GAP at chain_seq=%d (expected %d)\n", storedSeq, expectedSeq)
			if *alertOnTamper {
				fireTamperAlert(db, *customerID, storedSeq, "", "")
			}
			os.Exit(1)
		}

		// Check 2: chain hash matches re-computation.
		canonical, err := audit.CanonicalEntryJSON(e)
		if err != nil {
			log.Fatalf("canonical json for seq %d: %v", storedSeq, err)
		}
		h := sha256.New()
		h.Write(canonical)
		h.Write(prevHash)
		h.Write([]byte(*customerID))
		recomputed := h.Sum(nil)

		if !bytesEqual(recomputed, storedHash) {
			fmt.Printf("✗ TAMPER DETECTED at chain_seq=%d\n", storedSeq)
			fmt.Printf("  expected chain_hash: %x\n", recomputed)
			fmt.Printf("  stored   chain_hash: %x\n", storedHash)
			fmt.Printf("  event=%s action=%s — most likely a column in this row was mutated post-write.\n", e.Event, e.Action)
			if *alertOnTamper {
				fireTamperAlert(db, *customerID, storedSeq, hex.EncodeToString(recomputed), hex.EncodeToString(storedHash))
			}
			os.Exit(2)
		}

		// Check 3: Ed25519 signature verifies against the published public key.
		if !ed25519.Verify(pubKey, storedHash, storedSig) {
			fmt.Printf("✗ SIGNATURE INVALID at chain_seq=%d\n", storedSeq)
			fmt.Printf("  hash matches but Ed25519.Verify failed — either chain_hash was edited after signing, or the key changed (was an ephemeral dev signer used at write time?).\n")
			if *alertOnTamper {
				fireTamperAlert(db, *customerID, storedSeq, "", hex.EncodeToString(storedHash))
			}
			os.Exit(3)
		}

		prevHash = storedHash
		expectedSeq++
		count++
	}

	if err := rows.Err(); err != nil {
		log.Fatalf("iterate: %v", err)
	}

	if count == 0 {
		fmt.Printf("⚠ no chain rows found for customer %q (chain may be empty, or customer_id misspelled)\n", *customerID)
		os.Exit(4)
	}
	fmt.Printf("✓ chain intact: %d rows verified for customer %q, all signatures valid\n", count, *customerID)
}

func loadPublicKey(path, url string) (ed25519.PublicKey, error) {
	var pemData []byte
	var err error
	if path != "" {
		pemData, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read pem file: %w", err)
		}
	} else {
		resp, err := http.Get(url)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", url, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("fetch %s: status %d", url, resp.StatusCode)
		}
		pemData, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("read body: %w", err)
		}
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("not PEM-encoded")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SPKI: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not Ed25519 (got %T)", parsed)
	}
	return pub, nil
}

// fireTamperAlert sends a tamper_detected email to every active admin of the
// affected customer. Uses POSTMARK_SERVER_TOKEN when set; otherwise falls back
// to LogDispatcher (still writes an email_log row). Synchronously waits a
// short window for the dispatcher goroutines to land before returning — this
// CLI exits on tamper detection and we don't want the alert lost to a race.
func fireTamperAlert(db *sql.DB, customerID string, badSeq int64, expectedHashHex, storedHashHex string) {
	cs := customer.NewStore(db)
	admins, err := cs.ListAdminEmails(customerID)
	if err != nil {
		fmt.Printf("⚠ -alert: list admins for %q failed: %v\n", customerID, err)
		return
	}
	if len(admins) == 0 {
		fmt.Printf("⚠ -alert: no active admins to notify for %q\n", customerID)
		return
	}
	logStore := email.NewPgLogStore(db)
	var dispatcher email.Dispatcher
	if token := os.Getenv("POSTMARK_SERVER_TOKEN"); token != "" {
		dashURL := os.Getenv("DASHBOARD_URL")
		if dashURL == "" {
			dashURL = "https://app.onkernel.ai"
		}
		dispatcher = email.NewPostmarkDispatcher(email.NewPostmarkClient(token), logStore, dashURL)
	} else {
		dispatcher = email.NewLogDispatcher(logStore)
	}
	dispatcher.SendTamperDetected(context.Background(), customerID, badSeq, expectedHashHex, storedHashHex, admins)
	// Dispatcher Send* is async; this CLI exits next. Sleep long enough that
	// the goroutine's HTTP POST + email_log INSERT both complete.
	time.Sleep(6 * time.Second)
	fmt.Printf("✓ -alert: notified %d admin(s) of %q\n", len(admins), customerID)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

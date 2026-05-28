//go:build ignore

// One-shot setup for the envelope-encryption E2E test.
//
// Generates a fresh RSA-2048 keypair, writes the private key to ./tmp/enc-priv.pem,
// and inserts (or refreshes) an `enc-e2e` test customer + agent + policy +
// webhook target in the running Postgres. Prints the agent API key + private
// key path on stdout so the companion Python script can pick them up.
//
// Run with:
//   DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/onkernel_db?sslmode=disable \
//     go run scripts/enc_setup.go
//
// The proxy must already be running on :8080 with the same DB. Restart the
// proxy after running this so the policy engine's in-memory cache picks up
// the new rows.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/identity"
	"golang.org/x/crypto/bcrypt"
)

const (
	customerID = "enc-e2e"
	agentID    = "enc-e2e-bot"
	policyID   = "enc-e2e-policy"
	guardID    = "enc-e2e-guardrail"
	target     = "mock"
)

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL not set")
	}
	db, err := database.Connect(dbURL)
	if err != nil {
		log.Fatalf("db connect: %v", err)
	}
	defer db.Close()

	// 1. Generate RSA-2048 keypair.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("rsa gen: %v", err)
	}
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		log.Fatalf("marshal priv: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		log.Fatalf("marshal pub: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))

	if err := os.MkdirAll("tmp", 0o755); err != nil {
		log.Fatalf("mkdir tmp: %v", err)
	}
	privPath, _ := filepath.Abs(filepath.Join("tmp", "enc-priv.pem"))
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		log.Fatalf("write priv key: %v", err)
	}

	// 2. Generate API key + bcrypt hash via the canonical identity helper.
	apiKey, keyHash := identity.GenerateAPIKey("live", customerID, agentID)
	if err := bcrypt.CompareHashAndPassword([]byte(keyHash), []byte(apiKey)); err != nil {
		log.Fatalf("self-check failed: %v", err)
	}

	scannersJSON := mustJSON(map[string]any{
		// All scanners off — we don't want any false positives blocking the test.
		"pii":          map[string]any{"enabled": false},
		"secrets":      map[string]any{"enabled": false},
		"injection":    map[string]any{"enabled": false},
		"code_guard":   map[string]any{"enabled": false},
		"exfiltration": map[string]any{"enabled": false},
	})
	rulesJSON := mustJSON([]map[string]any{
		{"action": "send_email", "condition": "true", "verdict": "ALLOW"},
	})

	mustExec(db, `
		INSERT INTO customers (id, name, plan_tier, public_key_pem)
		VALUES ($1, $2, 'Enterprise', $3)
		ON CONFLICT (id) DO UPDATE SET public_key_pem = EXCLUDED.public_key_pem
	`, customerID, "Encryption E2E", pubPEM)

	mustExec(db, `
		INSERT INTO guardrails (id, name, customer_id, settings)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET settings = EXCLUDED.settings
	`, guardID, "Enc E2E Guardrail", customerID, scannersJSON)

	mustExec(db, `
		INSERT INTO agents (id, customer_id, name, key_hash)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET key_hash = EXCLUDED.key_hash, customer_id = EXCLUDED.customer_id
	`, agentID, customerID, "Encryption E2E Bot", keyHash)

	mustExec(db, `
		INSERT INTO policies (id, name, customer_id, agent_id, guardrail_id, control_id, rules_json, encryption_enabled)
		VALUES ($1, $2, $3, $4, $5, NULL, $6, true)
		ON CONFLICT (id) DO UPDATE SET
			rules_json = EXCLUDED.rules_json,
			guardrail_id = EXCLUDED.guardrail_id,
			encryption_enabled = EXCLUDED.encryption_enabled
	`, policyID, "Encryption E2E Policy", customerID, agentID, guardID, rulesJSON)

	mustExec(db, `
		INSERT INTO agent_policies (agent_id, policy_id)
		VALUES ($1, $2)
		ON CONFLICT DO NOTHING
	`, agentID, policyID)

	mustExec(db, `
		INSERT INTO customer_targets (id, customer_id, name, url, webhook_secret)
		VALUES ($1, $2, $3, $4, '')
		ON CONFLICT (customer_id, name) DO UPDATE SET url = EXCLUDED.url
	`, customerID+"-"+target, customerID, target, "http://localhost:8080/internal/playground-echo")

	out := map[string]string{
		"customer_id":      customerID,
		"agent_id":         agentID,
		"api_key":          apiKey,
		"private_key_path": privPath,
		"target":           target,
		// send_email lives under the `communication` taxonomy; mock is NOT in
		// communication.AllowedTargets, so we pass intent='playground' instead
		// (which DOES whitelist mock) and let inferIntentFromAction("send_email")
		// fall through. send_email is in BOTH communication and playground;
		// since we set the header explicitly the inference is bypassed.
		"intent": "playground",
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	fmt.Fprintln(os.Stderr, "\nNOTE: restart the proxy so its policy engine cache picks up these new rows.")
}

func mustExec(db *sql.DB, q string, args ...any) {
	if _, err := db.Exec(q, args...); err != nil {
		log.Fatalf("exec failed: %v\nquery: %s", err, q)
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		log.Fatalf("json: %v", err)
	}
	return b
}

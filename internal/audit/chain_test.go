package audit

import (
	"crypto/ed25519"
	"encoding/pem"
	"testing"
)

// W2.1 — unit tests for the audit signer + canonical-JSON shape.
// DB-backed chain compute tests live under the //go:build integration tag
// in chain_integration_test.go (Day 2) so they can exercise the per-
// customer advisory lock against real Postgres.

func TestLoadOrGenerateAuditSigner_NoEnvVar(t *testing.T) {
	// With no env var, returns an ephemeral signer (and logs a warning, but
	// the warning is best-effort — we don't assert on it here).
	t.Setenv("KERNEL_AUDIT_SIGNING_KEY_PRIVATE", "")
	signer := LoadOrGenerateAuditSigner()
	if signer == nil {
		t.Fatal("expected ephemeral signer, got nil")
	}
	msg := []byte("hello world")
	sig := signer.Sign(msg)
	if len(sig) != ed25519.SignatureSize {
		t.Errorf("signature len = %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(signer.Public(), msg, sig) {
		t.Error("verify failed against own public key — signer is broken")
	}
}

func TestPrivateKeySigner_PublicPEM(t *testing.T) {
	signer := LoadOrGenerateAuditSigner()
	pemBytes, err := signer.PublicPEM()
	if err != nil {
		t.Fatalf("PublicPEM: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("PublicPEM returned non-PEM bytes")
	}
	if block.Type != "PUBLIC KEY" {
		t.Errorf("PEM type = %q, want PUBLIC KEY", block.Type)
	}
	if len(block.Bytes) == 0 {
		t.Error("PEM block has zero-length body")
	}
}

func TestCanonicalEntryJSON_Stability(t *testing.T) {
	// Same entry must serialize byte-identically across calls — chain
	// verification depends on this. Map-based encoding gives us alpha-
	// sorted keys for free, but assert on it here as a regression guard.
	e := AuditEntry{
		ID:               "abc-123",
		CustomerID:       "acme",
		WorkspaceID:      "acme-prod",
		ChainID:          "chain-1",
		Timestamp:        "2026-05-27T10:00:00Z",
		Event:            "action_executed",
		AgentID:          "bot-1",
		Action:           "wire_transfer",
		Amount:           500,
		Currency:         "USD",
		Result:           "ok",
		Tags:             []string{"demo"},
		RegulatoryAnchor: []string{"fca:psd2"},
	}
	a, err1 := CanonicalEntryJSON(e)
	b, err2 := CanonicalEntryJSON(e)
	if err1 != nil || err2 != nil {
		t.Fatalf("CanonicalEntryJSON errored: %v / %v", err1, err2)
	}
	if string(a) != string(b) {
		t.Errorf("canonical form not stable:\n  a=%s\n  b=%s", a, b)
	}
	// Empty RegulatoryAnchor → field omitted (avoids hash drift if a
	// future row has the field present with empty array — JSON encodes
	// `null` vs `[]` differently and we want stability).
	e2 := e
	e2.RegulatoryAnchor = nil
	c, _ := CanonicalEntryJSON(e2)
	if string(c) == string(a) {
		t.Error("entries with vs without regulatory_anchor should serialize differently")
	}
}

func TestAdvisoryLockKey_PerCustomerDistinct(t *testing.T) {
	// Two different customer_ids must hash to different lock keys (high
	// probability — FNV-64 isn't perfect but collisions on alphanumeric
	// IDs are vanishingly rare).
	a := advisoryLockKey("acme")
	b := advisoryLockKey("globex")
	if a == b {
		t.Error("two customers got the same advisory lock key — collision risk")
	}
	// Same customer_id → same key (stability).
	c := advisoryLockKey("acme")
	if a != c {
		t.Error("advisoryLockKey not stable for the same input")
	}
}

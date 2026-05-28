//go:build integration

// HTTP-level integration test for compliance export Feature 2 slice 4: the
// cryptographic attestation header. An intact chain reports chain_intact:true;
// tampering a chained column flips it to false and points at the bad seq.
// Reuses setupEnv / seedCustomerWithAgent / mintJWT / reportServer / getReport
// from the sibling integration files in this package.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"testing"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/plan"
)

func TestComplianceReport_Attestation(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "attest-a", plan.TierSandbox)
	srv := reportServer(t, e.built)

	const chainID = "task-attest"
	// Three signed events → chain_seq 1,2,3 (the builder wires an ephemeral
	// signer, so chain columns get populated).
	for i, ev := range []audit.Event{audit.EventTokenIssued, audit.EventActionExecuted, audit.EventActionExecuted} {
		if err := e.built.AuditStore.LogEvent(audit.AuditEntry{
			CustomerID: "attest-a", ChainID: chainID, AgentID: "attest-a-bot",
			Event: ev, Action: "step", Result: "ok",
		}); err != nil {
			t.Fatalf("LogEvent %d: %v", i, err)
		}
	}

	// Intact chain → attestation present and clean.
	status, body := getReport(t, srv, mintJWT(t, "attest-a"), "task", chainID, "general")
	if status != 200 {
		t.Fatalf("intact report: status=%d, want 200 (body=%+v)", status, body)
	}
	att, ok := body["attestation"].(map[string]interface{})
	if !ok {
		t.Fatalf("report missing attestation block: %+v", body)
	}
	if att["chain_intact"] != true {
		t.Errorf("chain_intact = %v, want true", att["chain_intact"])
	}
	if rv, _ := att["rows_verified"].(float64); int(rv) != 3 {
		t.Errorf("rows_verified = %v, want 3", att["rows_verified"])
	}
	if _, present := att["first_bad_seq"]; present {
		t.Errorf("intact attestation must omit first_bad_seq, got %v", att["first_bad_seq"])
	}
	fp, _ := att["signing_key_fingerprint"].(string)
	if len(fp) != 16 {
		t.Errorf("signing_key_fingerprint = %q, want 16 hex chars", fp)
	}
	if va, _ := att["verified_at"].(string); va == "" {
		t.Error("verified_at empty")
	}

	// Tamper a chained column on seq 2 (action participates in the canonical
	// hash) — a raw UPDATE does NOT recompute the stored chain_hash, so the
	// verifier must detect the mismatch.
	if _, err := e.db.Exec(`UPDATE audit_events SET action = 'HACKED' WHERE customer_id = 'attest-a' AND chain_seq = 2`); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	status2, body2 := getReport(t, srv, mintJWT(t, "attest-a"), "task", chainID, "general")
	if status2 != 200 {
		t.Fatalf("post-tamper report: status=%d, want 200 (report still renders; attestation flags the break)", status2)
	}
	att2, ok := body2["attestation"].(map[string]interface{})
	if !ok {
		t.Fatalf("post-tamper report missing attestation: %+v", body2)
	}
	if att2["chain_intact"] != false {
		t.Errorf("post-tamper chain_intact = %v, want false", att2["chain_intact"])
	}
	if fbs, _ := att2["first_bad_seq"].(float64); int64(fbs) != 2 {
		t.Errorf("first_bad_seq = %v, want 2", att2["first_bad_seq"])
	}
	if rv, _ := att2["rows_verified"].(float64); int(rv) != 1 {
		t.Errorf("post-tamper rows_verified = %v, want 1 (seq 1 verified before the break)", att2["rows_verified"])
	}
}

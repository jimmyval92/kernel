package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/audit"
)

func sampleTrail() []audit.AuditEntry {
	return []audit.AuditEntry{
		{Timestamp: "2026-06-10T10:00:00Z", Event: "token_issued", AgentID: "bot", Action: "initiate_refund", RegulatoryAnchor: []string{"gdpr:art-22"}},
		{Timestamp: "2026-06-10T10:01:00Z", Event: "pii_detected", AgentID: "bot", Action: "send_email"},
		{Timestamp: "2026-06-10T10:02:00Z", Event: "circuit_trip", AgentID: "bot", Action: "wire_transfer"},
		{Timestamp: "2026-06-10T10:03:00Z", Event: "escalated", AgentID: "bot", Action: "wire_transfer", Approver: "ops@acme.com"},
		{Timestamp: "2026-06-10T10:04:00Z", Event: "auth_verified", AgentID: "bot"}, // noise — in no framework
	}
}

func render(t *testing.T, format string) RegulatoryReport {
	t.Helper()
	now := time.Date(2026, 6, 11, 0, 0, 0, 0, time.UTC)
	rep, ok := RenderRegulatoryReport("acme", format, now.AddDate(0, 0, -30), now, now, sampleTrail())
	if !ok {
		t.Fatalf("RenderRegulatoryReport(%s) not ok", format)
	}
	return rep
}

func events(rep RegulatoryReport, col string) []string {
	out := make([]string, 0, len(rep.Events))
	for _, e := range rep.Events {
		out = append(out, e[col])
	}
	return out
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func TestRegulatory_FrameworkRelevanceAndShape(t *testing.T) {
	// GDPR: automated decisions + PII; the bare circuit_trip + auth_verified drop out.
	gdpr := render(t, FormatGDPR)
	if gdpr.FrameworkName != "General Data Protection Regulation" || len(gdpr.Citations) == 0 || gdpr.Disclaimer == "" {
		t.Fatalf("GDPR header incomplete: %+v", gdpr)
	}
	acts := events(gdpr, "operation")
	if !contains(acts, "initiate_refund") || !contains(acts, "send_email") {
		t.Fatalf("GDPR should include the refund decision + PII email; got %v", acts)
	}
	if contains(events(gdpr, "incident_type"), "circuit_trip") {
		t.Fatal("GDPR leaked a column it doesn't define")
	}
	if contains(acts, "wire_transfer") && len(acts) > 3 {
		t.Fatalf("GDPR pulled the bare circuit_trip; events=%v", acts)
	}
	// escalated row carries the human safeguard.
	if !contains(events(gdpr, "human_safeguard"), "ops@acme.com") {
		t.Fatalf("GDPR missing human safeguard; got %v", events(gdpr, "human_safeguard"))
	}

	// DORA: operational incidents — circuit_trip in, the bare token_issued out.
	dora := render(t, FormatDORA)
	incidents := events(dora, "incident_type")
	if !contains(incidents, "circuit_trip") {
		t.Fatalf("DORA should include circuit_trip; got %v", incidents)
	}
	if contains(incidents, "token_issued") {
		t.Fatalf("DORA pulled a plain ALLOW; got %v", incidents)
	}
	if sev := events(dora, "severity"); !contains(sev, "high") {
		t.Fatalf("DORA circuit_trip should be severity high; got %v", sev)
	}

	// EU AI Act: the full decision trail (broadest). auth_verified still excluded.
	ai := render(t, FormatEUAIAct)
	if ai.EventCount < dora.EventCount || ai.EventCount < gdpr.EventCount {
		t.Fatalf("AI Act should be the broadest lens; ai=%d dora=%d gdpr=%d", ai.EventCount, dora.EventCount, gdpr.EventCount)
	}
	if contains(events(ai, "action"), "") && ai.EventCount > 4 {
		t.Fatal("AI Act pulled the auth_verified noise row")
	}
	if v := events(ai, "verdict"); !contains(v, "ALLOW") || !contains(v, "REQUIRE_HUMAN") || !contains(v, "BLOCKED") {
		t.Fatalf("AI Act verdict derivation wrong; got %v", v)
	}
}

func TestRegulatory_UnknownFormat(t *testing.T) {
	if _, ok := RenderRegulatoryReport("acme", "hipaa", time.Now(), time.Now(), time.Now(), nil); ok {
		t.Fatal("unknown framework should return ok=false")
	}
}

func TestRegulatory_CSVMatchesColumns(t *testing.T) {
	rep := render(t, FormatDORA)
	rep.Attestation = &Attestation{ChainIntact: true, RowsVerified: 5, SigningKeyFingerprint: "ab12", VerifiedAt: "2026-06-11T00:00:00Z"}
	csvBytes, err := ToRegulatoryCSV(rep)
	if err != nil {
		t.Fatalf("ToRegulatoryCSV: %v", err)
	}
	out := string(csvBytes)
	// self-describing comment block
	if !strings.Contains(out, "# framework: dora") || !strings.Contains(out, "# citation: DORA Art. 17") {
		t.Fatalf("CSV missing framework/citation header:\n%s", out)
	}
	if !strings.Contains(out, "# attestation.chain_intact: true") {
		t.Fatal("CSV missing attestation block")
	}
	// header row is the framework's columns, in order
	if !strings.Contains(out, strings.Join(rep.Columns, ",")) {
		t.Fatalf("CSV header doesn't match columns %v:\n%s", rep.Columns, out)
	}
}

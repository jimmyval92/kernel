package governance

import (
	"strings"
	"testing"
)

// Every scanner matcher name in internal/scanner/detect.go must map to a
// control — an unmapped matcher means a block would render with no control ID.
// This list mirrors the matcher Names in detect.go; keep them in sync.
func TestEveryScannerMatcherMaps(t *testing.T) {
	matchers := []string{
		// secretMatchers
		"Stripe Key", "AWS Access Key", "Bearer Token", "RSA Private Key",
		// piiMatchers
		"SSN", "Credit Card", "Email",
		// injectionMatchers
		"Instruction Override", "System Prompt Access", "Jailbreak Mode", "Suspicious Code Execution",
	}
	for _, m := range matchers {
		c, ok := ControlForScanner(m)
		if !ok {
			t.Errorf("scanner matcher %q has no governance control mapping", m)
			continue
		}
		if c.Layer != LayerScanner {
			t.Errorf("matcher %q mapped to control %q with layer %q, want scanner", m, c.ID, c.Layer)
		}
	}
}

func TestControlForScanner_UnknownMatcher(t *testing.T) {
	if _, ok := ControlForScanner("Totally New Matcher"); ok {
		t.Error("expected ok=false for an unmapped matcher name")
	}
}

// Every control referenced by the scanner map must exist in the Registry.
func TestScannerMapTargetsExist(t *testing.T) {
	for matcher, id := range scannerMatcherToControl {
		if _, ok := Get(id); !ok {
			t.Errorf("matcher %q maps to control %q which is not in Registry", matcher, id)
		}
	}
}

// Registry invariants: ID field matches map key, no empty names/summaries.
func TestRegistryIntegrity(t *testing.T) {
	for key, c := range Registry {
		if c.ID != key {
			t.Errorf("Registry[%q].ID = %q, must equal the map key", key, c.ID)
		}
		if c.Name == "" {
			t.Errorf("control %q has empty Name", key)
		}
		if c.Summary == "" {
			t.Errorf("control %q has empty Summary", key)
		}
		if c.Layer == "" {
			t.Errorf("control %q has empty Layer", key)
		}
	}
}

func TestRedact_NeverLeaksRawSecret(t *testing.T) {
	raw := "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
	hint := Redact(raw, "Stripe Key", "params.body")

	if strings.Contains(hint, raw) {
		t.Fatalf("Redact leaked the full raw secret: %q", hint)
	}
	// The middle should be masked — the 24-char random body must not appear.
	if strings.Contains(hint, "4eC39HqLyjWDarjtT1zdp7") {
		t.Errorf("Redact left too much of the secret body visible: %q", hint)
	}
	// But it should be self-describing: name + field present.
	if !strings.Contains(hint, "Stripe Key") || !strings.Contains(hint, "params.body") {
		t.Errorf("Redact hint should name the matcher + field, got %q", hint)
	}
	// And recognisable: head prefix retained.
	if !strings.HasPrefix(hint, "sk_l") {
		t.Errorf("Redact should keep a short head prefix, got %q", hint)
	}
}

func TestRedact_ShortValueFullyMasked(t *testing.T) {
	hint := Redact("12345", "SSN", "params.notes")
	if strings.Contains(hint, "12345") {
		t.Errorf("short value should be fully masked, got %q", hint)
	}
}

func TestRedact_EmptyValue(t *testing.T) {
	hint := Redact("", "Email", "params.to")
	if !strings.Contains(hint, "[empty]") {
		t.Errorf("empty value should render [empty], got %q", hint)
	}
}

func TestScannerBlock_BuildsRationale(t *testing.T) {
	r := ScannerBlock("Stripe Key", "params.body", "sk_live_4eC39HqLyjWDarjtT1zdp7dc")
	if r.ControlID != "GOV-D-02" {
		t.Errorf("ControlID = %q, want GOV-D-02", r.ControlID)
	}
	if r.Verdict != "BLOCKED" {
		t.Errorf("Verdict = %q, want BLOCKED", r.Verdict)
	}
	if r.MatchedField != "params.body" {
		t.Errorf("MatchedField = %q, want params.body", r.MatchedField)
	}
	if r.OWASP != "LLM06" {
		t.Errorf("OWASP = %q, want LLM06", r.OWASP)
	}
	if strings.Contains(r.MatchedHint, "sk_live_4eC39HqLyjWDarjtT1zdp7dc") {
		t.Errorf("MatchedHint leaked raw secret: %q", r.MatchedHint)
	}
}

func TestScannerBlock_UnmappedDegradesGracefully(t *testing.T) {
	r := ScannerBlock("Brand New Matcher", "params.x", "somevalue123456")
	if r.ControlID == "" {
		t.Error("unmapped matcher should still produce a non-empty ControlID (degraded)")
	}
	if r.Verdict != "BLOCKED" {
		t.Errorf("Verdict = %q, want BLOCKED", r.Verdict)
	}
	if r.Summary == "" {
		t.Error("degraded rationale should still have a Summary")
	}
}

func TestDefaultDeny_ProudZeroTrustMessage(t *testing.T) {
	r := DefaultDeny("process_document")
	if r.ControlID != "GOV-P-02" {
		t.Errorf("ControlID = %q, want GOV-P-02", r.ControlID)
	}
	if r.Verdict != "DENY" {
		t.Errorf("Verdict = %q, want DENY", r.Verdict)
	}
	// Critical #2: the message must name the action + frame it as intentional
	// zero-trust, not a generic failure.
	if !strings.Contains(r.Summary, "process_document") {
		t.Errorf("DefaultDeny summary should name the action, got %q", r.Summary)
	}
	if !strings.Contains(strings.ToLower(r.Summary), "zero-trust") {
		t.Errorf("DefaultDeny summary should frame as zero-trust, got %q", r.Summary)
	}
	if r.Remediation == "" {
		t.Error("DefaultDeny should tell the operator how to allow the action")
	}
}

func TestAllowed_PositiveRationale(t *testing.T) {
	r := Allowed()
	if r.Verdict != "ALLOW" {
		t.Errorf("Verdict = %q, want ALLOW", r.Verdict)
	}
	if r.ControlID != "" {
		t.Errorf("clean ALLOW should have no control fired, got ControlID %q", r.ControlID)
	}
	if strings.Contains(strings.ToLower(r.Summary), "reject") {
		t.Errorf("ALLOW summary must not say 'reject', got %q", r.Summary)
	}
}

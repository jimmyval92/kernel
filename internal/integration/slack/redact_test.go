package slack

import (
	"strings"
	"testing"
)

// Dispatch-2 in QA's W1.9 plan: secrets that hit the scanner must NOT escape
// to Slack in plaintext. Each test below verifies that the matching scanner
// regex also drives the redactor, otherwise the Slack channel exfiltrates
// exactly what we were supposed to catch.

func TestRedactString_StripeKey(t *testing.T) {
	in := "Please approve wire to vendor with sk_live_aaaaaaaaaaaaaaaaaaaaaaaa as the auth"
	out := RedactString(in)
	if strings.Contains(out, "aaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("Stripe key not redacted: %s", out)
	}
	if !strings.Contains(out, "sk_live_***") {
		t.Fatalf("expected sk_live_*** prefix preserved, got: %s", out)
	}
}

func TestRedactString_AWSAccessKey(t *testing.T) {
	in := "use AKIAIOSFODNN7EXAMPLE for the upload"
	out := RedactString(in)
	if strings.Contains(out, "IOSFODNN7EXAMPLE") {
		t.Fatalf("AWS key not redacted: %s", out)
	}
	if !strings.Contains(out, "AKIA***") {
		t.Fatalf("expected AKIA*** prefix preserved, got: %s", out)
	}
}

func TestRedactString_SSN_KeepsLast4(t *testing.T) {
	in := "customer SSN is 123-45-6789 confirm before approving"
	out := RedactString(in)
	if strings.Contains(out, "123-45") {
		t.Fatalf("SSN prefix leaked: %s", out)
	}
	if !strings.Contains(out, "***-**-6789") {
		t.Fatalf("expected last-4 preserved for out-of-band confirmation, got: %s", out)
	}
}

func TestRedactString_CreditCard_KeepsLast4(t *testing.T) {
	in := "card 4111-1111-1111-1234 expires Jan 2030"
	out := RedactString(in)
	if strings.Contains(out, "4111-1111-1111-1234") {
		t.Fatalf("full card number leaked: %s", out)
	}
	if !strings.Contains(out, "****-****-****-1234") {
		t.Fatalf("expected last-4 mask, got: %s", out)
	}
}

func TestRedactString_RSAPrivateKey_FullBlockRedacted(t *testing.T) {
	// With END marker — common shape.
	in := "context: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nABCDEF\n-----END RSA PRIVATE KEY-----\n trailing text"
	out := RedactString(in)
	if strings.Contains(out, "MIIEowIBAAKCAQEA") || strings.Contains(out, "ABCDEF") {
		t.Fatalf("RSA body leaked: %s", out)
	}
	if !strings.Contains(out, "[REDACTED PRIVATE KEY]") {
		t.Fatalf("expected redacted marker, got: %s", out)
	}
	if !strings.Contains(out, "trailing text") {
		t.Fatalf("lazy match should preserve trailing context, got: %s", out)
	}
}

func TestRedactString_RSAPrivateKey_NoEndMarker(t *testing.T) {
	// Truncated key (no END line) — common in error logs. Must still redact
	// everything from BEGIN through end-of-string.
	in := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
	out := RedactString(in)
	if strings.Contains(out, "MIIEowIBAAKCAQEA") {
		t.Fatalf("truncated RSA body leaked: %s", out)
	}
	if !strings.Contains(out, "[REDACTED PRIVATE KEY]") {
		t.Fatalf("expected redacted marker, got: %s", out)
	}
}

func TestRedactString_BearerToken(t *testing.T) {
	in := "header Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"
	out := RedactString(in)
	if strings.Contains(out, "abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("bearer token leaked: %s", out)
	}
	if !strings.Contains(out, "Bearer ***") {
		t.Fatalf("expected `Bearer ***`, got: %s", out)
	}
}

func TestRedactString_Email_KeepsDomain(t *testing.T) {
	in := "approval-requested by alice@acme.com"
	out := RedactString(in)
	if strings.Contains(out, "alice") {
		t.Fatalf("email localpart leaked: %s", out)
	}
	if !strings.Contains(out, "@acme.com") {
		t.Fatalf("domain should remain visible for reviewer context, got: %s", out)
	}
}

func TestRedactString_NoOpOnCleanString(t *testing.T) {
	in := "wire transfer $5,000 USD to Acme Corp's primary bank account"
	out := RedactString(in)
	if out != in {
		t.Fatalf("clean string mutated: %q -> %q", in, out)
	}
}

func TestRedactString_IsIdempotent(t *testing.T) {
	in := "sk_live_aaaaaaaaaaaaaaaaaaaaaaaa is the test key"
	once := RedactString(in)
	twice := RedactString(once)
	if once != twice {
		t.Fatalf("redaction not idempotent: %q -> %q", once, twice)
	}
}

// RedactParams must walk nested structures + must NOT mutate the input.
// The unredacted params remain in audit_events.result_json for compliance,
// so the caller's map staying untouched is a load-bearing property.
func TestRedactParams_DeepWalkAndImmutable(t *testing.T) {
	in := map[string]interface{}{
		"amount":   5000,
		"currency": "USD",
		"meta": map[string]interface{}{
			"auth_key": "sk_live_zzzzzzzzzzzzzzzzzzzzzzzz",
			"tags":     []interface{}{"finance", "AKIAIOSFODNN7EXAMPLE"},
		},
	}
	out := RedactParams(in)

	// Input untouched.
	if in["meta"].(map[string]interface{})["auth_key"] != "sk_live_zzzzzzzzzzzzzzzzzzzzzzzz" {
		t.Fatal("input map was mutated — RedactParams must produce a fresh copy")
	}
	// Output deep-redacted.
	if out["meta"].(map[string]interface{})["auth_key"] != "sk_live_***" {
		t.Fatalf("nested Stripe key not redacted: %+v", out)
	}
	tags := out["meta"].(map[string]interface{})["tags"].([]interface{})
	if tags[1] != "AKIA***" {
		t.Fatalf("nested AWS key in slice not redacted: %+v", tags)
	}
	// Non-string scalars pass through.
	if out["amount"] != 5000 {
		t.Fatalf("scalar mutated: %+v", out)
	}
}

func TestFormatParamsForBlockKit_EmptyShowsNone(t *testing.T) {
	if got := FormatParamsForBlockKit(nil); got != "_(none)_" {
		t.Fatalf("empty params: want _(none)_, got %q", got)
	}
}

func TestFormatParamsForBlockKit_RendersBulletList(t *testing.T) {
	got := FormatParamsForBlockKit(map[string]interface{}{
		"amount":   5000,
		"currency": "USD",
	})
	if !strings.Contains(got, "*amount*") || !strings.Contains(got, "*currency*") {
		t.Fatalf("expected bullet list with bolded keys, got: %s", got)
	}
}

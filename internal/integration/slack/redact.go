package slack

// Param redaction for Block Kit dispatch. Dispatch-2 in QA's W1.9 test plan:
// the Slack message must mask values that would trip the scanner (Stripe
// keys, SSNs, etc.). The reasoning is straightforward — if the scanner's
// whole point is "secrets never escape," a Slack channel that exfiltrates
// them in plaintext defeats it.
//
// Approach: regex-match each value string against the same patterns used by
// `internal/scanner/detect.go`, replace matches with a per-pattern mask
// shape that preserves a short prefix (e.g. `sk_live_***`) so the reviewer
// can still tell at-a-glance what kind of value was redacted. Non-matching
// values pass through unchanged.
//
// Why not import internal/scanner directly?
//   1. Circular import: scanner is consumed by handler_agent_action.go which
//      will eventually call this package's dispatcher.
//   2. The scanner returns "violations" (struct shape, severity, etc.); we
//      want simple string masking. Different output shape.
//
// The patterns here MUST stay in lockstep with detect.go. Comment on each
// pattern names the matching scanner check.

import (
	"fmt"
	"regexp"
	"strings"
)

// patternRule pairs a regex with a mask function. The mask function returns
// the replacement string for each match; pre-baked so consumers don't have to
// think about preserving prefixes.
type patternRule struct {
	name    string
	pattern *regexp.Regexp
	// masker produces the redacted value. Takes the whole match. For
	// "sk_live_aaaaaaaaaaaaaaaaaaaaaaaa" returns "sk_live_***".
	masker func(match string) string
}

// keepPrefix is the standard masker: keep the first n chars of the match,
// then `***`. Avoids accidentally leaking the full token in error messages.
func keepPrefix(n int) func(string) string {
	return func(m string) string {
		if len(m) <= n {
			return "***"
		}
		return m[:n] + "***"
	}
}

// rules ordered most-specific-first to avoid a generic pattern (e.g. AWS
// key prefix `AKIA`) eating a more-specific Stripe prefix. Match order is
// stable; first hit wins per-substring.
var rules = []patternRule{
	// scanner: Stripe Key — sk_live_… / sk_test_… / pk_live_…
	{name: "stripe", pattern: regexp.MustCompile(`(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}`), masker: keepPrefix(8)},
	// scanner: AWS Access Key — AKIA[0-9A-Z]{16}
	{name: "aws_access_key", pattern: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), masker: keepPrefix(4)},
	// scanner: RSA Private Key — match header THROUGH end marker (or
	// end-of-string for truncated keys). `(?s)` lets `.` cross newlines;
	// `.*?` is lazy so we don't engulf unrelated text past the key block.
	{name: "rsa_private_key", pattern: regexp.MustCompile(`(?s)-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----.*?(?:-----END (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----|$)`), masker: func(_ string) string { return "[REDACTED PRIVATE KEY]" }},
	// scanner: SSN — partial-redact last 4 (standard PII practice)
	{name: "ssn", pattern: regexp.MustCompile(`\b\d{3}-\d{2}-(\d{4})\b`), masker: func(m string) string {
		// preserve the last 4 (reviewer can confirm with the user out-of-band
		// without ever seeing the whole SSN in chat history)
		return "***-**-" + m[len(m)-4:]
	}},
	// scanner: Credit Card — 13-19 digits, optional separators
	{name: "credit_card", pattern: regexp.MustCompile(`\b(?:\d[ -]?){13,18}\d\b`), masker: func(m string) string {
		// preserve last 4 (PCI-DSS-aligned)
		digits := strings.NewReplacer(" ", "", "-", "").Replace(m)
		if len(digits) < 4 {
			return "***"
		}
		return "****-****-****-" + digits[len(digits)-4:]
	}},
	// scanner: Bearer Token — Authorization: Bearer xxx (long alphanum)
	{name: "bearer_token", pattern: regexp.MustCompile(`\bBearer\s+[A-Za-z0-9._\-]{20,}\b`), masker: func(_ string) string { return "Bearer ***" }},
	// scanner: Email — leave domain visible so the reviewer can see which
	// company they're approving for; mask localpart entirely
	{name: "email", pattern: regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), masker: func(m string) string {
		at := strings.LastIndex(m, "@")
		if at <= 0 {
			return "***@***"
		}
		return "***" + m[at:]
	}},
}

// RedactString returns s with all sensitive substrings masked. Empty in,
// empty out. Idempotent — running it twice on the same input is identical
// to running once.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, r := range rules {
		out = r.pattern.ReplaceAllStringFunc(out, r.masker)
	}
	return out
}

// RedactParams walks a params map (the shape we get from agent-action
// `req.Params`) and returns a redacted copy. Nested maps + slices are
// traversed; non-string scalars pass through unchanged.
//
// Returns a fresh map; the input is never mutated. Dispatch-2: the
// unredacted params remain in `audit_events.result_json` for compliance,
// so we MUST NOT touch the caller's map.
func RedactParams(in map[string]interface{}) map[string]interface{} {
	if in == nil {
		return nil
	}
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = redactAny(v)
	}
	return out
}

func redactAny(v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		return RedactString(t)
	case map[string]interface{}:
		return RedactParams(t)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, item := range t {
			out[i] = redactAny(item)
		}
		return out
	default:
		// numbers, bools, nil — nothing to redact.
		return v
	}
}

// FormatParamsForBlockKit renders a redacted params map as a Slack-friendly
// multi-line string. Used by dispatch.go to fill the "Parameters" section
// of the approval message. Keep concise — Block Kit text fields cap at 3000
// chars and we want the message readable, not exhaustive.
func FormatParamsForBlockKit(redacted map[string]interface{}) string {
	if len(redacted) == 0 {
		return "_(none)_"
	}
	var b strings.Builder
	for k, v := range redacted {
		fmt.Fprintf(&b, "• *%s*: `%v`\n", k, v)
	}
	return strings.TrimRight(b.String(), "\n")
}

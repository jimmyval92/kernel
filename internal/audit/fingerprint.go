package audit

// Execution-verification fingerprints (GOV-V-01).
//
// CanonicalFingerprint produces a deterministic SHA-256 over the canonical form
// of the *material* params of an action — the subset the policy evaluated. It is
// computed twice over the lifetime of one action:
//
//   - approved_fingerprint: at ALLOW time, over the params the agent asked to run
//     (handler_agent_action.go / handler_session.go).
//   - executed_fingerprint: at the customer_targets egress, over the params the
//     agent actually sent (proxy/webhook.go).
//
// Equal fingerprints ⇒ what executed matches what was approved. A mismatch is a
// divergence (param_drift / target_drift / action_substitution) — see the
// reconciler in proxy.
//
// CANONICALISATION (v1, RFC 8785-aligned):
//   - object keys sorted lexicographically (by UTF-16 code unit; for the ASCII
//     material-field names we use this is plain byte order)
//   - no insignificant whitespace
//   - strings encoded with standard JSON string escaping
//   - numbers in shortest round-trippable decimal (no trailing zeros, no leading
//     zeros, "." separator, exponent only when shorter) via strconv 'g'
//   - null included as null, never omitted
//   - booleans as true/false
//
// v1 SCOPE NOTE: both fingerprints are computed by THIS Go function over values
// parsed from JSON the same way, so v1 reconciliation is exact. Full RFC 8785
// (incl. ES6 number formatting + NFC string normalisation for non-ASCII) is NOT
// implemented here because v1 never crosses a language boundary. Before the v2
// opt-in SDK callback ships (Kernel.confirm() from a customer's Python/TS process
// — see execution-verification-v1.md §6), this MUST be replaced with the RFC 8785
// reference implementation so the SDK-side fingerprint hashes identically. Until
// then, keep this the single source of canonicalisation for both sides.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CanonicalFingerprint returns (sha256, canonicalJSON, error). The canonicalJSON
// bytes are stored in audit_events.fingerprint_inputs so the egress reconciler
// re-derives the executed fingerprint with the identical canonicalisation.
func CanonicalFingerprint(materialParams map[string]any) ([32]byte, []byte, error) {
	var b strings.Builder
	if err := canonicalizeValue(&b, materialParams); err != nil {
		return [32]byte{}, nil, err
	}
	canon := []byte(b.String())
	return sha256.Sum256(canon), canon, nil
}

func canonicalizeValue(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeCanonicalString(b, t)
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return fmt.Errorf("fingerprint: bad json.Number %q: %w", t, err)
		}
		b.WriteString(canonicalNumber(f))
	case float64:
		b.WriteString(canonicalNumber(t))
	case float32:
		b.WriteString(canonicalNumber(float64(t)))
	case int:
		b.WriteString(strconv.FormatInt(int64(t), 10))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case int32:
		b.WriteString(strconv.FormatInt(int64(t), 10))
	case map[string]any:
		return canonicalizeObject(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonicalizeValue(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	default:
		return fmt.Errorf("fingerprint: unsupported material-param type %T", v)
	}
	return nil
}

func canonicalizeObject(b *strings.Builder, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		writeCanonicalString(b, k)
		b.WriteByte(':')
		if err := canonicalizeValue(b, m[k]); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// writeCanonicalString emits a value with standard JSON string escaping.
// json.Marshal of a string is deterministic and already produces the canonical
// escaped form, so reuse it rather than hand-rolling escape rules.
func writeCanonicalString(b *strings.Builder, s string) {
	enc, _ := json.Marshal(s)
	b.Write(enc)
}

// canonicalNumber formats a float in shortest round-trippable decimal:
// integers carry no decimal point ("1000"), fractionals carry no trailing zeros
// ("1500.5"). strconv 'g' with precision -1 gives the shortest representation
// that round-trips to the same float64.
func canonicalNumber(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}

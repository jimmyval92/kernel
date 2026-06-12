package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalFingerprint_StableAcrossKeyOrder(t *testing.T) {
	// Same material params, different literal key order → identical fingerprint.
	a := map[string]any{"amount": 1000.0, "currency": "GBP", "counterparty": "acme-bank"}
	b := map[string]any{"counterparty": "acme-bank", "currency": "GBP", "amount": 1000.0}

	ha, ca, err := CanonicalFingerprint(a)
	if err != nil {
		t.Fatalf("a: %v", err)
	}
	hb, cb, err := CanonicalFingerprint(b)
	if err != nil {
		t.Fatalf("b: %v", err)
	}
	if ha != hb {
		t.Fatalf("fingerprints differ across key order: %x vs %x", ha, hb)
	}
	if string(ca) != string(cb) {
		t.Fatalf("canonical bytes differ: %q vs %q", ca, cb)
	}
	// Keys must be sorted in the canonical form.
	want := `{"amount":1000,"counterparty":"acme-bank","currency":"GBP"}`
	if string(ca) != want {
		t.Fatalf("canonical form = %q, want %q", ca, want)
	}
}

func TestCanonicalFingerprint_DetectsParamDrift(t *testing.T) {
	approved := map[string]any{"amount": 1000.0, "currency": "GBP", "counterparty": "acme-bank"}
	executed := map[string]any{"amount": 1500.0, "currency": "GBP", "counterparty": "acme-bank"}

	ha, _, _ := CanonicalFingerprint(approved)
	he, _, _ := CanonicalFingerprint(executed)
	if ha == he {
		t.Fatal("param_drift not detected: 1000 vs 1500 produced equal fingerprints")
	}
}

func TestCanonicalFingerprint_DetectsTargetDrift(t *testing.T) {
	approved := map[string]any{"amount": 1000.0, "counterparty": "bank-A"}
	executed := map[string]any{"amount": 1000.0, "counterparty": "bank-B"}

	ha, _, _ := CanonicalFingerprint(approved)
	he, _, _ := CanonicalFingerprint(executed)
	if ha == he {
		t.Fatal("target_drift not detected: bank-A vs bank-B produced equal fingerprints")
	}
}

func TestCanonicalNumberFormatting(t *testing.T) {
	cases := []struct {
		in   map[string]any
		want string
	}{
		{map[string]any{"n": 1000.0}, `{"n":1000}`},   // integer-valued float, no trailing .0
		{map[string]any{"n": 1500.5}, `{"n":1500.5}`}, // fractional preserved
		{map[string]any{"n": 0.0}, `{"n":0}`},         // zero
		{map[string]any{"n": int(42)}, `{"n":42}`},    // native int
		{map[string]any{"n": int64(42)}, `{"n":42}`},  // native int64
	}
	for _, c := range cases {
		_, canon, err := CanonicalFingerprint(c.in)
		if err != nil {
			t.Fatalf("%v: %v", c.in, err)
		}
		if string(canon) != c.want {
			t.Errorf("canonical(%v) = %q, want %q", c.in, canon, c.want)
		}
	}
}

func TestCanonicalFingerprint_JSONNumberMatchesFloat64(t *testing.T) {
	// Params decoded with json.Decoder.UseNumber() carry json.Number; params
	// decoded normally carry float64. Both must fingerprint identically so the
	// ALLOW path and the egress path agree regardless of decode style.
	viaFloat := map[string]any{"amount": 1000.0}

	var viaNumber map[string]any
	dec := json.NewDecoder(strings.NewReader(`{"amount":1000}`))
	dec.UseNumber()
	if err := dec.Decode(&viaNumber); err != nil {
		t.Fatal(err)
	}

	hf, _, _ := CanonicalFingerprint(viaFloat)
	hn, _, _ := CanonicalFingerprint(viaNumber)
	if hf != hn {
		t.Fatalf("json.Number and float64 fingerprints diverge: %x vs %x", hf, hn)
	}
}

func TestCanonicalFingerprint_NullAndNestedAndBool(t *testing.T) {
	in := map[string]any{
		"purpose": nil,
		"scope":   []any{"read", "write"},
		"flag":    true,
		"nested":  map[string]any{"b": 2.0, "a": 1.0},
	}
	_, canon, err := CanonicalFingerprint(in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"flag":true,"nested":{"a":1,"b":2},"purpose":null,"scope":["read","write"]}`
	if string(canon) != want {
		t.Fatalf("canonical = %q, want %q", canon, want)
	}
}

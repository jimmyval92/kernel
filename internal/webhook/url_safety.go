package webhook

// Sprint 03 §4 — SSRF guard for customer-supplied webhook URLs.
//
// Two-pass defense:
//
//  1. Create / Patch time. The HTTP handler calls Validator.Validate on the
//     customer's URL. Parse → require http(s) → resolve the hostname →
//     reject if ANY resolved A/AAAA is in the blocked address space. Returns
//     400 to the customer immediately so a misconfigured URL never lands in
//     the table.
//
//  2. Send time. Right before the worker POSTs, it re-resolves the host and
//     re-checks. This catches DNS rebinding: a customer registers
//     https://innocent-public-host.example (resolves to a clean public IP),
//     then 30s later flips the A record at innocent-public-host.example to
//     169.254.169.254 (AWS metadata) so the worker fetches it. Without the
//     send-time re-check, pass-1 alone is bypassable. Pass-2 stamps the
//     delivery `failed_permanently_at` with `"resolved to private address"`
//     and never sends.
//
// The blocked address space:
//
//   IPv4: 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
//         172.16.0.0/12, 192.168.0.0/16
//   IPv6: ::1/128 (loopback), fc00::/7 (unique local), fe80::/10 (link local)
//
// We deliberately do NOT block ALL private/CGNAT space (e.g. 100.64.0.0/10),
// because some customers route legitimate webhook receivers through Tailscale
// or similar, and Kernel's worker reaches them via a peering path that's
// fine for them but indistinguishable from cloud metadata abuse from the
// outside. The blocklist above covers the cloud-metadata + on-host loopback
// attack class — the things SSRF actually exploits — without breaking
// peered-network deliveries. If we add more blocks later, the test file is
// the contract.
//
// THREAT MODEL FOR THE VALIDATOR INTERFACE — read before adding a new
// implementation:
//
//   The Validator interface exists so integration tests can target
//   httptest.NewServer (which is always 127.0.0.1:<random>). We do NOT use
//   an env-var escape hatch — "production never sets it" is a runbook
//   promise, not a code guarantee. Wrong Cloud Run config, wrong Helm
//   chart, sidecar attacker, etc., would all bypass the guard silently.
//
//   Instead: production wires DefaultValidator (strict). Tests pass
//   LoopbackAllowingValidator into NewWorker() and into the
//   ProxyHandler.WebhookURLValidator field. The relaxed validator is
//   NEVER reached from a production code path — it's not in the production
//   binary's call graph unless test code explicitly references it.
//
//   Adding a new Validator implementation is a security review item.

import (
	"context"
	"errors"
	"net"
	"net/url"
	"time"
)

// ErrURLPrivateAddr is what handlers return on a 400, and what the worker
// stamps as the permanent-failure body. Stable string so tests can assert.
var ErrURLPrivateAddr = errors.New("webhook url resolves to a private/internal address")

// ErrURLBadScheme is returned for non-http(s) URLs. Distinct from
// ErrURLPrivateAddr so the 400 message can be specific.
var ErrURLBadScheme = errors.New("webhook url must be http or https")

// ErrURLMissingHost is returned for malformed URLs that parse but have no
// host (e.g. `http:///foo`). Distinct from BadScheme so the customer's 400
// body explains the actual problem.
var ErrURLMissingHost = errors.New("webhook url has no host")

// URLValidator gates outbound webhook URLs at create / patch / send time.
// Production code paths MUST use DefaultValidator (or accept any validator
// via constructor injection but always pass DefaultValidator in production
// wiring). Tests inject LoopbackAllowingValidator to target httptest
// receivers; the loopback-allowing implementation is NEVER reached from a
// production code path because production wiring never passes it.
//
// The interface takes a context so the worker's send-time pass can honor
// shutdown signals without leaking DNS lookups.
type URLValidator interface {
	Validate(ctx context.Context, rawURL string) error
}

// DefaultValidator is the production validator: blocks ALL the address
// ranges in the doc block at the top of this file. This is the value
// production wiring passes (or nil, which defaults to this).
var DefaultValidator URLValidator = strictValidator{}

// LoopbackAllowingValidator is the TEST-ONLY validator. Allows 127.0.0.0/8
// and ::1/128 so integration tests can target httptest.NewServer (which is
// always loopback). Cloud-metadata / link-local / RFC1918 stay blocked —
// because httptest never lands there, and the assert "the SSRF guard is
// still doing its job" must hold even in tests.
//
// This package-level var exists ONLY for tests to reference. Search
// `grep -r LoopbackAllowingValidator` for every test injection point.
// Adding a new use site outside test files is a security review item.
var LoopbackAllowingValidator URLValidator = loopbackAllowingValidator{}

type strictValidator struct{}

func (strictValidator) Validate(ctx context.Context, rawURL string) error {
	return validateURL(ctx, net.DefaultResolver, rawURL, false /*allowLoopback*/)
}

type loopbackAllowingValidator struct{}

func (loopbackAllowingValidator) Validate(ctx context.Context, rawURL string) error {
	return validateURL(ctx, net.DefaultResolver, rawURL, true /*allowLoopback*/)
}

// validateURL is the testable core. allowLoopback is a constructor-time
// configuration of the chosen Validator implementation, NOT a runtime
// switch — production validators always pass false; tests use the
// LoopbackAllowingValidator that hard-codes true. This keeps the relaxed
// code path out of the production call graph.
func validateURL(ctx context.Context, resolver *net.Resolver, rawURL string, allowLoopback bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ErrURLBadScheme
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ErrURLBadScheme
	}
	host := u.Hostname()
	if host == "" {
		return ErrURLMissingHost
	}

	// Short DNS timeout so a slow-DNS attack on a customer-controlled
	// hostname can't soak the worker. 3s is well under the 5s connect cap.
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	// If the host literal IS an IP, LookupIPAddr returns just that — skip
	// the resolver round-trip but still run it through the blocklist.
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip, allowLoopback) {
			return ErrURLPrivateAddr
		}
		return nil
	}

	addrs, err := resolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		// A DNS-resolution failure at create time is a customer error
		// (typo'd hostname). At send time it's a transient/perm fail that
		// the worker classifies separately. Return a distinct error so the
		// caller can tell them apart.
		return &dnsLookupError{Host: host, Wrapped: err}
	}
	if len(addrs) == 0 {
		return &dnsLookupError{Host: host, Wrapped: errors.New("no addresses returned")}
	}
	for _, addr := range addrs {
		if isBlockedIP(addr.IP, allowLoopback) {
			return ErrURLPrivateAddr
		}
	}
	return nil
}

// dnsLookupError is returned when the resolver itself fails. Distinct from
// ErrURLPrivateAddr so handlers can return a more useful 400 message and
// the worker can decide whether to retry (lookup failures are transient).
type dnsLookupError struct {
	Host    string
	Wrapped error
}

func (e *dnsLookupError) Error() string {
	return "webhook url dns lookup failed for " + e.Host + ": " + e.Wrapped.Error()
}
func (e *dnsLookupError) Unwrap() error { return e.Wrapped }

// IsDNSLookupError reports whether err came from a failed DNS lookup (as
// opposed to a blocklist rejection). Lets the create-time handler return a
// distinct 400 message vs. the SSRF rejection message.
func IsDNSLookupError(err error) bool {
	var d *dnsLookupError
	return errors.As(err, &d)
}

// blockedV4Nets and blockedV6Nets are pre-parsed once at init so the per-
// delivery hot path doesn't re-parse CIDRs. The list mirrors the doc block
// at the top of the file; keep them in sync if either changes.
var (
	blockedV4Nets = mustParseCIDRs([]string{
		"0.0.0.0/8",      // current network / wildcard
		"10.0.0.0/8",     // RFC1918 private
		"127.0.0.0/8",    // loopback — allowLoopback=true skips this single bucket
		"169.254.0.0/16", // link-local (AWS metadata, GCP metadata, etc.)
		"172.16.0.0/12",  // RFC1918 private
		"192.168.0.0/16", // RFC1918 private
	})
	blockedV6Nets = mustParseCIDRs([]string{
		"::1/128",   // loopback — allowLoopback=true skips this single bucket
		"fc00::/7",  // unique local
		"fe80::/10", // link-local
	})
)

// isBlockedIP returns true when ip is in any blocked range, including the
// IPv4-mapped IPv6 forms (`::ffff:169.254.169.254` must be blocked too —
// some Go resolvers return mapped addresses for AAAA queries on dual-stack
// hosts). net.IP.To4 normalizes that for us.
//
// allowLoopback is a CONSTRUCTOR-TIME setting on the chosen Validator
// implementation. It is NOT read from an env-var, an HTTP header, or any
// other runtime side channel — the only way to reach allowLoopback=true is
// for caller code to pass LoopbackAllowingValidator, which production
// wiring never does.
func isBlockedIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true // can't classify → fail closed
	}
	if v4 := ip.To4(); v4 != nil {
		for _, n := range blockedV4Nets {
			if n.Contains(v4) {
				if allowLoopback && n.String() == "127.0.0.0/8" {
					return false
				}
				return true
			}
		}
		return false
	}
	for _, n := range blockedV6Nets {
		if n.Contains(ip) {
			if allowLoopback && n.String() == "::1/128" {
				return false
			}
			return true
		}
	}
	return false
}

func mustParseCIDRs(in []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(in))
	for _, c := range in {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("webhook: bad CIDR in blocklist: " + c)
		}
		out = append(out, n)
	}
	return out
}

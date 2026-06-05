package webhook

// Sprint 03 §4 — SSRF guard for customer-supplied webhook URLs.
//
// Two-pass defense:
//
//  1. Create / Patch time. The HTTP handler calls ValidateWebhookURL on the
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
// The blocked address space matches PSE's spec:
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

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"time"
)

// SSRFAllowLoopbackEnv is read at init time. Setting it to "1" relaxes the
// loopback (127.0.0.0/8, ::1/128) blocks so integration tests can target
// httptest.NewServer() — which by definition listens on 127.0.0.1:<random>.
// Production never sets this. The cloud-metadata / link-local / RFC1918
// blocks STAY active even with this flag, because httptest never lands at
// those addresses; only loopback is the test-versus-prod tension here.
const SSRFAllowLoopbackEnv = "KERNEL_WEBHOOK_SSRF_ALLOW_LOOPBACK_FOR_TESTS"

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

// ValidateWebhookURL is the create-time / patch-time check. Resolves the
// host once and rejects if any returned address is in the blocklist. The
// resolver is the package-default (net.DefaultResolver) so it honors the
// host's `/etc/resolv.conf` + system search domains, which is what the
// worker uses too — keeping pass-1 and pass-2 consistent.
func ValidateWebhookURL(rawURL string) error {
	return validateWebhookURLWith(context.Background(), net.DefaultResolver, rawURL)
}

// ValidateWebhookURLAtSendTime is the worker's pass-2 check. Same logic as
// ValidateWebhookURL but takes a context so the worker can time the lookup
// (and surfaces ctx cancellation cleanly on shutdown). Named differently
// from the handler entry point so a future audit can grep both call sites
// independently.
func ValidateWebhookURLAtSendTime(ctx context.Context, rawURL string) error {
	return validateWebhookURLWith(ctx, net.DefaultResolver, rawURL)
}

// validateWebhookURLWith is the testable core — tests pass a custom resolver
// to inject "this hostname resolves to 169.254.169.254" without monkey-
// patching the global DNS.
func validateWebhookURLWith(ctx context.Context, resolver *net.Resolver, rawURL string) error {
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
		if isBlockedIP(ip) {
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
		if isBlockedIP(addr.IP) {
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
		"0.0.0.0/8",       // current network / wildcard
		"10.0.0.0/8",      // RFC1918 private
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local (AWS metadata, GCP metadata, etc.)
		"172.16.0.0/12",   // RFC1918 private
		"192.168.0.0/16",  // RFC1918 private
	})
	blockedV6Nets = mustParseCIDRs([]string{
		"::1/128",  // loopback
		"fc00::/7", // unique local
		"fe80::/10", // link-local
	})
)

// isBlockedIP returns true when ip is in any blocked range, including the
// IPv4-mapped IPv6 forms (`::ffff:169.254.169.254` must be blocked too —
// some Go resolvers return mapped addresses for AAAA queries on dual-stack
// hosts). net.IP.To4 normalizes that for us.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true // can't classify → fail closed
	}
	allowLoopback := os.Getenv(SSRFAllowLoopbackEnv) == "1"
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


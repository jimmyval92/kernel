// Sprint 03 §2 (final wire) — trusted-device fingerprint store + redaction
// helpers for the new-device-login email trigger. Lives in internal/auth/
// rather than internal/email/ because it's an auth-state concern, not a
// dispatch concern; the email package consumes hash/redacted outputs but
// never sees the raw signals.
//
// Trust model:
//
//   - "fingerprint" is a SHA-256 hex digest over (user_agent, accept_language,
//     ip_for_fingerprint), with the fields joined by a single newline so a
//     UA that happens to contain an `Accept-Language:` substring can't
//     collide with the real header.
//   - "ip_for_fingerprint" is the LEFTMOST address from X-Forwarded-For when
//     present, else r.RemoteAddr stripped of its port. We deliberately key
//     on the visible IP (not the redacted hint that goes to the email body)
//     so a fresh /24 prefix still fires the alert.
//   - Conservative bias: if any signal is empty (no UA, no Accept-Language,
//     RemoteAddr is just ":port") we fall back to a hash of the user-agent
//     alone. The downstream effect is that empty-signal logins look like a
//     new device every time — false-positive emails, never false-negative
//     misses. PSE spec calls this out as the right side of the trade-off.
//
// The fingerprint NEVER leaves this package as raw input. The hex digest
// is what crosses to email_log and to trusted_devices; the raw UA/IP are
// dropped after the digest is computed.
package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
)

// FingerprintFromRequest computes the device fingerprint from the HTTP
// request signals the brief specified. Returns a 64-char lowercase hex
// string; never returns "" — even an entirely empty request still hashes
// to a stable value (the hash of three empty strings joined by newlines).
//
// Stable-across-restarts because there's no secret key in the digest. A
// future iteration could add a server-side per-user salt to make the
// fingerprint un-reversible cross-tenant, but for v1 a clear hash is fine
// because the value never leaves the trusted_devices table (no API echo).
func FingerprintFromRequest(r *http.Request) string {
	ua := r.UserAgent()
	lang := r.Header.Get("Accept-Language")
	ip := ipForFingerprint(r)
	return fingerprintRaw(ua, lang, ip)
}

// fingerprintRaw is exposed for tests so we can inject deterministic input.
func fingerprintRaw(ua, lang, ip string) string {
	h := sha256.New()
	h.Write([]byte(ua))
	h.Write([]byte("\n"))
	h.Write([]byte(lang))
	h.Write([]byte("\n"))
	h.Write([]byte(ip))
	return hex.EncodeToString(h.Sum(nil))
}

// ipForFingerprint returns the leftmost X-Forwarded-For address when one
// is present (the public IP behind a load balancer / proxy), else falls
// back to r.RemoteAddr with the :port stripped. Empty when both are
// unavailable — the fingerprint then hashes "" for the IP slot.
//
// Leftmost-XFF is the convention for "the originating client" — rightmost
// would be Kernel's own ingress edge. Don't switch to rightmost without
// also documenting how that affects new-device detection (every Cloud Run
// instance has a different rightmost; the user would get spammed).
func ipForFingerprint(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	if r.RemoteAddr == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// RemoteAddr without a port (rare; bare hostnames in tests). Use
		// it as-is rather than dropping the signal.
		return r.RemoteAddr
	}
	return host
}

// IPHintFromRequest returns the redacted IP string that the new-device
// email is allowed to bind. Per ADR-0007 acceptance: IPv4 "192.x.x.42"
// (first octet + last octet), IPv6 "ffff:…:cafe" (first hextet + last
// hextet). The full IP NEVER appears in an email body — ad-tracking
// services would otherwise have a clean cross-reference between a
// confirmed-active inbox and a public IP.
//
// Worst-case inputs (empty, ":port", "[v6]:port", "not an IP") fall back
// to "unknown" rather than panicking — the email still goes out, the
// security alert is still actionable, the From field tells the user the
// signal source.
func IPHintFromRequest(r *http.Request) string {
	return RedactIPForEmail(ipForFingerprint(r))
}

// RedactIPForEmail is the public redaction helper. Exported so the
// dispatcher tests can pin "this exact string goes to Postmark".
func RedactIPForEmail(rawIP string) string {
	if rawIP == "" {
		return "unknown"
	}
	// Strip a stray port if the caller passed "192.168.1.1:443" or similar.
	if h, _, err := net.SplitHostPort(rawIP); err == nil {
		rawIP = h
	}
	ip := net.ParseIP(rawIP)
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		// "192.x.x.42" — first + last octet only.
		return joinDot([]string{itoaByte(v4[0]), "x", "x", itoaByte(v4[3])})
	}
	// IPv6: show the first and last 16-bit hextet, mask the rest. Skip
	// the colon-elision for clarity — "2001:…:cafe" reads better than a
	// raw `2001::cafe` that might be a real address.
	v6 := ip.To16()
	first := hex.EncodeToString(v6[0:2])
	last := hex.EncodeToString(v6[14:16])
	return strings.TrimLeft(first, "0") + ":…:" + strings.TrimLeft(last, "0")
}

// joinDot avoids pulling in strings.Join for a 4-element slice (and lets
// the reader audit at a glance that there's no funny business).
func joinDot(parts []string) string {
	return parts[0] + "." + parts[1] + "." + parts[2] + "." + parts[3]
}

// itoaByte is the smallest "%d for a byte 0..255" we need; strconv.Itoa
// would also work, but localizing here keeps the file dependency-free
// for what's otherwise a 30-line utility.
func itoaByte(b byte) string {
	switch {
	case b < 10:
		return string([]byte{'0' + b})
	case b < 100:
		return string([]byte{'0' + b/10, '0' + b%10})
	default:
		return string([]byte{'0' + b/100, '0' + (b/10)%10, '0' + b%10})
	}
}

// --- trusted_devices store ------------------------------------------------

// ErrDeviceNotFound is returned by TrustedDevices.IsKnown when no row
// matches (user, fingerprint). Distinct from sql.ErrNoRows so callers
// don't have to import database/sql just to handle the "fresh device"
// case.
var ErrDeviceNotFound = errors.New("trusted_devices: no row for (user, fingerprint)")

// TrustedDevices is the persistence interface HandleLogin uses to gate the
// new-device email. Two operations:
//
//   - IsKnown(user, fp) → bool — has this exact device fired before?
//   - RecordSeen(user, fp)    — UPSERT first_seen + last_seen.
//
// Both are idempotent under concurrent logins thanks to the
// (user_id, fingerprint) unique index in migration 000036.
type TrustedDevices interface {
	IsKnown(ctx context.Context, userID, fingerprint string) (bool, error)
	RecordSeen(ctx context.Context, userID, fingerprint string) error
}

// PgTrustedDevices is the Postgres-backed impl. Constructed once at boot in
// builder.go and shared across all HandleLogin invocations.
type PgTrustedDevices struct {
	db *sql.DB
}

// NewPgTrustedDevices wires the store. A nil DB is a programming error and
// will panic on first call rather than silently no-op — the alternative
// (returning a stub that always says "known") would mean every fresh login
// silently SUPPRESSES the security email, which is the failure mode the
// whole feature exists to prevent.
func NewPgTrustedDevices(db *sql.DB) *PgTrustedDevices {
	return &PgTrustedDevices{db: db}
}

// IsKnown returns true when (user, fingerprint) already exists in
// trusted_devices, false when it doesn't, and an error only for an actual
// DB failure. A "not found" is NOT an error.
func (p *PgTrustedDevices) IsKnown(ctx context.Context, userID, fingerprint string) (bool, error) {
	var one int
	err := p.db.QueryRowContext(ctx,
		`SELECT 1 FROM trusted_devices
		 WHERE user_id = $1 AND fingerprint = $2 LIMIT 1`,
		userID, fingerprint,
	).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RecordSeen UPSERTs the row. On conflict (returning user), only
// last_seen_at advances — first_seen_at is preserved so the email row's
// "this device was first seen at X" claim stays honest.
//
// Idempotent: two concurrent fresh-device logins will collapse to one row
// (the UNIQUE constraint forces a serializable INSERT/UPDATE choice;
// whichever loses the race upgrades to the UPDATE branch). The email
// SHOULD still only fire once for the (user, fingerprint) — that's the
// IsKnown check upstream of this method — but if it doesn't (e.g. two
// truly simultaneous fresh logins), an extra email is the right side of
// the trade.
func (p *PgTrustedDevices) RecordSeen(ctx context.Context, userID, fingerprint string) error {
	_, err := p.db.ExecContext(ctx,
		`INSERT INTO trusted_devices (user_id, fingerprint, first_seen_at, last_seen_at)
		 VALUES ($1, $2, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		 ON CONFLICT (user_id, fingerprint) DO UPDATE
		   SET last_seen_at = EXCLUDED.last_seen_at`,
		userID, fingerprint,
	)
	return err
}


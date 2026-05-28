package slack

// Slack signing-secret HMAC verification. W1.9-E Callback-3/4 in QA's
// test plan. Reference: https://api.slack.com/authentication/verifying-requests-from-slack
//
// The scheme (v0):
//   X-Slack-Request-Timestamp: <unix>
//   X-Slack-Signature:         v0=<hex sha256 hmac>
//
// Base string: "v0:" + timestamp + ":" + raw request body
// Signature:   "v0=" + hex(hmac_sha256(signing_secret, base_string))
//
// Replay defense: reject any request whose timestamp is more than
// ReplayWindow stale. Slack recommends 5 minutes; we use it as a constant
// so QA's Callback-4 test has a single knob.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ReplayWindow caps how stale a request timestamp can be. Slack's official
// recommendation; mirrors what the platform's own libraries enforce.
const ReplayWindow = 5 * time.Minute

// Errors. Distinct so the handler can return precise statuses + the audit
// row can tag the reason.
var (
	ErrSignatureMissing   = errors.New("missing X-Slack-Signature or X-Slack-Request-Timestamp header")
	ErrSignatureMalformed = errors.New("signature header is not v0=<hex>")
	ErrSignatureMismatch  = errors.New("slack signature verification failed")
	ErrSignatureExpired   = errors.New("slack request timestamp outside replay window")
)

// VerifySignature returns nil if the request is authentic + fresh. Both
// failure modes (mismatch, expired) are surfaced as distinct errors so the
// caller's audit row can tag the precise reason via errors.Is.
//
// signingSecret is loaded from KERNEL_SLACK_SIGNING_SECRET at boot. Empty
// secret → always fail (can't sign nothing).
//
// `now` parameter is injectable for tests; production callers pass time.Now.
func VerifySignature(signingSecret string, timestamp string, signature string, body []byte, now time.Time) error {
	if signingSecret == "" {
		return fmt.Errorf("%w: signing secret unset", ErrSignatureMismatch)
	}
	if timestamp == "" || signature == "" {
		return ErrSignatureMissing
	}

	// Timestamp must parse as unix seconds AND be within the replay window.
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: timestamp parse: %v", ErrSignatureMalformed, err)
	}
	delta := now.Sub(time.Unix(ts, 0))
	if delta < 0 {
		delta = -delta
	}
	if delta > ReplayWindow {
		return fmt.Errorf("%w: %s old", ErrSignatureExpired, delta)
	}

	// Signature header must be v0=<hex>.
	if !strings.HasPrefix(signature, "v0=") {
		return ErrSignatureMalformed
	}
	expectedHex := strings.TrimPrefix(signature, "v0=")
	expected, err := hex.DecodeString(expectedHex)
	if err != nil {
		return fmt.Errorf("%w: hex decode: %v", ErrSignatureMalformed, err)
	}

	// Compute HMAC-SHA256 over the canonical base string.
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	got := mac.Sum(nil)

	// Constant-time compare. hmac.Equal is the standard library helper
	// (resists timing-based key extraction).
	if !hmac.Equal(got, expected) {
		return ErrSignatureMismatch
	}
	return nil
}

// ComputeSignature returns the v0=<hex> string for the given inputs. Used
// by test fixtures + by a future "echo to channel" path that needs to send
// a Slack-signed request back. Never called in the verify path.
func ComputeSignature(signingSecret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

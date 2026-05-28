package slack

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

const testSecret = "secret-from-slack-app-config"

func validTimestamp(now time.Time) string {
	return strconv.FormatInt(now.Unix(), 10)
}

func TestVerifySignature_HappyPath(t *testing.T) {
	now := time.Unix(1717000000, 0)
	body := []byte(`payload=%7B%22type%22%3A%22block_actions%22%7D`)
	ts := validTimestamp(now)
	sig := ComputeSignature(testSecret, ts, body)
	if err := VerifySignature(testSecret, ts, sig, body, now); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// Callback-3 in QA's W1.9 plan: signature computed with a DIFFERENT secret
// (simulating an attacker who doesn't know our signing secret) must reject.
func TestVerifySignature_WrongSecretRejected(t *testing.T) {
	now := time.Unix(1717000000, 0)
	body := []byte(`payload=evil`)
	ts := validTimestamp(now)
	// Attacker signs with their own secret.
	attackerSig := ComputeSignature("attacker-secret", ts, body)
	err := VerifySignature(testSecret, ts, attackerSig, body, now)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("want ErrSignatureMismatch, got %v", err)
	}
}

// Callback-4: replay defense. A captured-and-replayed payload more than
// ReplayWindow stale must reject even with a valid signature.
func TestVerifySignature_TimestampOutsideReplayWindow(t *testing.T) {
	captured := time.Unix(1717000000, 0)
	body := []byte(`payload=captured`)
	ts := validTimestamp(captured)
	sig := ComputeSignature(testSecret, ts, body)

	// Now is 10 minutes later — twice the replay window.
	now := captured.Add(10 * time.Minute)
	err := VerifySignature(testSecret, ts, sig, body, now)
	if !errors.Is(err, ErrSignatureExpired) {
		t.Fatalf("want ErrSignatureExpired, got %v", err)
	}
}

// Future-timestamped requests (clock skew or malicious) must also reject.
func TestVerifySignature_FutureTimestampRejected(t *testing.T) {
	future := time.Unix(1717000000, 0)
	body := []byte(`payload=x`)
	ts := validTimestamp(future)
	sig := ComputeSignature(testSecret, ts, body)

	// Now is BEFORE the request's timestamp by 10 min.
	now := future.Add(-10 * time.Minute)
	err := VerifySignature(testSecret, ts, sig, body, now)
	if !errors.Is(err, ErrSignatureExpired) {
		t.Fatalf("future-timestamped request should reject, got %v", err)
	}
}

func TestVerifySignature_MissingHeadersRejected(t *testing.T) {
	now := time.Unix(1717000000, 0)
	if err := VerifySignature(testSecret, "", "v0=abc", []byte("x"), now); !errors.Is(err, ErrSignatureMissing) {
		t.Fatalf("want ErrSignatureMissing for empty ts, got %v", err)
	}
	if err := VerifySignature(testSecret, validTimestamp(now), "", []byte("x"), now); !errors.Is(err, ErrSignatureMissing) {
		t.Fatalf("want ErrSignatureMissing for empty sig, got %v", err)
	}
}

func TestVerifySignature_MalformedSignatureRejected(t *testing.T) {
	now := time.Unix(1717000000, 0)
	cases := []string{
		"v1=abc",     // wrong version prefix
		"abc",        // no prefix
		"v0=not-hex", // bad hex
	}
	for _, sig := range cases {
		err := VerifySignature(testSecret, validTimestamp(now), sig, []byte("x"), now)
		if !errors.Is(err, ErrSignatureMalformed) {
			t.Fatalf("signature %q: want ErrSignatureMalformed, got %v", sig, err)
		}
	}
}

func TestVerifySignature_EmptySecretRejected(t *testing.T) {
	now := time.Unix(1717000000, 0)
	body := []byte("x")
	ts := validTimestamp(now)
	sig := ComputeSignature("any", ts, body)
	err := VerifySignature("", ts, sig, body, now)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("empty signing secret should reject, got %v", err)
	}
}

// Body tampering: same signature, mutated body, must fail.
func TestVerifySignature_BodyTamperingDetected(t *testing.T) {
	now := time.Unix(1717000000, 0)
	original := []byte(`payload=%7B%22action%22%3A%22reject%22%7D`)
	mutated := []byte(`payload=%7B%22action%22%3A%22approve%22%7D`)
	ts := validTimestamp(now)
	sig := ComputeSignature(testSecret, ts, original)
	err := VerifySignature(testSecret, ts, sig, mutated, now)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("body tampering must reject, got %v", err)
	}
}

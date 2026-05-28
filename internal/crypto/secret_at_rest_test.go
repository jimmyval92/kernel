package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// randKeyHex produces a fresh 32-byte key as a 64-char hex string.
func randKeyHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestSecretEncrypter_RoundTrip(t *testing.T) {
	enc, err := NewSecretEncrypter(randKeyHex(t))
	if err != nil {
		t.Fatalf("construct: %v", err)
	}
	plaintext := []byte("xoxb-1234567890-abcdefghijklmnopqrstuvwx") // realistic Slack bot-token shape
	ct, nonce, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Equal(ct, plaintext) {
		t.Fatal("ciphertext equals plaintext (encryption is a no-op)")
	}
	if len(nonce) != 12 {
		t.Fatalf("nonce length: want 12, got %d", len(nonce))
	}
	got, err := enc.Decrypt(ct, nonce)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypt mismatch: want %q, got %q", plaintext, got)
	}
}

// OAuth-7 in the W1.9 test plan: ensure rotating the key makes old ciphertext
// undecryptable. If this passes silently when the key changes, rotation is
// invisible and OAuth-7's assertion would be false.
func TestSecretEncrypter_RotatedKeyFailsDecrypt(t *testing.T) {
	enc1, _ := NewSecretEncrypter(randKeyHex(t))
	enc2, _ := NewSecretEncrypter(randKeyHex(t))
	ct, nonce, err := enc1.Encrypt([]byte("xoxb-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc2.Decrypt(ct, nonce); err == nil {
		t.Fatal("decrypt with rotated key returned nil error; key rotation would be undetectable")
	}
}

func TestSecretEncrypter_TamperedCiphertextFails(t *testing.T) {
	enc, _ := NewSecretEncrypter(randKeyHex(t))
	ct, nonce, _ := enc.Encrypt([]byte("xoxb-secret"))
	// Flip one bit. AEAD auth tag must catch this.
	ct[0] ^= 0x01
	if _, err := enc.Decrypt(ct, nonce); err == nil {
		t.Fatal("decrypt of tampered ciphertext returned nil error; GCM auth tag check is broken")
	}
}

// Two consecutive encrypts of the same plaintext under the same key must
// produce different ciphertexts (otherwise the same nonce was reused, which
// catastrophically breaks AES-GCM).
func TestSecretEncrypter_NonceUniqueness(t *testing.T) {
	enc, _ := NewSecretEncrypter(randKeyHex(t))
	pt := []byte("xoxb-secret")
	ct1, n1, _ := enc.Encrypt(pt)
	ct2, n2, _ := enc.Encrypt(pt)
	if bytes.Equal(n1, n2) {
		t.Fatal("two consecutive encrypts produced identical nonces; AES-GCM nonce reuse breaks security")
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("two consecutive encrypts produced identical ciphertexts; non-deterministic encryption is required")
	}
}

func TestSecretEncrypter_ShortKeyRejected(t *testing.T) {
	// 16-byte key (AES-128) — we require AES-256 (32 bytes).
	short := hex.EncodeToString(make([]byte, 16))
	_, err := NewSecretEncrypter(short)
	if err == nil {
		t.Fatal("expected error for non-32-byte key")
	}
	if !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("error message should name the required length, got: %v", err)
	}
}

func TestSecretEncrypter_BadHexRejected(t *testing.T) {
	_, err := NewSecretEncrypter("not-hex-at-all")
	if err == nil {
		t.Fatal("expected hex decode error")
	}
}

func TestSecretEncrypter_EmptyKeyReturnsSentinel(t *testing.T) {
	_, err := NewSecretEncrypter("")
	if !errors.Is(err, ErrIntegrationsKeyUnset) {
		t.Fatalf("expected ErrIntegrationsKeyUnset, got %v", err)
	}
}

func TestSecretEncrypter_WrongNonceLengthRejected(t *testing.T) {
	enc, _ := NewSecretEncrypter(randKeyHex(t))
	ct, _, _ := enc.Encrypt([]byte("plaintext"))
	// Try to decrypt with a 16-byte nonce instead of 12.
	bad := make([]byte, 16)
	if _, err := enc.Decrypt(ct, bad); err == nil {
		t.Fatal("expected error for wrong nonce length")
	}
}

func TestLoadIntegrationsKeyFromEnv_Unset(t *testing.T) {
	t.Setenv(IntegrationsKeyEnvVar, "")
	_, err := LoadIntegrationsKeyFromEnv()
	if !errors.Is(err, ErrIntegrationsKeyUnset) {
		t.Fatalf("expected ErrIntegrationsKeyUnset, got %v", err)
	}
}

func TestLoadIntegrationsKeyFromEnv_Valid(t *testing.T) {
	t.Setenv(IntegrationsKeyEnvVar, randKeyHex(t))
	enc, err := LoadIntegrationsKeyFromEnv()
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if enc == nil {
		t.Fatal("expected non-nil encrypter")
	}
}

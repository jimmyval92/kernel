package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

// SecretAtRest encrypts small server-held secrets (OAuth bot tokens, future
// webhook secrets, etc.) with a symmetric server key. Distinct from the
// `Encrypt`/`Decrypt` envelope pair in this package, which uses customer RSA
// keys to envelope-encrypt response payloads the customer alone can decrypt.
// This helper is the opposite shape: only the server can decrypt, because
// only the server has the bot token's wire use later.
//
// Key material is AES-256-GCM. Key is loaded from KERNEL_INTEGRATIONS_KEY,
// a 64-char hex string (32 bytes). Each Encrypt produces a fresh random 12-
// byte nonce; ciphertext and nonce are persisted together in JSONB and fed
// back to Decrypt at use time.
//
// Boot discipline (W1.9-B Boot-1 in QA's test plan): callers should consult
// `LoadIntegrationsKeyFromEnv` at boot and refuse to start if the key is
// missing AND any integration rows exist in the DB. See `MustLoadFromEnv`
// for the fail-closed wrapper main.go uses.

// IntegrationsKeyEnvVar is the env var name. Surfaced as a constant so logs
// and error messages stay grep-able and don't drift.
const IntegrationsKeyEnvVar = "KERNEL_INTEGRATIONS_KEY"

// ErrIntegrationsKeyUnset signals the env var is not set. Callers may choose
// to fail-closed (boot abort) or fail-soft (return a typed error at the
// OAuth-start endpoint), depending on whether any integration row already
// exists. See Boot-1 vs Boot-2 in the W1.9 test plan.
var ErrIntegrationsKeyUnset = errors.New(IntegrationsKeyEnvVar + " is not set")

// SecretEncrypter wraps an AES-256-GCM AEAD construction.
type SecretEncrypter struct {
	aead cipher.AEAD
}

// NewSecretEncrypter constructs an encrypter from a 64-char hex key (32 bytes
// after decode). Returns an error for any non-AES-256 key length so a typo
// fails at construction, not at first use.
func NewSecretEncrypter(keyHex string) (*SecretEncrypter, error) {
	if keyHex == "" {
		return nil, ErrIntegrationsKeyUnset
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("%s: hex decode: %w", IntegrationsKeyEnvVar, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s: must be 32 bytes (64 hex chars), got %d bytes", IntegrationsKeyEnvVar, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return &SecretEncrypter{aead: gcm}, nil
}

// LoadIntegrationsKeyFromEnv reads the env var. Returns ErrIntegrationsKeyUnset
// if empty so callers can branch on whether to fail-closed at boot.
func LoadIntegrationsKeyFromEnv() (*SecretEncrypter, error) {
	keyHex := os.Getenv(IntegrationsKeyEnvVar)
	if keyHex == "" {
		return nil, ErrIntegrationsKeyUnset
	}
	return NewSecretEncrypter(keyHex)
}

// Encrypt seals plaintext and returns (ciphertext, nonce). Nonce is fresh
// random per call — never reuse with the same key. The two outputs are
// persisted side-by-side; Decrypt needs both.
func (e *SecretEncrypter) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	nonce = make([]byte, e.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = e.aead.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

// Decrypt reverses Encrypt. Returns an error if the ciphertext is tampered,
// the nonce is wrong, or the key has been rotated since encrypt time. Errors
// MUST NOT leak the key or expose timing differences — `cipher.AEAD.Open`
// is constant-time on the auth-tag check, so just propagate the error.
func (e *SecretEncrypter) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	if len(nonce) != e.aead.NonceSize() {
		return nil, fmt.Errorf("nonce length mismatch: want %d, got %d", e.aead.NonceSize(), len(nonce))
	}
	pt, err := e.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return pt, nil
}

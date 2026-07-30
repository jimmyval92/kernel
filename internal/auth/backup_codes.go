package auth

// Backup codes — Sprint 03 §3 / ADR-0008.
//
// Generated at TOTP enrollment time, displayed exactly ONCE to the user, and
// stored as bcrypt hashes (single-use; consumed_at flipped on use). PSE 2026-
// 06-04 + ADR-0008 specify 10 codes × 12 chars alphanumeric (no
// vowel-confusable removal — modern fonts are clear and the entropy budget
// matters more than human readability for a code shown once).
//
// 10 codes × 12 chars at 36 possible chars = ~62 bits per code = ~620 bits
// total. Enough to survive a brute-force attack over the lifetime of the
// codes (each is single-use; after 10 it's done anyway).

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/bcrypt"
)

// BackupCodeCount + BackupCodeLength are exposed so tests and the
// regenerate endpoint can reference the spec values without hard-coding.
const (
	BackupCodeCount  = 10
	BackupCodeLength = 12
)

// codeAlphabet is the alphanumeric character set codes are drawn from. No
// confusable removal (0/O, 1/l/I) per ADR-0008 — codes are user-typed once
// from a paper printout or password manager, not read aloud.
const codeAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// GenerateBackupCodes mints 10 fresh 12-char alphanumeric codes. The
// plaintext set is returned for the API response (displayed once); use
// HashBackupCode to derive the storage form. Caller must persist hashes
// only.
func GenerateBackupCodes() ([]string, error) {
	out := make([]string, 0, BackupCodeCount)
	buf := make([]byte, BackupCodeLength)
	for i := 0; i < BackupCodeCount; i++ {
		// Pull BackupCodeLength bytes of entropy per code; map each byte
		// modulo the alphabet length. The bias from non-power-of-two
		// alphabet sizes (36 mod 256 != 0) is negligible at this entropy
		// budget — ~3 bits per char loss is acceptable; the codes are
		// single-use and shown once.
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		code := make([]byte, BackupCodeLength)
		for j := range code {
			code[j] = codeAlphabet[int(buf[j])%len(codeAlphabet)]
		}
		out = append(out, string(code))
	}
	return out, nil
}

// HashBackupCode bcrypt-hashes a single plaintext code for storage. We use
// bcrypt (not the SHA-256 we picked for verification/reset tokens) because:
//   - Codes are user-typed values with much LOWER effective entropy (a typo
//     or muscle-memory pattern is plausible). Bcrypt's slow-by-design
//     property defends if the DB hash table leaks.
//   - Codes are checked at most once per code — bcrypt's ~50ms latency is
//     fine for a once-per-emergency operation. The reset-token path was
//     hashed in SHA-256 because that hashes on EVERY forgot-password call
//     (rate-limit lookup) and bcrypt at that rate would matter.
func HashBackupCode(code string) ([]byte, error) {
	if code == "" {
		return nil, errors.New("auth/backup_codes: empty code")
	}
	return bcrypt.GenerateFromPassword([]byte(code), bcrypt.DefaultCost)
}

// CompareBackupCode is constant-time bcrypt comparison. Returns nil on
// match, error otherwise. Callers test with `err == nil`.
func CompareBackupCode(hash []byte, code string) error {
	return bcrypt.CompareHashAndPassword(hash, []byte(code))
}

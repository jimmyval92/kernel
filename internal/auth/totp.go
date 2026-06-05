package auth

// TOTP (RFC 6238) wrappers — Sprint 03 §3 / ADR-0008.
//
// Three responsibilities:
//   1. GenerateSecret — mint a fresh shared secret + the otpauth:// URI an
//      authenticator app scans. Issuer="Kernel"; AccountName=user email.
//   2. VerifyCode — accept a 6-digit code against the secret, with a ±30s
//      tolerance window (ADR-0008 acceptance + spec §3). The window covers
//      both client clock skew AND the moment-of-roll-over case where the user
//      types a code that ticks over while in flight.
//   3. Encrypt/Decrypt the secret at rest using the SAME crypto.SecretEncrypter
//      (AES-256-GCM) that already protects Slack OAuth tokens. The plaintext
//      secret NEVER persists to DB or logs — it leaves this package twice and
//      only twice: once at enrollment (returned in the API response so the FE
//      can render the QR), and once at verify time inside VerifyCode.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"

	"github.com/onkernel/kernel/internal/crypto"
)

const totpIssuer = "Kernel"

// TOTPSecret bundles the raw secret + the otpauth:// URI in a single value
// returned from GenerateSecret. We don't expose the raw `*otp.Key` to callers
// so a future library swap is contained inside this package.
type TOTPSecret struct {
	// Plaintext is the Base32 shared secret (RFC 4226 §5.4 — what
	// authenticator apps expect). NEVER persist to DB; encrypt via
	// EncryptSecret before storing on users.totp_secret_encrypted.
	Plaintext string
	// ProvisioningURI is the canonical `otpauth://totp/Issuer:Account?...` URI
	// the authenticator scans. The FE renders this as a QR code if it
	// chooses; we also produce QRDataURI below for server-rendered fallback.
	ProvisioningURI string
}

// GenerateSecret mints a fresh secret for the given user email. Per ADR-0008
// the issuer is locked to "Kernel" so the entry in the user's authenticator
// app always reads "Kernel: alice@acme.com" — recognisable, unambiguous.
func GenerateSecret(userEmail string) (TOTPSecret, error) {
	if userEmail == "" {
		return TOTPSecret{}, errors.New("auth/totp: user email required")
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: userEmail,
		// Defaults are RFC 6238 standard: 30-second period, 6 digits, SHA-1.
		// Don't customise — every authenticator app supports these and a
		// non-default would silently break enrollment for some apps.
	})
	if err != nil {
		return TOTPSecret{}, fmt.Errorf("auth/totp: generate key: %w", err)
	}
	return TOTPSecret{
		Plaintext:       key.Secret(),
		ProvisioningURI: key.URL(),
	}, nil
}

// VerifyCode validates a 6-digit TOTP code against the plaintext secret.
// `totp.Validate` walks ±1 period (default 30s) by default — that's the
// ADR-0008-specified ±30s tolerance, so we accept the library default.
func VerifyCode(plaintextSecret, code string) bool {
	if plaintextSecret == "" || code == "" {
		return false
	}
	return totp.Validate(code, plaintextSecret)
}

// EncryptSecret seals the plaintext TOTP secret for at-rest storage using the
// shared AES-256-GCM key (KERNEL_INTEGRATIONS_KEY). The output is a single
// byte slice = nonce || ciphertext, so it persists into a single BYTEA column
// (users.totp_secret_encrypted) and DecryptSecret undoes it without needing a
// second column. The nonce size (12 bytes) is fixed by AES-GCM so the split
// at read time is unambiguous.
func EncryptSecret(enc *crypto.SecretEncrypter, plaintext string) ([]byte, error) {
	if enc == nil {
		return nil, errors.New("auth/totp: encrypter unavailable (KERNEL_INTEGRATIONS_KEY likely unset)")
	}
	ct, nonce, err := enc.Encrypt([]byte(plaintext))
	if err != nil {
		return nil, fmt.Errorf("auth/totp: encrypt: %w", err)
	}
	// nonce || ciphertext — fixed nonce length lets DecryptSecret split.
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptSecret reverses EncryptSecret. The first 12 bytes are the nonce, the
// remainder the ciphertext. Returns an error (not an empty string) on tamper
// or key rotation so callers reject the login rather than treat a corrupt
// secret as "no TOTP enabled."
func DecryptSecret(enc *crypto.SecretEncrypter, blob []byte) (string, error) {
	if enc == nil {
		return "", errors.New("auth/totp: encrypter unavailable")
	}
	const nonceSize = 12
	if len(blob) <= nonceSize {
		return "", errors.New("auth/totp: ciphertext too short")
	}
	nonce, ct := blob[:nonceSize], blob[nonceSize:]
	pt, err := enc.Decrypt(ct, nonce)
	if err != nil {
		return "", fmt.Errorf("auth/totp: decrypt: %w", err)
	}
	// Defensive: never accidentally trim a NUL or whitespace — the secret is
	// pure Base32 from the library and `bytes.TrimSpace` would silently mask
	// a real corruption.
	if !isBase32Like(pt) {
		return "", errors.New("auth/totp: decrypted secret has unexpected shape")
	}
	return string(pt), nil
}

// QRDataURI renders the otpauth URI as a base64-encoded PNG data URI. The
// dashboard drops it into `<img src="...">` and the user scans. We use PNG
// (not pure SVG) because the QR libraries that emit SVG add ~1500 LOC of
// rendering primitives; PNG via skip2/go-qrcode is one battle-tested call.
// The FE response field is `qr_png_data_uri` — PSE renamed it from the
// spec's draft `qr_svg` on 2026-06-04 so the field name matches what we
// actually return.
func QRDataURI(provisioningURI string) (string, error) {
	png, err := qrcode.Encode(provisioningURI, qrcode.Medium, 256)
	if err != nil {
		return "", fmt.Errorf("auth/totp: render QR: %w", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

// isBase32Like is a cheap shape check — every char in the decrypted secret
// must be a valid Base32 alphabet character (RFC 4648). Cheap defense against
// "key rotated, decrypt returned junk that happened to authenticate" — AES-GCM
// already prevents that, but a belt-and-suspenders check is essentially free
// and makes a misconfiguration loud rather than silent.
func isBase32Like(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="
	for _, c := range b {
		if !bytes.ContainsRune([]byte(alphabet), rune(c)) {
			return false
		}
	}
	return true
}

// GenerateCodeForTest computes a valid 6-digit TOTP code for the supplied
// secret + instant. Exposed for integration tests so they can construct a
// valid code without re-implementing RFC 6238. NEVER call from production
// code paths — VerifyCode is the only legitimate code-handling entry point.
func GenerateCodeForTest(secret string, when interface{ UTC() time.Time }) (string, error) {
	return totp.GenerateCode(secret, when.UTC())
}

// Ensure pquerna/otp is fully linked — avoids "imported and not used" if a
// future refactor leaves only constants behind.
var _ = otp.AlgorithmSHA1

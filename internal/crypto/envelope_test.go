package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func generateTestKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	priv, pub, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return priv, pub
}

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	priv, pub := generateTestKeys(t)
	plaintext := []byte(`{"iban":"FR76 3000 6000","name":"Marie Dupont","balance":12450.00}`)

	encrypted, err := Encrypt(plaintext, pub, "test-key-1")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if encrypted.KeyID != "test-key-1" {
		t.Errorf("KeyID = %q, want %q", encrypted.KeyID, "test-key-1")
	}

	decrypted, err := Decrypt(encrypted, priv)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("decrypted does not match plaintext")
	}
}

func TestDecrypt_WrongPrivateKey(t *testing.T) {
	_, pub := generateTestKeys(t)
	wrongPriv, _ := generateTestKeys(t)

	encrypted, err := Encrypt([]byte("secret data"), pub, "key-1")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	_, err = Decrypt(encrypted, wrongPriv)
	if err == nil {
		t.Error("expected error decrypting with wrong key, got nil")
	}
}

func TestDecrypt_TamperedCiphertext(t *testing.T) {
	priv, pub := generateTestKeys(t)

	encrypted, err := Encrypt([]byte("secret data"), pub, "key-1")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	encrypted.Ciphertext[0] ^= 0xFF

	_, err = Decrypt(encrypted, priv)
	if err == nil {
		t.Error("expected error for tampered ciphertext, got nil")
	}
}

func TestDecrypt_TamperedWrappedDEK(t *testing.T) {
	priv, pub := generateTestKeys(t)

	encrypted, err := Encrypt([]byte("secret data"), pub, "key-1")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	encrypted.WrappedDEK[0] ^= 0xFF

	_, err = Decrypt(encrypted, priv)
	if err == nil {
		t.Error("expected error for tampered wrapped DEK, got nil")
	}
}

func TestEncryptDecrypt_EmptyPlaintext(t *testing.T) {
	priv, pub := generateTestKeys(t)

	encrypted, err := Encrypt([]byte{}, pub, "key-1")
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}

	decrypted, err := Decrypt(encrypted, priv)
	if err != nil {
		t.Fatalf("Decrypt empty: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(decrypted))
	}
}

func TestEncryptDecrypt_LargePayload(t *testing.T) {
	priv, pub := generateTestKeys(t)

	large := make([]byte, 1024*1024) // 1MB
	rand.Read(large)

	encrypted, err := Encrypt(large, pub, "key-1")
	if err != nil {
		t.Fatalf("Encrypt large: %v", err)
	}

	decrypted, err := Decrypt(encrypted, priv)
	if err != nil {
		t.Fatalf("Decrypt large: %v", err)
	}

	if !bytes.Equal(large, decrypted) {
		t.Error("large payload round-trip mismatch")
	}
}

func TestPEMRoundTrip(t *testing.T) {
	priv, pub := generateTestKeys(t)

	pubPEM, err := EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM: %v", err)
	}

	parsedPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}

	// Encrypt with parsed key, decrypt with original private key
	encrypted, err := Encrypt([]byte("PEM round trip"), parsedPub, "pem-key")
	if err != nil {
		t.Fatalf("Encrypt with parsed key: %v", err)
	}

	decrypted, err := Decrypt(encrypted, priv)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if string(decrypted) != "PEM round trip" {
		t.Errorf("got %q, want %q", string(decrypted), "PEM round trip")
	}
}

func TestParsePublicKeyPEM_Invalid(t *testing.T) {
	_, err := ParsePublicKeyPEM([]byte("not a pem"))
	if err == nil {
		t.Error("expected error for invalid PEM, got nil")
	}
}

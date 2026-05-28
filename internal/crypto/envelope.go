package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
)

type EncryptedPayload struct {
	Ciphertext []byte `json:"ciphertext"`
	WrappedDEK []byte `json:"wrapped_dek"`
	KeyID      string `json:"key_id"`
	Nonce      []byte `json:"nonce"`
}

func Encrypt(plaintext []byte, publicKey *rsa.PublicKey, keyID string) (*EncryptedPayload, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	wrappedDEK, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey, dek, nil)
	if err != nil {
		return nil, fmt.Errorf("wrap DEK: %w", err)
	}

	return &EncryptedPayload{
		Ciphertext: ciphertext,
		WrappedDEK: wrappedDEK,
		KeyID:      keyID,
		Nonce:      nonce,
	}, nil
}

func Decrypt(payload *EncryptedPayload, privateKey *rsa.PrivateKey) ([]byte, error) {
	dek, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privateKey, payload.WrappedDEK, nil)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, payload.Nonce, payload.Ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	return plaintext, nil
}

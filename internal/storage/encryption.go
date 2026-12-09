package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

type EncryptedPayload struct {
	Nonce      []byte
	AuthTag    []byte
	Ciphertext []byte
}

func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	const addtionalData = "true fo real fr."
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("Unable to make new cipher block: %w", err)
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, fmt.Errorf("Unable to make AESGCM block: %w", err)
	}
	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, fmt.Errorf("Unable to generate random number: %w", err)
	}
	authTag := bytes.NewBufferString(addtionalData).Bytes()
	encrypted := aesgcm.Seal(nil, nonce, plaintext, authTag)
	return EncryptedPayload{
		Nonce:      nonce,
		AuthTag:    authTag,
		Ciphertext: encrypted,
	}, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	nonce := payload.Nonce
	authTag := payload.AuthTag
	cipherText := payload.Ciphertext
	if len(nonce) != 12 {
		return nil, errors.New("Nonce isn't 12 bytes.")
	}
	if len(authTag) != 16 {
		return nil, errors.New("Authentication tag isn't 16 bytes.")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("Unable to make new cipher block: %w", err)
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("Unable to make AESGCM block: %w", err)
	}
	decrypted, err := aesgcm.Open(nil, nonce, cipherText, authTag)
	if err != nil {
		return nil, fmt.Errorf("Unable to decrypt data: %w", err)
	}
	return decrypted, nil
}

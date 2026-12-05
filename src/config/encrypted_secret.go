package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

const encryptedSecretPrefix = "enc:v1:"

func encryptSecret(key []byte, plaintext string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encryptedSecretPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(key []byte, value string) (string, error) {
	if len(key) != 32 || len(value) < len(encryptedSecretPrefix) || value[:len(encryptedSecretPrefix)] != encryptedSecretPrefix {
		return "", errors.New("encrypted secret has invalid format")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(value[len(encryptedSecretPrefix):])
	if err != nil {
		return "", errors.New("encrypted secret has invalid format")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return "", errors.New("encrypted secret has invalid format")
	}
	nonce, ciphertext := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("encrypted secret cannot be decrypted")
	}
	return string(plaintext), nil
}

func cloneStringMap(values map[string]string) map[string]string {
	copyValues := make(map[string]string, len(values))
	for key, value := range values {
		copyValues[key] = value
	}
	return copyValues
}

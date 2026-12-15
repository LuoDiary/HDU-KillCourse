package util

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// EncryptedPrefix marks values encrypted at rest with AES-256-GCM.
const EncryptedPrefix = "enc:v1:"

var (
	keyMu           sync.Mutex
	cachedMasterKey []byte
)

// IsEncrypted reports whether value already uses the encrypted storage format.
func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, EncryptedPrefix)
}

func masterKeyPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		wd, wdErr := os.Getwd()
		if wdErr != nil {
			return "", wdErr
		}
		return filepath.Join(wd, ".hdu_killcourse.key"), nil
	}
	return filepath.Join(dir, "HDU-KillCourse", "master.key"), nil
}

func readAndUnprotectKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := unprotectSecretKey(raw)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("invalid master key length")
	}
	return key, nil
}

func copyKey(key []byte) []byte {
	out := make([]byte, len(key))
	copy(out, key)
	return out
}

func newSecretGCM() (cipher.AEAD, error) {
	key, err := getMasterKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func getMasterKey() ([]byte, error) {
	keyMu.Lock()
	defer keyMu.Unlock()

	if len(cachedMasterKey) == 32 {
		return copyKey(cachedMasterKey), nil
	}

	path, err := masterKeyPath()
	if err != nil {
		return nil, err
	}

	if key, readErr := readAndUnprotectKey(path); readErr == nil {
		cachedMasterKey = key
		return copyKey(key), nil
	} else if !os.IsNotExist(readErr) {
		return nil, readErr
	}

	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	protected, err := protectSecretKey(key)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if os.IsExist(err) {
			existing, readErr := readAndUnprotectKey(path)
			if readErr != nil {
				return nil, readErr
			}
			cachedMasterKey = existing
			return copyKey(existing), nil
		}
		return nil, err
	}
	_, writeErr := f.Write(protected)
	closeErr := f.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, closeErr
	}

	cachedMasterKey = key
	return copyKey(key), nil
}

// EncryptSecret encrypts a non-empty plaintext secret using AES-256-GCM.
func EncryptSecret(plain string) (string, error) {
	if plain == "" || IsEncrypted(plain) {
		return plain, nil
	}
	gcm, err := newSecretGCM()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return EncryptedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts an enc:v1: secret, or returns plaintext unchanged for legacy migration.
func DecryptSecret(value string) (string, error) {
	if value == "" || !IsEncrypted(value) {
		return value, nil
	}
	encoded := strings.TrimPrefix(value, EncryptedPrefix)
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	gcm, err := newSecretGCM()
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", errors.New("ciphertext too short")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

package util

import (
	"path/filepath"
	"strings"
	"testing"
)

func resetCachedKeyForTest(t *testing.T) {
	t.Helper()
	keyMu.Lock()
	cachedMasterKey = nil
	keyMu.Unlock()
}

func TestEncryptDecryptSecretRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("APPDATA", tmpDir)
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	t.Setenv("HOME", tmpDir)
	resetCachedKeyForTest(t)

	plain := "S3cur3P@ssw0rd!"
	enc1, err := EncryptSecret(plain)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}
	if !IsEncrypted(enc1) {
		t.Fatalf("expected %q prefix, got %q", EncryptedPrefix, enc1)
	}
	if strings.Contains(enc1, plain) {
		t.Fatalf("ciphertext unexpectedly contains plaintext")
	}

	enc2, err := EncryptSecret(plain)
	if err != nil {
		t.Fatalf("second EncryptSecret failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected randomized nonce so repeated encryptions differ")
	}

	dec, err := DecryptSecret(enc1)
	if err != nil {
		t.Fatalf("DecryptSecret failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("got %q, want %q", dec, plain)
	}

	// Ensure tampering fails authentication tag verification.
	tampered := enc1[:len(enc1)-2] + "AA"
	if _, err := DecryptSecret(tampered); err == nil {
		t.Fatalf("expected tampered ciphertext decryption to fail")
	}

	// Ensure master key file was persisted under user config dir.
	if p, err := masterKeyPath(); err != nil || !strings.HasPrefix(p, tmpDir) {
		t.Fatalf("expected master key under temp dir %q, got %q (err=%v)", tmpDir, p, err)
	} else if filepath.Base(p) != "master.key" {
		t.Fatalf("unexpected key filename: %q", p)
	}
}

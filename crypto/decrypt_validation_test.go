package crypto

import (
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/secretbox"
)

func TestUserIdentityRejectsMalformedEncryptedPrivateKey(t *testing.T) {
	identity, _ := testIdentity(t)
	tests := []struct {
		name   string
		change func(*Encrypted)
	}{
		{"invalid salt encoding", func(e *Encrypted) { e.Salt = "not base64$" }},
		{"short salt", func(e *Encrypted) { e.Salt = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"invalid ciphertext encoding", func(e *Encrypted) { e.Data = "not base64$" }},
		{"short ciphertext", func(e *Encrypted) { e.Data = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"invalid nonce encoding", func(e *Encrypted) { e.Nonce = "not base64$" }},
		{"short nonce", func(e *Encrypted) { e.Nonce = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"missing parameters", func(e *Encrypted) { e.Params = nil }},
		{"zero time", func(e *Encrypted) { e.Params["Time"] = 0 }},
		{"negative memory", func(e *Encrypted) { e.Params["Memory"] = -1 }},
		{"excessive memory", func(e *Encrypted) { e.Params["Memory"] = 1024 * 1024 }},
		{"excessive time", func(e *Encrypted) { e.Params["Time"] = 100000 }},
		{"excessive threads", func(e *Encrypted) { e.Params["Threads"] = 256 }},
		{"insufficient memory for threads", func(e *Encrypted) { e.Params["Memory"] = 8; e.Params["Threads"] = 4 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := identity
			candidate.PrivateKey.Params = make(map[string]int, len(identity.PrivateKey.Params))
			for k, v := range identity.PrivateKey.Params {
				candidate.PrivateKey.Params[k] = v
			}
			tt.change(&candidate.PrivateKey)
			if _, err := UnlockIdentity([]byte("test-password"), candidate); err == nil || !strings.HasPrefix(err.Error(), "Invalid user identity:") {
				t.Fatalf("expected identity format error, got: %v", err)
			}
		})
	}
}

func TestSharedRejectsInvalidAuthenticatedPlaintext(t *testing.T) {
	identity, privateKey := testIdentity(t)
	shared, err := EncryptSharedForIdentity(identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := unlockIdentity(privateKey, shared)
	if err != nil {
		t.Fatal(err)
	}
	defer wipeShared(key[:])
	nonceBytes, err := base64.StdEncoding.DecodeString(shared.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	shared.Data = base64.StdEncoding.EncodeToString(secretbox.Seal(nil, []byte("not JSON"), &nonce, &key))
	if _, err := DecryptSharedForUser(privateKey, shared); err == nil || !strings.Contains(err.Error(), "invalid decrypted secrets") {
		t.Fatalf("expected decrypted JSON error, got: %v", err)
	}
	if _, err := ReencryptSharedForUser(privateKey, shared, nil); err == nil || !strings.Contains(err.Error(), "invalid decrypted secrets") {
		t.Fatalf("expected invalid plaintext to prevent overwrite, got: %v", err)
	}
}

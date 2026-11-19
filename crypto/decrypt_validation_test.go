package crypto

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/jarmo/secrets/secret"
	"golang.org/x/crypto/nacl/secretbox"
)

func TestDecryptRejectsMalformedVaultMetadata(t *testing.T) {
	password := []byte("test-password")
	valid := Encrypt(password, []secret.Secret{secret.New("name", "value")})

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
		{"insufficient memory for threads", func(e *Encrypted) { e.Params["Memory"] = 8 }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := valid
			candidate.Params = make(map[string]int, len(valid.Params))
			for k, v := range valid.Params {
				candidate.Params[k] = v
			}
			tt.change(&candidate)
			if _, err := Decrypt(password, candidate); err == nil || !strings.HasPrefix(err.Error(), "Invalid vault format:") {
				t.Fatalf("expected vault format error, got: %v", err)
			}
		})
	}
}

func TestDecryptRejectsInvalidAuthenticatedPlaintext(t *testing.T) {
	password := []byte("test-password")
	encrypted := Encrypt(password, []secret.Secret{secret.New("name", "value")})
	salt, err := base64.StdEncoding.DecodeString(encrypted.Salt)
	if err != nil {
		t.Fatal(err)
	}
	nonceBytes, err := base64.StdEncoding.DecodeString(encrypted.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	key := secretKey(password, salt, encrypted.Params)
	encrypted.Data = base64.StdEncoding.EncodeToString(secretbox.Seal(nil, []byte("not JSON"), &nonce, &key))

	if _, err := Decrypt(password, encrypted); err == nil || !strings.Contains(err.Error(), "invalid decrypted secrets") {
		t.Fatalf("expected decrypted JSON error, got: %v", err)
	}
}

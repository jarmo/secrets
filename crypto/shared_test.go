package crypto

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"crypto/ecdh"

	"github.com/jarmo/secrets/secret"
)

func TestSharedVaultRoundTripAndEdit(t *testing.T) {
	identity, key := testIdentity(t)
	original := []secret.Secret{secret.New("server", "original-value")}
	shared, err := EncryptSharedForIdentity(identity, original)
	if err != nil {
		t.Fatal(err)
	}
	if shared.Version != 2 || len(shared.Users) != 1 || !strings.HasPrefix(shared.Users[0].Name, "user-") {
		t.Fatal("Expected one initial user in a v2 vault")
	}
	if _, err := DecryptSharedForUser(nil, shared); err == nil {
		t.Fatal("A wrong password unlocked the vault")
	}
	decrypted, err := DecryptSharedForUser(key, shared)
	if err != nil || len(decrypted) != 1 || decrypted[0].Id != original[0].Id || decrypted[0].Value != "original-value" {
		t.Fatalf("Could not decrypt original secrets: %v, %v", decrypted, err)
	}

	updated, err := ReencryptSharedForUser(key, shared, []secret.Secret{secret.New("server", "new-value")})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Nonce == shared.Nonce || updated.Data == shared.Data {
		t.Fatal("Vault edit reused the nonce or ciphertext")
	}
	if updated.Users[0].VaultKey != shared.Users[0].VaultKey {
		t.Fatal("Vault edit unexpectedly changed user keys")
	}
	decrypted, err = DecryptSharedForUser(key, updated)
	if err != nil || len(decrypted) != 1 || decrypted[0].Value != "new-value" {
		t.Fatalf("Could not decrypt updated secrets: %v, %v", decrypted, err)
	}
}

func TestSharedRejectsMalformedMetadata(t *testing.T) {
	identity, key := testIdentity(t)
	shared, err := EncryptSharedForIdentity(identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func(*Shared)
	}{
		{"unsupported version", func(s *Shared) { s.Version = 3 }},
		{"missing users", func(s *Shared) { s.Users = nil }},
		{"invalid name", func(s *Shared) { s.Users[0].Name = " " }},
		{"truncated wrapped key", func(s *Shared) { s.Users[0].VaultKey = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"invalid data nonce", func(s *Shared) { s.Nonce = "!" }},
		{"invalid ciphertext", func(s *Shared) { s.Data = "!" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := shared
			candidate.Users = append([]SharedUser(nil), shared.Users...)

			tt.change(&candidate)
			if _, err := DecryptSharedForUser(key, candidate); err == nil || !strings.Contains(err.Error(), "Invalid vault format") {
				t.Fatalf("Expected a vault-format error; got %v", err)
			}
		})
	}
}

func TestSharedRejectsTamperedData(t *testing.T) {
	identity, key := testIdentity(t)
	shared, err := EncryptSharedForIdentity(identity, []secret.Secret{secret.New("name", "value")})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, _ := base64.StdEncoding.DecodeString(shared.Data)
	ciphertext[len(ciphertext)-1] ^= 1
	shared.Data = base64.StdEncoding.EncodeToString(ciphertext)
	if _, err := DecryptSharedForUser(key, shared); err == nil {
		t.Fatal("Tampered ciphertext passed authentication")
	}
	if _, err := ReencryptSharedForUser(key, shared, nil); err == nil {
		t.Fatal("Tampered ciphertext was overwritten by a vault edit")
	}
}

func TestSharedVaultUsesUserRecipientEncoding(t *testing.T) {
	identity, key := testIdentity(t)
	shared, err := EncryptSharedForIdentity(identity, []secret.Secret{secret.New("test", "value")})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"Users"`) {
		t.Fatal("Vault recipient field is missing")
	}
	var restored Shared
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	entries, err := DecryptSharedForUser(key, restored)
	if err != nil || len(entries) != 1 || entries[0].Value != "value" {
		t.Fatalf("Stored vault no longer decrypts: %v", err)
	}
}

func testIdentity(t *testing.T) (Identity, *ecdh.PrivateKey) {
	t.Helper()
	identity, err := NewIdentity([]byte("test-password"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := UnlockIdentity([]byte("test-password"), identity)
	if err != nil {
		t.Fatal(err)
	}
	return identity, key
}

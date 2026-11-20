package crypto

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jarmo/secrets/secret"
)

func TestSharedVaultRoundTripAndEdit(t *testing.T) {
	password := []byte("alice-password")
	original := []secret.Secret{secret.New("server", "original-value")}
	shared, err := EncryptShared(password, "alice", original)
	if err != nil {
		t.Fatal(err)
	}
	if shared.Version != 2 || len(shared.Users) != 1 || shared.Users[0].Name != "alice" {
		t.Fatal("Expected one initial user in a v2 vault")
	}
	if _, err := DecryptShared([]byte("incorrect"), shared); err == nil {
		t.Fatal("A wrong password unlocked the vault")
	}
	decrypted, err := DecryptShared(password, shared)
	if err != nil || len(decrypted) != 1 || decrypted[0].Id != original[0].Id || decrypted[0].Value != "original-value" {
		t.Fatalf("Could not decrypt original secrets: %v, %v", decrypted, err)
	}

	updated, err := ReencryptShared(password, shared, []secret.Secret{secret.New("server", "new-value")})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Nonce == shared.Nonce || updated.Data == shared.Data {
		t.Fatal("Vault edit reused the nonce or ciphertext")
	}
	if updated.Users[0].VaultKey != shared.Users[0].VaultKey || updated.Users[0].PrivateKey.Data != shared.Users[0].PrivateKey.Data {
		t.Fatal("Vault edit unexpectedly changed user keys")
	}
	decrypted, err = DecryptShared(password, updated)
	if err != nil || len(decrypted) != 1 || decrypted[0].Value != "new-value" {
		t.Fatalf("Could not decrypt updated secrets: %v, %v", decrypted, err)
	}
}

func TestSharedUserPasswordChange(t *testing.T) {
	shared, err := EncryptShared([]byte("old-password"), "alice", []secret.Secret{secret.New("name", "value")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeSharedPassword([]byte("wrong"), []byte("new"), shared); err == nil {
		t.Fatal("Password change accepted the wrong old password")
	}
	updated, err := ChangeSharedPassword([]byte("old-password"), []byte("new-password"), shared)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Data != shared.Data || updated.Nonce != shared.Nonce || updated.Users[0].VaultKey != shared.Users[0].VaultKey {
		t.Fatal("Password change modified vault contents or vault key")
	}
	if _, err := DecryptShared([]byte("old-password"), updated); err == nil {
		t.Fatal("Old password still unlocks changed user")
	}
	if decrypted, err := DecryptShared([]byte("new-password"), updated); err != nil || len(decrypted) != 1 {
		t.Fatalf("New user password failed: %v", err)
	}
}

func TestSharedRejectsMalformedMetadata(t *testing.T) {
	shared, err := EncryptShared([]byte("password"), "alice", nil)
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
		{"invalid public key", func(s *Shared) { s.Users[0].PublicKey = "!" }},
		{"truncated wrapped key", func(s *Shared) { s.Users[0].VaultKey = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"invalid user nonce", func(s *Shared) { s.Users[0].PrivateKey.Nonce = "!" }},
		{"invalid user salt", func(s *Shared) { s.Users[0].PrivateKey.Salt = "!" }},
		{"invalid data nonce", func(s *Shared) { s.Nonce = "!" }},
		{"invalid ciphertext", func(s *Shared) { s.Data = "!" }},
		{"excessive Argon2 memory", func(s *Shared) { s.Users[0].PrivateKey.Params["Memory"] = 1 << 30 }},
		{"missing Argon2 parameters", func(s *Shared) { s.Users[0].PrivateKey.Params = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := shared
			candidate.Users = append([]SharedUser(nil), shared.Users...)
			candidate.Users[0].PrivateKey.Params = make(map[string]int, len(shared.Users[0].PrivateKey.Params))
			for name, value := range shared.Users[0].PrivateKey.Params {
				candidate.Users[0].PrivateKey.Params[name] = value
			}
			tt.change(&candidate)
			if _, err := DecryptShared([]byte("password"), candidate); err == nil || !strings.Contains(err.Error(), "Invalid vault format") {
				t.Fatalf("Expected a vault-format error; got %v", err)
			}
		})
	}
}

func TestSharedRejectsTamperedData(t *testing.T) {
	shared, err := EncryptShared([]byte("password"), "alice", []secret.Secret{secret.New("name", "value")})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, _ := base64.StdEncoding.DecodeString(shared.Data)
	ciphertext[len(ciphertext)-1] ^= 1
	shared.Data = base64.StdEncoding.EncodeToString(ciphertext)
	if _, err := DecryptShared([]byte("password"), shared); err == nil {
		t.Fatal("Tampered ciphertext passed authentication")
	}
	if _, err := ReencryptShared([]byte("password"), shared, nil); err == nil {
		t.Fatal("Tampered ciphertext was overwritten by a vault edit")
	}
	if _, err := ChangeSharedPassword([]byte("password"), []byte("new"), shared); err == nil {
		t.Fatal("Tampered ciphertext was accepted by password change")
	}
}

func TestSharedRequiresUserCredentials(t *testing.T) {
	if _, err := EncryptShared(nil, "alice", nil); err == nil {
		t.Fatal("Empty user password was accepted")
	}
	if _, err := EncryptShared([]byte("password"), " ", nil); err == nil {
		t.Fatal("Blank user name was accepted")
	}
}

func TestSharedVaultUsesUserRecipientEncoding(t *testing.T) {
	shared, err := EncryptShared([]byte("test-password"), "owner", []secret.Secret{secret.New("test", "value")})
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
	entries, err := DecryptShared([]byte("test-password"), restored)
	if err != nil || len(entries) != 1 || entries[0].Value != "value" {
		t.Fatalf("Stored vault no longer decrypts: %v", err)
	}
}

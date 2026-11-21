package storage

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/user"
)

func TestCanAccessForUserChecksVaultKeyWithoutDecryptingSecrets(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob"} {
		if err := user.Register(directory, username, []byte(username+"-private-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-private-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-private-password"))
	if err != nil {
		t.Fatal(err)
	}

	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := WriteForUser(vaultPath, aliceKey, []secret.Secret{secret.New("token", "secret-value")}); err != nil {
		t.Fatal(err)
	}
	if err := CanAccessForUser(vaultPath, aliceKey); err != nil {
		t.Fatalf("Authorized user failed access check: %v", err)
	}
	if err := CanAccessForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Unauthorized user passed access check")
	}
	if err := CanAccessForUser(vaultPath, nil); err == nil {
		t.Fatal("Missing user key passed access check")
	}
	if err := CanAccessForUser(filepath.Join(t.TempDir(), "missing.json"), aliceKey); err == nil {
		t.Fatal("Missing vault passed access check")
	}

	contents, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var shared crypto.Shared
	if err := json.Unmarshal(contents, &shared); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(shared.Data)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	shared.Data = base64.StdEncoding.EncodeToString(ciphertext)
	modified, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath, modified, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CanAccessForUser(vaultPath, aliceKey); err != nil {
		t.Fatalf("Access check decrypted vault contents: %v", err)
	}
	if _, err := ReadForUser(vaultPath, aliceKey); err == nil {
		t.Fatal("Tampered vault contents passed authentication")
	}

	shared.Users[0].VaultKey = "invalid"
	invalid, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CanAccessForUser(vaultPath, aliceKey); err == nil {
		t.Fatal("Malformed wrapped key passed access check")
	}
}

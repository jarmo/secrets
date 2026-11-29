package storage

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/user"
)

func TestInitializeForUsername(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUsername(vaultPath, directory, "alice"); err == nil {
		t.Fatal("Missing user was accepted")
	}
	setupCode, _, err := user.CreatePending(directory, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUsername(vaultPath, directory, "alice"); err == nil {
		t.Fatal("Pending user was accepted")
	}
	if _, err := os.Stat(vaultPath); !os.IsNotExist(err) {
		t.Fatalf("Vault exists for missing or pending user: %v", err)
	}
	if err := user.Activate(directory, "alice", setupCode, []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUsername(vaultPath, directory, "alice"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var header struct{ Version int }
	if err := json.Unmarshal(data, &header); err != nil || header.Version != 2 {
		t.Fatalf("Initialized vault is not v2: %v", err)
	}
	_, privateKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ReadForUser(vaultPath, privateKey)
	if err != nil || len(entries) != 0 {
		t.Fatalf("New user cannot open initialized vault: %v", err)
	}
	if err := user.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	_, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Another user can open the vault")
	}
	if err := InitializeForUsername(vaultPath, directory, "alice"); !os.IsExist(err) {
		t.Fatalf("Existing vault was overwritten: %v", err)
	}
}

func TestAssociateUsername(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	setupCode, _, err := user.CreatePending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	if err := user.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUsername(vaultPath, aliceKey, directory, "bob"); err == nil {
		t.Fatal("Pending user was granted access")
	}
	if err := user.Activate(directory, "bob", setupCode, []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUsername(vaultPath, nil, directory, "bob"); err == nil {
		t.Fatal("Missing user key granted access")
	}
	if err := user.Register(directory, "mallory", []byte("mallory-password")); err != nil {
		t.Fatal(err)
	}
	_, malloryKey, err := user.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUsername(vaultPath, malloryKey, directory, "bob"); err == nil {
		t.Fatal("Unauthorized account granted access")
	}
	if after, err := os.ReadFile(vaultPath); err != nil || !bytes.Equal(original, after) {
		t.Fatal("Unauthorized association modified vault")
	}
	if err := AssociateUsername(vaultPath, aliceKey, directory, "bob"); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteForUser(vaultPath, privateKey, []secret.Secret{secret.New("api", "token")}); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadForUser(vaultPath, privateKey)
	if err != nil || len(entries) != 1 || entries[0].Value != "token" {
		t.Fatalf("User access broken: %v, %v", entries, err)
	}
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte(`"bob"`)) {
		t.Fatal("Vault file exposes user username")
	}
	if err := AssociateUsername(vaultPath, privateKey, directory, "bob"); err == nil {
		t.Fatal("Duplicate user association succeeded")
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("Duplicate association modified vault")
	}
}

func TestUsernameVaultAdministrationRejectsTamperedContents(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, name := range []string{"alice", "bob", "carol"} {
		if err := user.Register(directory, name, []byte(name+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	_, key, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUsername(vaultPath, directory, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUsername(vaultPath, key, directory, "bob"); err != nil {
		t.Fatal(err)
	}
	shared, err := loadUserVault(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(shared.Data)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	shared.Data = base64.StdEncoding.EncodeToString(ciphertext)
	before, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath, before, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CanAccessForUser(vaultPath, key); err != nil {
		t.Fatalf("Expected valid wrapped key: %v", err)
	}
	if err := AssociateUsername(vaultPath, key, directory, "carol"); err == nil {
		t.Fatal("Association accepted tampered contents")
	}
	if _, err := ListUsersForUser(vaultPath, directory, key); err == nil {
		t.Fatal("Listing accepted tampered contents")
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", key); err == nil {
		t.Fatal("Removal accepted tampered contents")
	}
	if after, err := os.ReadFile(vaultPath); err != nil || !bytes.Equal(before, after) {
		t.Fatal("Failed administration modified vault")
	}
}

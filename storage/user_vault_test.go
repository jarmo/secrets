package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/user"
)

func TestInitializeForUserCreatesUserOnlyVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := user.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		t.Fatal(err)
	}
	if shared.Version != 3 || len(shared.Users) != 1 || bytes.Contains(data, []byte(`"PublicKey"`)) || bytes.Contains(data, []byte(`"PrivateKey"`)) {
		t.Fatalf("New vault contains password-based access: %+v", shared.Users)
	}
	if _, err := ReadForUser(vaultPath, nil); err == nil {
		t.Fatal("Missing user key accepted")
	}
	if secrets, err := ReadForUser(vaultPath, aliceKey); err != nil || len(secrets) != 0 {
		t.Fatalf("User could not open empty vault: %+v %v", secrets, err)
	}
	if err := InitializeForUser(vaultPath, alice.Identity); !os.IsExist(err) {
		t.Fatalf("Existing vault was overwritten: %v", err)
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(data, unchanged) {
		t.Fatal("Second initialization modified vault")
	}
	if err := InitializeForUser(filepath.Join(t.TempDir(), "invalid.json"), crypto.Identity{}); err == nil {
		t.Fatal("Invalid identity created a vault")
	}
}

func TestUserOnlyVaultAddsAnotherUserWithoutRotatingContents(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, name := range []string{"alice", "bob"} {
		if err := user.Register(directory, name, []byte(name+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("name", "value")}
	if err := WriteForUser(vaultPath, aliceKey, entries); err != nil {
		t.Fatal(err)
	}
	beforeData, _ := os.ReadFile(vaultPath)
	var before crypto.Shared
	if err := json.Unmarshal(beforeData, &before); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, aliceKey, bob.Identity); err != nil {
		t.Fatal(err)
	}
	updatedData, _ := os.ReadFile(vaultPath)
	var after crypto.Shared
	if err := json.Unmarshal(updatedData, &after); err != nil {
		t.Fatal(err)
	}
	if before.Data != after.Data || before.Nonce != after.Nonce || len(after.Users) != 2 {
		t.Fatal("Adding to a user-only vault unnecessarily rotated its encryption key")
	}
	if opened, err := ReadForUser(vaultPath, bobKey); err != nil || len(opened) != 1 || opened[0] != entries[0] {
		t.Fatalf("Bob cannot open user-only vault: %+v %v", opened, err)
	}
}

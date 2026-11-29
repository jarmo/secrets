package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/secret"
)

func TestUserCredentialsManageVaultWithoutOriginalPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "carol", "mallory"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"bob", "carol"} {
		record, err := user.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateUserForUser(vaultPath, aliceKey, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	users, err := ListUsersForUser(vaultPath, directory, aliceKey)
	if err != nil || len(users) != 3 {
		t.Fatalf("Unexpected user list: %+v, %v", users, err)
	}
	if users[0].Name != "alice" || users[1].Name != "bob" || users[2].Name != "carol" {
		t.Fatalf("Unexpected users: %+v", users)
	}
	entries := []secret.Secret{secret.New("service", "token")}
	if err := WriteForUser(vaultPath, aliceKey, entries); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, updated) {
		t.Fatal("User removal did not rotate the vault")
	}
	for _, username := range []string{"alice", "carol"} {
		_, key, err := user.Authenticate(directory, username, []byte(username+"-password"))
		if err != nil {
			t.Fatal(err)
		}
		secrets, err := ReadForUser(vaultPath, key)
		if err != nil || len(secrets) != 1 || secrets[0].Value != "token" {
			t.Fatalf("User %s lost access: %v", username, err)
		}
	}
	_, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Removed user still has access")
	}
}

func TestUserManagementRejectsUnauthorizedIdentityWithoutChanges(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, aliceKey, bob.Identity); err != nil {
		t.Fatal(err)
	}
	_, unauthorizedKey, err := user.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := user.New("carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, unauthorizedKey, carol.Identity); err == nil {
		t.Fatal("Unauthorized identity granted vault access")
	}
	if _, err := ListUsersForUser(vaultPath, directory, unauthorizedKey); err == nil {
		t.Fatal("Unauthorized identity listed users")
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", unauthorizedKey); err == nil {
		t.Fatal("Unauthorized identity removed a user")
	}
	updated, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(original, updated) {
		t.Fatalf("Unauthorized operation modified vault: %v", err)
	}
}

func TestUserManagementRejectsInvalidAccountDuringDiscovery(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, name := range []string{"alice", "bob"} {
		if err := user.Register(directory, name, []byte("unique-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, key, err := user.Authenticate(directory, "alice", []byte("unique-password"))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, key, bob.Identity); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "broken.json"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListUsersForUser(vaultPath, directory, key); err == nil {
		t.Fatal("Invalid account ignored during listing")
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", key); err == nil {
		t.Fatal("Invalid account ignored during revocation")
	}
	if err := DestroyUser([]string{vaultPath}, directory, "bob", key); err == nil {
		t.Fatal("Invalid account ignored during destruction")
	}
	if data, err := os.ReadFile(vaultPath); err != nil || !bytes.Equal(original, data) {
		t.Fatalf("Failed operation modified vault: %v", err)
	}
	if _, err := user.Load(directory, "bob"); err != nil {
		t.Fatalf("Failed destruction removed account: %v", err)
	}
}

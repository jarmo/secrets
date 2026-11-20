package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/secret"
)

func TestRemoveVaultPasswordRotatesKeyAndPreservesUserAccess(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	keys := make(map[string][]byte)
	for _, username := range []string{"alice", "bob"} {
		password := []byte(username + "-password")
		if err := user.Register(directory, username, password); err != nil {
			t.Fatal(err)
		}
		_, privateKey, err := user.Authenticate(directory, username, password)
		if err != nil {
			t.Fatal(err)
		}
		keys[username] = privateKey.Bytes()
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	vaultPassword := []byte("original-vault-password")
	if err := Initialize(vaultPath, vaultPassword); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("service", "sensitive-value")}
	Write(vaultPath, vaultPassword, entries)
	for _, username := range []string{"alice", "bob"} {
		record, err := user.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(vaultPath, vaultPassword, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	beforeBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var before crypto.Shared
	if err := json.Unmarshal(beforeBytes, &before); err != nil {
		t.Fatal(err)
	}
	aliceKey, err := userKeyFromBytes(keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveVaultPasswordForUser(vaultPath, directory, aliceKey); err != nil {
		t.Fatal(err)
	}
	afterBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var after crypto.Shared
	if err := json.Unmarshal(afterBytes, &after); err != nil {
		t.Fatal(err)
	}
	if before.Data == after.Data || before.Nonce == after.Nonce || len(after.Users) != 2 {
		t.Fatalf("Vault was not reencrypted without password recipients: %+v", after.Users)
	}
	for _, recipient := range after.Users {
		if recipient.PublicKey != "" || recipient.PrivateKey.Data != "" {
			t.Fatal("Password-based recipient remains in the vault")
		}
	}
	if _, err := Read(vaultPath, vaultPassword); err == nil {
		t.Fatal("Original vault password still decrypts the current vault")
	}
	if _, err := crypto.DecryptShared(vaultPassword, before); err != nil {
		t.Fatalf("Previous vault snapshot could not be decrypted: %v", err)
	}
	for _, username := range []string{"alice", "bob"} {
		privateKey, err := userKeyFromBytes(keys[username])
		if err != nil {
			t.Fatal(err)
		}
		opened, err := ReadForUser(vaultPath, privateKey)
		if err != nil || len(opened) != 1 || opened[0] != entries[0] {
			t.Fatalf("User %s lost access: %v", username, err)
		}
	}
	users, err := ListUsersForUser(vaultPath, directory, aliceKey)
	if err != nil || len(users) != 2 || users[0].PasswordBased || users[1].PasswordBased {
		t.Fatalf("Expected only global users: %+v, %v", users, err)
	}
	if err := RemoveVaultPasswordForUser(vaultPath, directory, aliceKey); err == nil {
		t.Fatal("Retired password credential twice")
	}
	unchanged, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(afterBytes, unchanged) {
		t.Fatalf("Failed operation modified vault: %v", err)
	}
	if err := WriteForUser(vaultPath, aliceKey, []secret.Secret{secret.New("new", "value")}); err != nil {
		t.Fatal(err)
	}
	bobKey, err := userKeyFromBytes(keys["bob"])
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ReadForUser(vaultPath, bobKey); err != nil || len(result) != 1 || result[0].Value != "value" {
		t.Fatalf("User edits stopped working after rotation: %v", err)
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", aliceKey); err != nil {
		t.Fatalf("User removal stopped working after password retirement: %v", err)
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Revoked user still decrypts vault")
	}
	if _, err := ReadForUser(vaultPath, aliceKey); err != nil {
		t.Fatalf("Remaining user lost access: %v", err)
	}
}

func TestRemoveVaultPasswordFailureDoesNotChangeVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	if err := Initialize(vaultPath, []byte("original-password")); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "bob"} {
		record, err := user.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(vaultPath, []byte("original-password"), record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	_, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, malloryKey, err := user.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveVaultPasswordForUser(vaultPath, directory, malloryKey); err == nil {
		t.Fatal("Unauthorized user removed vault password")
	}
	if err := os.Rename(filepath.Join(directory, "bob.json"), filepath.Join(directory, "bob.backup")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVaultPasswordForUser(vaultPath, directory, aliceKey); err == nil {
		t.Fatal("Vault password removed despite unresolved user")
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("Failed vault password removal changed vault: %v", err)
	}
	if _, err := Read(vaultPath, []byte("original-password")); err != nil {
		t.Fatalf("Failed operation broke old password: %v", err)
	}
}

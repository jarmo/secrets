package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

// Fixtures are independently generated test-only v1 accounts and v2 vaults,
// using the pre-upgrade serialization, Argon2id, X25519 and NaCl secretbox.
func legacyMigrationFixture(t *testing.T, name string) (string, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "users")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	copyFixture := func(name, dest string) {
		data, err := os.ReadFile(filepath.Join("testdata", "pq-legacy", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, username := range []string{"alice", "bob"} {
		copyFixture(username+".json", filepath.Join(directory, username+".json"))
	}
	vault := filepath.Join(t.TempDir(), "vault.json")
	copyFixture(name+".json", vault)
	return directory, vault
}

func readMigrationFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLegacyAccountAndSharedVaultMigration(t *testing.T) {
	directory, vault := legacyMigrationFixture(t, "shared")
	alicePath := filepath.Join(directory, "alice.json")
	originalAccount, originalVault := readMigrationFile(t, alicePath), readMigrationFile(t, vault)
	oldAlice, err := user.Load(directory, "alice")
	if err != nil || oldAlice.Version != 1 {
		t.Fatalf("Legacy load: %v", err)
	}
	oldAliceKey, err := oldAlice.Unlock([]byte("alice-legacy-password"))
	if err != nil || oldAliceKey.Hybrid() {
		t.Fatalf("Legacy unlock: %v", err)
	}
	if _, _, err := user.Authenticate(directory, "alice", []byte("wrong password")); err == nil {
		t.Fatal("Invalid password upgraded account")
	}
	if !bytes.Equal(originalAccount, readMigrationFile(t, alicePath)) {
		t.Fatal("Failed authentication changed account")
	}
	alice, aliceKey, err := user.Authenticate(directory, "ALICE", []byte("alice-legacy-password"))
	if err != nil || alice.Version != 2 || !aliceKey.Hybrid() || !aliceKey.PublicKey().SameClassicalIdentity(oldAliceKey.PublicKey()) {
		t.Fatalf("Upgrade: %v", err)
	}
	migratedAccount := readMigrationFile(t, alicePath)
	_, repeatKey, err := user.Authenticate(directory, "alice", []byte("alice-legacy-password"))
	if err != nil || !aliceKey.Equal(repeatKey) || !bytes.Equal(migratedAccount, readMigrationFile(t, alicePath)) {
		t.Fatalf("Repeat login rewrote identity: %v", err)
	}
	if entries, err := ReadForUser(vault, oldAliceKey); err != nil || len(entries) != 1 || entries[0].Value != "legacy secret value" {
		t.Fatalf("Legacy vault unreadable: %v", err)
	}
	if entries, migrationErr, err := ReadForUserWithMigration(vault, directory, aliceKey); err != nil || migrationErr != nil || len(entries) != 1 {
		t.Fatalf("Blocked migration interrupted access: %v / %v", migrationErr, err)
	}
	blocked, err := MigrateVault(vault, directory, aliceKey)
	if err != nil || blocked.Version != 2 || blocked.Migrated || len(blocked.WaitingFor) != 1 || blocked.WaitingFor[0] != "bob" || !bytes.Equal(originalVault, readMigrationFile(t, vault)) {
		t.Fatalf("Blocked migration: %+v %v", blocked, err)
	}
	bob, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-legacy-password"))
	if err != nil || bob.Version != 2 {
		t.Fatalf("Bob upgrade: %v", err)
	}
	result, err := MigrateVault(vault, directory, aliceKey)
	if err != nil || !result.Migrated || result.Version != 3 {
		t.Fatalf("Migration: %+v %v", result, err)
	}
	updatedVault := readMigrationFile(t, vault)
	var before, after crypto.Shared
	if err := json.Unmarshal(originalVault, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(updatedVault, &after); err != nil {
		t.Fatal(err)
	}
	if before.Data == after.Data || before.Nonce == after.Nonce || len(after.Users) != 2 || before.Users[0].Name == after.Users[0].Name {
		t.Fatal("Vault was not fully rotated")
	}
	for _, key := range []*crypto.IdentityPrivateKey{aliceKey, bobKey} {
		entries, err := ReadForUser(vault, key)
		if err != nil || len(entries) != 1 || entries[0].Name != "fixture-secret" || entries[0].Value != "legacy secret value" {
			t.Fatalf("Data or access lost: %v", err)
		}
	}
	if _, err := ReadForUser(vault, oldAliceKey); err == nil {
		t.Fatal("Classical-only key opened migrated vault")
	}
	if err := AssociateUserForUser(vault, aliceKey, oldAlice.Identity); err == nil {
		t.Fatal("Legacy identity granted access to hybrid vault")
	}
	members, err := ListUsersForUser(vault, directory, bobKey)
	if err != nil || len(members) != 2 || members[0].Name != "alice" || members[1].Name != "bob" {
		t.Fatalf("Membership lost: %+v %v", members, err)
	}
	result, err = MigrateVault(vault, directory, bobKey)
	if err != nil || result.Migrated || result.Version != 3 || !bytes.Equal(updatedVault, readMigrationFile(t, vault)) {
		t.Fatalf("Repeated migration modified vault: %+v %v", result, err)
	}
	if version, err := VaultFormat(vault); err != nil || version != 3 {
		t.Fatalf("Status: %d %v", version, err)
	}
}

func TestMigrationDoesNotDropUnknownRecipients(t *testing.T) {
	directory, vault := legacyMigrationFixture(t, "shared")
	_, key, err := user.Authenticate(directory, "alice", []byte("alice-legacy-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(directory, "bob.json")); err != nil {
		t.Fatal(err)
	}
	before := readMigrationFile(t, vault)
	result, err := MigrateVault(vault, directory, key)
	if err != nil || result.Migrated || result.UnknownRecipients != 1 || !bytes.Equal(before, readMigrationFile(t, vault)) {
		t.Fatalf("Unresolved recipient: %+v %v", result, err)
	}
	if _, err := MigrateVault(vault, directory, nil); err == nil {
		t.Fatal("Unauthenticated migration accepted")
	}
	if !bytes.Equal(before, readMigrationFile(t, vault)) {
		t.Fatal("Failed migration changed file")
	}
}

func TestPersonalVaultMigratesOnFirstRead(t *testing.T) {
	directory, vault := legacyMigrationFixture(t, "personal")
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(filepath.Join(t.TempDir(), "new.json"), bob.Identity); err == nil {
		t.Fatal("Created new legacy vault")
	}
	oldKey, err := bob.Unlock([]byte("bob-legacy-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := user.Authenticate(directory, "bob", []byte("bob-legacy-password"))
	if err != nil {
		t.Fatal(err)
	}
	entries, migrationErr, err := ReadForUserWithMigration(vault, directory, key)
	if err != nil || migrationErr != nil || len(entries) != 1 {
		t.Fatalf("Read: %v %v", err, migrationErr)
	}
	if version, err := VaultFormat(vault); err != nil || version != 3 {
		t.Fatalf("Vault was not upgraded: %d %v", version, err)
	}
	if _, err := ReadForUser(vault, oldKey); err == nil {
		t.Fatal("Legacy private key opened migrated vault")
	}
}

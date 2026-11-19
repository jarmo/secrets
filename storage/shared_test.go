package storage

import (
	"bytes"
	"encoding/json"
	"io/ioutil"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
)

func TestLegacyVaultIsNotAutomaticallyMigrated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("existing-password")
	Write(path, password, []secret.Secret{secret.New("first", "value")})
	before, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := vaultVersion(before); err != nil || v != 0 {
		t.Fatalf("Expected legacy format: %d, %v", v, err)
	}
	if _, err := Read(path, password); err != nil {
		t.Fatal(err)
	}
	afterRead, _ := ioutil.ReadFile(path)
	if !bytes.Equal(before, afterRead) {
		t.Fatal("A vault read rewrote the legacy format")
	}
	Write(path, password, []secret.Secret{secret.New("second", "updated")})
	afterWrite, _ := ioutil.ReadFile(path)
	if v, err := vaultVersion(afterWrite); err != nil || v != 0 {
		t.Fatalf("A vault write unexpectedly migrated to v2: %d, %v", v, err)
	}
	if changed, err := ChangeSharedPassword(path, password, []byte("new")); changed || err != nil {
		t.Fatalf("Legacy vault was unexpectedly treated as v2: %v, %v", changed, err)
	}
}

func TestSharedVaultReadWriteAndPasswordChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("alice-password")
	original := []secret.Secret{secret.New("first", "original")}
	shared, err := crypto.EncryptShared(password, "alice", original)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := ioutil.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	opened, err := Read(path, password)
	if err != nil || len(opened) != 1 || opened[0].Id != original[0].Id {
		t.Fatalf("Cannot read a v2 vault: %v, %v", opened, err)
	}
	if _, err := Read(path, []byte("wrong")); err == nil {
		t.Fatal("Invalid password unlocked v2 vault")
	}
	updatedSecrets := append(opened, secret.New("second", "next"))
	Write(path, password, updatedSecrets)
	contents, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var updated crypto.Shared
	if err := json.Unmarshal(contents, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || updated.Members[0].VaultKey != shared.Members[0].VaultKey {
		t.Fatal("Vault write did not preserve v2 format and membership")
	}
	if stat, err := os.Stat(path); err != nil || stat.Mode().Perm() != 0600 {
		t.Fatalf("Unexpected vault permissions: %v", err)
	}
	opened, err = Read(path, password)
	if err != nil || len(opened) != 2 {
		t.Fatalf("Vault edit lost contents: %v, %v", opened, err)
	}
	if changed, err := ChangeSharedPassword(path, []byte("wrong"), []byte("new")); !changed || err == nil {
		t.Fatalf("Accepted invalid old password: %v, %v", changed, err)
	}
	if changed, err := ChangeSharedPassword(path, password, []byte("new-password")); !changed || err != nil {
		t.Fatalf("Could not change v2 member password: %v, %v", changed, err)
	}
	if _, err := Read(path, password); err == nil {
		t.Fatal("Old password still works")
	}
	if opened, err := Read(path, []byte("new-password")); err != nil || len(opened) != 2 {
		t.Fatalf("New member password failed: %v, %v", opened, err)
	}
	postChange, _ := ioutil.ReadFile(path)
	var changed crypto.Shared
	if err := json.Unmarshal(postChange, &changed); err != nil || changed.Data != updated.Data || changed.Members[0].VaultKey != updated.Members[0].VaultKey {
		t.Fatal("Member password change modified ciphertext or wrapped vault key")
	}
}

func TestSharedWriteRejectsWrongPasswordWithoutChangingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	shared, err := crypto.EncryptShared([]byte("correct"), "alice", []secret.Secret{secret.New("first", "value")})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := ioutil.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Expected rejected write to panic (existing Write API)")
			}
		}()
		Write(path, []byte("incorrect"), nil)
	}()
	after, err := ioutil.ReadFile(path)
	if err != nil || !bytes.Equal(after, data) {
		t.Fatalf("Invalid-password write changed vault: %v", err)
	}
}

func TestSharedReadRejectsUnknownFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := ioutil.WriteFile(path, []byte(`{"Version":3}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path, []byte("password")); err == nil {
		t.Fatal("Unsupported vault format was not rejected")
	}
}

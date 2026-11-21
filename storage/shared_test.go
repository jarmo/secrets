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

func writeLegacyVault(t *testing.T, path string, password []byte, entries []secret.Secret) []byte {
	t.Helper()
	legacy, err := json.MarshalIndent(crypto.Encrypt(password, entries), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := ioutil.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	return legacy
}

func TestLegacyVaultMigratesOnWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("existing-password")
	original := []secret.Secret{secret.New("first", "value")}
	before := writeLegacyVault(t, path, password, original)
	if _, err := Read(path, password); err != nil {
		t.Fatal(err)
	}
	afterRead, err := ioutil.ReadFile(path)
	if err != nil || !bytes.Equal(before, afterRead) {
		t.Fatalf("Reading a legacy vault changed it: %v", err)
	}
	updated := append(original, secret.New("second", "updated"))
	Write(path, password, updated)
	afterWrite, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if version, err := vaultVersion(afterWrite); err != nil || version != 2 {
		t.Fatalf("Expected v2 after write: %d, %v", version, err)
	}
	opened, err := Read(path, password)
	if err != nil || len(opened) != 2 || opened[0].Id != original[0].Id || opened[1].Value != "updated" {
		t.Fatalf("Migrated vault lost data: %v, %v", opened, err)
	}
}

func TestLegacyFixtureMigratesOnWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	legacy, err := ioutil.ReadFile("storage_test_argon2id_input.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := ioutil.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := Read(path, []byte("secret-password"))
	if err != nil {
		t.Fatal(err)
	}
	Write(path, []byte("secret-password"), entries)
	data, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if version, err := vaultVersion(data); err != nil || version != 2 {
		t.Fatalf("Fixture was not converted to v2: %d, %v", version, err)
	}
	migrated, err := Read(path, []byte("secret-password"))
	if err != nil || len(migrated) != len(entries) {
		t.Fatalf("Migrated fixture could not be read: %v", err)
	}
	for i := range entries {
		if migrated[i] != entries[i] {
			t.Fatalf("Migrated fixture changed secret %d", i)
		}
	}
}

func TestLegacyWriteRejectsWrongPasswordWithoutChangingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	before := writeLegacyVault(t, path, []byte("correct"), []secret.Secret{secret.New("first", "value")})
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Expected rejected write to panic (existing Write API)")
			}
		}()
		Write(path, []byte("incorrect"), nil)
	}()
	after, err := ioutil.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("Wrong-password write changed legacy vault: %v", err)
	}
}

func TestSharedVaultReadWrite(t *testing.T) {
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
	if updated.Version != 2 || updated.Users[0].VaultKey != shared.Users[0].VaultKey {
		t.Fatal("Vault write did not preserve v2 format and user access")
	}
	if stat, err := os.Stat(path); err != nil || stat.Mode().Perm() != 0600 {
		t.Fatalf("Unexpected vault permissions: %v", err)
	}
	opened, err = Read(path, password)
	if err != nil || len(opened) != 2 {
		t.Fatalf("Vault edit lost contents: %v, %v", opened, err)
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

func TestInitializeCreatesEmptySharedVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(path, []byte("password")); err != nil {
		t.Fatal(err)
	}
	contents, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if version, err := vaultVersion(contents); err != nil || version != 2 {
		t.Fatalf("Expected initialized v2 vault: %d, %v", version, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("Unexpected initialized vault permissions: %v", err)
	}
	entries, err := Read(path, []byte("password"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("Cannot unlock empty vault: %v, %v", entries, err)
	}
	if _, err := Read(path, []byte("wrong")); err == nil {
		t.Fatal("Empty vault accepted incorrect password")
	}
	if err := Initialize(path, []byte("another")); !os.IsExist(err) {
		t.Fatalf("Existing vault was not protected from overwrite: %v", err)
	}
	after, _ := ioutil.ReadFile(path)
	if !bytes.Equal(contents, after) {
		t.Fatal("Initialize overwrote existing vault")
	}
}

func TestInitializeRejectsEmptyPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(path, nil); err == nil {
		t.Fatal("Initialize accepted empty password")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Initialize created a vault without password: %v", err)
	}
}

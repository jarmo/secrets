package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

// Independently generated classical-only account and vault fixtures from the
// previous release are retained to verify rejection without rewriting data.
func TestClassicalRecordsRejectedWithoutMigration(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	copyFixture := func(name, dest string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("testdata", "pq-legacy", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		return data
	}
	unchanged := func(path string, before []byte) {
		t.Helper()
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("Record changed: %s (%v)", path, err)
		}
	}
	alicePath := filepath.Join(directory, "alice.json")
	aliceData := copyFixture("alice.json", alicePath)
	var legacy user.User
	if err := json.Unmarshal(aliceData, &legacy); err != nil {
		t.Fatal(err)
	}
	password := []byte("alice-legacy-password")
	if _, err := user.Load(directory, "alice"); err == nil {
		t.Fatal("Legacy account loaded")
	}
	if _, _, err := user.Authenticate(directory, "alice", password); err == nil {
		t.Fatal("Legacy account authenticated")
	}
	if _, err := legacy.Unlock(password); err == nil {
		t.Fatal("Legacy account unlocked")
	}
	if err := user.ChangePassword(directory, "alice", password, []byte("new-password")); err == nil {
		t.Fatal("Legacy account password changed")
	}
	if _, err := crypto.UnlockIdentity(password, legacy.Identity); err == nil {
		t.Fatal("Legacy identity unlocked")
	}
	relabeled := legacy
	relabeled.Version = 2
	if err := relabeled.Validate(); err == nil {
		t.Fatal("Relabeled classical account accepted")
	}
	if err := InitializeForUser(filepath.Join(t.TempDir(), "new.json"), legacy.Identity); err == nil {
		t.Fatal("Legacy identity initialized vault")
	}
	unchanged(alicePath, aliceData)
	if err := user.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	bob, key, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	if names, err := user.List(directory); err != nil || len(names) != 1 || names[0] != "bob" {
		t.Fatalf("Account discovery: %v %v", names, err)
	}
	for _, name := range []string{"personal.json", "shared.json"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault.json")
			original := copyFixture(name, path)
			var shared crypto.Shared
			if err := json.Unmarshal(original, &shared); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(crypto.ValidateShared(shared), crypto.ErrLegacyVault) {
				t.Fatal("Legacy vault validated")
			}
			shared.Version = 3
			if err := crypto.ValidateShared(shared); err == nil {
				t.Fatal("Relabeled classical wrapper accepted")
			}
			_, readErr := ReadForUser(path, key)
			_, listErr := ListUsersForUser(path, directory, key)
			for _, err := range []error{readErr, listErr, CanAccessForUser(path, key), WriteForUser(path, key, nil), AssociateUserForUser(path, key, bob.Identity), RemoveUserForUser(path, directory, "alice", key)} {
				if !errors.Is(err, crypto.ErrLegacyVault) {
					t.Fatalf("Expected legacy vault rejection: %v", err)
				}
			}
			unchanged(path, original)
		})
	}
	hybridPath := filepath.Join(t.TempDir(), "hybrid.json")
	if err := InitializeForUser(hybridPath, bob.Identity); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(hybridPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(hybridPath, key, legacy.Identity); err == nil {
		t.Fatal("Classical identity added to hybrid vault")
	}
	unchanged(hybridPath, before)
	if _, err := ReadForUser(hybridPath, key); err != nil {
		t.Fatal(err)
	}
	unchanged(hybridPath, before)
}

// The hybrid fixtures are independently encoded using OpenSSL ML-KEM-1024,
// X25519, libsodium secretbox, Argon2id and AES-GCM with the v2/v3 wire format.
// This prevents a coordinated change to encryption and decryption from masking
// a compatibility regression in records written before migration removal.
func TestExistingHybridWireFormat(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	copyFixture := func(name, dest string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("testdata", "pq-hybrid", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		return data
	}
	accountPath := filepath.Join(directory, "fixture.json")
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	accountBytes := copyFixture("fixture.json", accountPath)
	vaultBytes := copyFixture("vault.json", vaultPath)
	account, key, err := user.Authenticate(directory, "fixture", []byte("fixture-hybrid-password"))
	if err != nil {
		t.Fatal(err)
	}
	passkeyBytes, err := os.ReadFile(filepath.Join("testdata", "pq-hybrid", "passkey.json"))
	if err != nil {
		t.Fatal(err)
	}
	var passkey user.Passkey
	if err := json.Unmarshal(passkeyBytes, &passkey); err != nil {
		t.Fatal(err)
	}
	store := user.PasskeyStore{Directory: directory, Origin: "https://secrets.example.com"}
	passkeyKey, err := store.Unlock(account, passkey, bytes.Repeat([]byte{0x42}, 32))
	if err != nil || !key.Equal(passkeyKey) {
		t.Fatalf("Hybrid passkey failed: %v", err)
	}
	for _, private := range []*crypto.IdentityPrivateKey{key, passkeyKey} {
		entries, err := ReadForUser(vaultPath, private)
		if err != nil || len(entries) != 1 || entries[0].Name != "fixture-secret" || entries[0].Value != "hybrid fixture value" {
			t.Fatalf("Hybrid vault failed: %v %v", entries, err)
		}
	}
	for path, before := range map[string][]byte{accountPath: accountBytes, vaultPath: vaultBytes} {
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("Read changed %s: %v", path, err)
		}
	}
}

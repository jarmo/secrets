package storage

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/secret"
)

func TestRemoveUserRotatesVaultKeyAndPreservesOthers(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	keys := make(map[string][]byte)
	for _, username := range []string{"alice", "bob", "carol"} {
		password := []byte(username + "-password")
		if err := user.Register(directory, username, password); err != nil {
			t.Fatal(err)
		}
		_, key, err := user.Authenticate(directory, username, password)
		if err != nil {
			t.Fatal(err)
		}
		keys[username] = key.Bytes()
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	vaultPassword := []byte("original-vault-password")
	if err := Initialize(vaultPath, vaultPassword); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "bob", "carol"} {
		record, err := user.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(vaultPath, vaultPassword, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	entries := []secret.Secret{secret.New("service", "private-token")}
	Write(vaultPath, vaultPassword, entries)
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var before crypto.Shared
	if err := json.Unmarshal(original, &before); err != nil {
		t.Fatal(err)
	}

	users, err := ListUsers(vaultPath, directory, vaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 4 || !users[0].PasswordBased || users[0].Name != "owner" || users[1].Name != "alice" || users[2].Name != "bob" || users[3].Name != "carol" {
		t.Fatalf("Unexpected vault users: %+v", users)
	}
	if err := RemoveUser(vaultPath, directory, "bob", vaultPassword); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var after crypto.Shared
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, data) || before.Data == after.Data || before.Nonce == after.Nonce || len(after.Users) != 3 {
		t.Fatal("Vault was not reencrypted on user removal")
	}
	for _, username := range []string{"alice", "carol"} {
		privateKey, err := userKeyFromBytes(keys[username])
		if err != nil {
			t.Fatal(err)
		}
		opened, err := ReadForUser(vaultPath, privateKey)
		if err != nil || len(opened) != 1 || opened[0].Value != entries[0].Value {
			t.Fatalf("Remaining user %s lost access: %v", username, err)
		}
	}
	bobKey, err := userKeyFromBytes(keys["bob"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Removed user still decrypts current vault")
	}
	if originalEntries, err := Read(vaultPath, vaultPassword); err != nil || len(originalEntries) != 1 {
		t.Fatalf("Vault password access was lost: %v", err)
	}
	if _, err := crypto.DecryptSharedForUser(bobKey, after); err == nil {
		t.Fatal("Old user key decrypts rotated vault")
	}
	if bytes.Contains(data, []byte(`"bob"`)) || bytes.Contains(data, []byte(`"alice"`)) {
		t.Fatal("Vault file exposes global user names")
	}
	users, err = ListUsers(vaultPath, directory, vaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 || users[1].Name != "alice" || users[2].Name != "carol" {
		t.Fatalf("Unexpected users after removal: %+v", users)
	}
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUser(vaultPath, vaultPassword, bob.Identity); err != nil {
		t.Fatal(err)
	}
	if opened, err := ReadForUser(vaultPath, bobKey); err != nil || len(opened) != 1 {
		t.Fatalf("User cannot be granted access again: %v", err)
	}
}

func TestRemoveUserRejectsInvalidOperationsWithoutChangingVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	if err := Initialize(vaultPath, []byte("correct-password")); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "bob"} {
		record, err := user.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(vaultPath, []byte("correct-password"), record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	original, _ := os.ReadFile(vaultPath)
	for _, tc := range []struct {
		name, username string
		password       []byte
		setup          func() error
	}{
		{"incorrect vault password", "bob", []byte("wrong"), nil},
		{"unknown user", "unknown", []byte("correct-password"), nil},
		{"missing remaining identity", "bob", []byte("correct-password"), func() error {
			return os.Rename(filepath.Join(directory, "alice.json"), filepath.Join(directory, "alice.backup"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setup != nil {
				if err := tc.setup(); err != nil {
					t.Fatal(err)
				}
				defer os.Rename(filepath.Join(directory, "alice.backup"), filepath.Join(directory, "alice.json"))
			}
			if err := RemoveUser(vaultPath, directory, tc.username, tc.password); err == nil {
				t.Fatal("Invalid removal succeeded")
			}
			current, _ := os.ReadFile(vaultPath)
			if !bytes.Equal(original, current) {
				t.Fatal("Failed removal modified vault")
			}
		})
	}
	if _, err := ListUsers(vaultPath, directory, []byte("incorrect")); err == nil {
		t.Fatal("Vault users disclosed without authentication")
	}
}

func TestListUsersWithoutAccountsOrLegacyVault(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(vaultPath, []byte("password")); err != nil {
		t.Fatal(err)
	}
	users, err := ListUsers(vaultPath, filepath.Join(t.TempDir(), "missing"), []byte("password"))
	if err != nil || len(users) != 1 || users[0].Name != "owner" {
		t.Fatalf("Expected only password-based owner: %+v, %v", users, err)
	}
	legacyPath := filepath.Join(t.TempDir(), "legacy.json")
	writeLegacyVault(t, legacyPath, []byte("password"), nil)
	if _, err := ListUsers(legacyPath, filepath.Join(t.TempDir(), "missing"), []byte("password")); err == nil || !strings.Contains(err.Error(), "converted") {
		t.Fatalf("Expected legacy vault to require conversion: %v", err)
	}
}

func userKeyFromBytes(data []byte) (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(data)
}

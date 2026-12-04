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
	entries := []secret.Secret{secret.New("service", "private-token")}
	if err := WriteForUser(vaultPath, aliceKey, entries); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var before crypto.Shared
	if err := json.Unmarshal(original, &before); err != nil {
		t.Fatal(err)
	}

	users, err := ListUsersForUser(vaultPath, directory, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 || users[0].Name != "alice" || users[1].Name != "bob" || users[2].Name != "carol" {
		t.Fatalf("Unexpected vault users: %+v", users)
	}
	if err := RemoveUserForUser(vaultPath, directory, "BoB", aliceKey); err != nil {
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
	if bytes.Equal(original, data) || before.Data == after.Data || before.Nonce == after.Nonce || len(after.Users) != 2 {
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
	if _, err := crypto.DecryptSharedForUser(bobKey, after); err == nil {
		t.Fatal("Old user key decrypts rotated vault")
	}
	if bytes.Contains(data, []byte(`"bob"`)) || bytes.Contains(data, []byte(`"alice"`)) {
		t.Fatal("Vault file exposes global user names")
	}
	users, err = ListUsersForUser(vaultPath, directory, aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 || users[0].Name != "alice" || users[1].Name != "carol" {
		t.Fatalf("Unexpected users after removal: %+v", users)
	}
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, aliceKey, bob.Identity); err != nil {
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
	original, _ := os.ReadFile(vaultPath)
	for _, tc := range []struct {
		name, username string
		key            *crypto.IdentityPrivateKey
		setup          func() error
	}{
		{"missing user key", "bob", nil, nil},
		{"unknown user", "unknown", aliceKey, nil},
		{"missing remaining identity", "bob", aliceKey, func() error {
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
			if err := RemoveUserForUser(vaultPath, directory, tc.username, tc.key); err == nil {
				t.Fatal("Invalid removal succeeded")
			}
			current, _ := os.ReadFile(vaultPath)
			if !bytes.Equal(original, current) {
				t.Fatal("Failed removal modified vault")
			}
		})
	}
	if _, err := ListUsersForUser(vaultPath, directory, nil); err == nil {
		t.Fatal("Vault users disclosed without authentication")
	}
}

func userKeyFromBytes(data []byte) (*crypto.IdentityPrivateKey, error) {
	return crypto.NewIdentityPrivateKey(data)
}

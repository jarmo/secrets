package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/user"
)

func TestLegacyVaultsRejectedWithoutModification(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, name := range []string{"alice", "bob"} {
		if err := user.Register(directory, name, []byte(name+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, key, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(path, alice.Identity); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("test", "value")}
	if err := WriteForUser(path, key, entries); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		t.Fatal(err)
	}
	// CLI 7.x emitted these empty placeholders even for migrated user-only vaults.
	type oldRecipient struct {
		crypto.SharedUser
		PublicKey  string
		PrivateKey crypto.Encrypted
	}
	old := struct {
		Version     int
		Data, Nonce string
		Users       []oldRecipient
	}{shared.Version, shared.Data, shared.Nonce, []oldRecipient{{SharedUser: shared.Users[0]}}}
	// Marshal the old on-disk shape, including the empty password fields.
	compatible, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, compatible, 0600); err != nil {
		t.Fatal(err)
	}
	if opened, err := ReadForUser(path, key); err != nil || len(opened) != 1 || opened[0] != entries[0] {
		t.Fatalf("Existing user-only vault with legacy placeholders lost access: %v %v", opened, err)
	}
	legacy, err := os.ReadFile("storage_test_argon2id_input.json")
	if err != nil {
		t.Fatal(err)
	}
	passwordRecipient := oldRecipient{SharedUser: crypto.SharedUser{Name: "owner", VaultKey: shared.Users[0].VaultKey}, PublicKey: alice.Identity.PublicKey, PrivateKey: alice.Identity.PrivateKey}
	old.Users = append(old.Users, passwordRecipient)
	mixed, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Users = []oldRecipient{passwordRecipient}
	passwordOnly, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{"original": legacy, "mixed password recipients": mixed, "password-only recipients": passwordOnly} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, contents, 0600); err != nil {
				t.Fatal(err)
			}
			_, readErr := ReadForUser(path, key)
			_, listErr := ListUsersForUser(path, directory, key)
			for _, err := range []error{readErr, listErr, CanAccessForUser(path, key), WriteForUser(path, key, nil), AssociateUserForUser(path, key, bob.Identity), RemoveUserForUser(path, directory, "bob", key), DestroyUser([]string{path}, directory, "bob", key)} {
				if !errors.Is(err, crypto.ErrLegacyVault) {
					t.Fatalf("Expected legacy rejection, got %v", err)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, contents) {
				t.Fatal("Rejected operation changed legacy vault")
			}
			if _, err := user.Load(directory, "bob"); err != nil {
				t.Fatal("Rejected destroy removed account", err)
			}
		})
	}
}

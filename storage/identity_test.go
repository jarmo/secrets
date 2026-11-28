package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/secret"
)

func TestUserIdentityWorksAcrossVaultsAndPasswordChanges(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := user.Register(directory, "bob", []byte("bob-old-password")); err != nil {
		t.Fatal(err)
	}
	if err := user.Register(directory, "carol", []byte("carol-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-old-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, carolKey, err := user.Authenticate(directory, "carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}

	production := filepath.Join(t.TempDir(), "production.json")
	development := filepath.Join(t.TempDir(), "development.json")
	for _, vaultPath := range []string{production, development} {
		if err := Initialize(vaultPath, []byte("initial-vault-password")); err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(vaultPath, []byte("initial-vault-password"), bob.Identity); err != nil {
			t.Fatal(err)
		}
		if err := WriteForUser(vaultPath, bobKey, []secret.Secret{secret.New("entry", filepath.Base(vaultPath))}); err != nil {
			t.Fatal(err)
		}
		entries, err := ReadForUser(vaultPath, bobKey)
		if err != nil || len(entries) != 1 || entries[0].Value != filepath.Base(vaultPath) {
			t.Fatalf("User cannot access their vault: %v, %v", entries, err)
		}
		if _, err := ReadForUser(vaultPath, carolKey); err == nil {
			t.Fatal("Unauthorized user accessed a vault")
		}
		if entries, err := Read(vaultPath, []byte("initial-vault-password")); err != nil || len(entries) != 1 {
			t.Fatalf("Existing password access was broken: %v, %v", entries, err)
		}
	}

	if err := user.ChangePassword(directory, "bob", []byte("bob-old-password"), []byte("bob-new-password")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := user.Authenticate(directory, "bob", []byte("bob-old-password")); err == nil {
		t.Fatal("Old global password still works")
	}
	_, newKey, err := user.Authenticate(directory, "bob", []byte("bob-new-password"))
	if err != nil {
		t.Fatal(err)
	}
	for _, vaultPath := range []string{production, development} {
		if entries, err := ReadForUser(vaultPath, newKey); err != nil || len(entries) != 1 {
			t.Fatalf("Password change lost access to %s: %v", vaultPath, err)
		}
	}
}

func TestUserAssociationDoesNotExposeGlobalIdentityOrRewriteVaultContents(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := user.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	var names []string
	for _, path := range []string{first, second} {
		if err := Initialize(path, []byte("vault-password")); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(path)
		var original crypto.Shared
		if err := json.Unmarshal(before, &original); err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(path, []byte("vault-password"), alice.Identity); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(after, []byte(`"alice"`)) || bytes.Contains(after, []byte(alice.Identity.PublicKey)) {
			t.Fatal("Vault exposed global username or reusable public key")
		}
		var updated crypto.Shared
		if err := json.Unmarshal(after, &updated); err != nil {
			t.Fatal(err)
		}
		if updated.Data != original.Data || updated.Nonce != original.Nonce || len(updated.Users) != 2 {
			t.Fatal("Adding identity changed vault contents or lost legacy access")
		}
		names = append(names, updated.Users[1].Name)
		if _, err := ReadForUser(path, aliceKey); err != nil {
			t.Fatal(err)
		}
		if err := AssociateUser(path, []byte("vault-password"), alice.Identity); err == nil {
			t.Fatal("Duplicate vault association was accepted")
		}
		stillSame, _ := os.ReadFile(path)
		if !bytes.Equal(after, stillSame) {
			t.Fatal("Duplicate association modified vault")
		}
	}
	if names[0] == names[1] || !strings.HasPrefix(names[0], "user-") {
		t.Fatal("Identity identifiers are linkable across vaults")
	}
}

func TestAssociateUserConvertsLegacyVaultAndRejectsInvalidPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := user.Register(directory, "bob", []byte("user-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := user.Authenticate(directory, "bob", []byte("user-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "legacy.json")
	entries := []secret.Secret{secret.New("api", "token")}
	before := writeLegacyVault(t, vaultPath, []byte("legacy-password"), entries)
	if err := AssociateUser(vaultPath, []byte("wrong"), bob.Identity); err == nil {
		t.Fatal("Wrong legacy password granted access")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("Failed association modified the legacy vault")
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("A user accessed a legacy vault before conversion")
	}
	if err := AssociateUser(vaultPath, []byte("legacy-password"), bob.Identity); err != nil {
		t.Fatal(err)
	}
	converted, _ := os.ReadFile(vaultPath)
	if version, err := vaultVersion(converted); err != nil || version != 2 {
		t.Fatal("Legacy vault was not converted")
	}
	opened, err := ReadForUser(vaultPath, bobKey)
	if err != nil || len(opened) != 1 || opened[0] != entries[0] {
		t.Fatalf("Legacy conversion lost entries: %v, %v", opened, err)
	}
	if oldEntries, err := Read(vaultPath, []byte("legacy-password")); err != nil || len(oldEntries) != 1 {
		t.Fatalf("Legacy password stopped working: %v", err)
	}
}

func TestUnauthorizedUserWriteDoesNotModifyVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(vaultPath, []byte("vault-password")); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUser(vaultPath, []byte("vault-password"), alice.Identity); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(vaultPath)
	if err := WriteForUser(vaultPath, bobKey, []secret.Secret{secret.New("bad", "data")}); err == nil {
		t.Fatal("Unauthorized user wrote to vault")
	}
	if err := WriteForUser(vaultPath, nil, nil); err == nil {
		t.Fatal("Nil private key was accepted")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("Failed user write modified vault")
	}
	if _, err := ReadForUser(vaultPath, aliceKey); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedIdentityUserAccessIsRejected(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := user.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(vaultPath, []byte("vault-password")); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUser(vaultPath, []byte("vault-password"), bob.Identity); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		modify func(*crypto.Shared)
	}{
		{"invalid user key", func(s *crypto.Shared) { s.Users[1].VaultKey = "invalid" }},
		{"invalid identifier", func(s *crypto.Shared) { s.Users[1].Name = "user-broken" }},
		{"private key in global record", func(s *crypto.Shared) { s.Users[1].PrivateKey = s.Users[0].PrivateKey }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var shared crypto.Shared
			if err := json.Unmarshal(original, &shared); err != nil {
				t.Fatal(err)
			}
			tc.modify(&shared)
			corrupted, _ := json.Marshal(shared)
			if err := os.WriteFile(vaultPath, corrupted, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadForUser(vaultPath, bobKey); err == nil {
				t.Fatal("Malformed user record unlocked the vault")
			}
			if err := AssociateUser(vaultPath, []byte("vault-password"), bob.Identity); err == nil {
				t.Fatal("Malformed user record was accepted")
			}
			after, _ := os.ReadFile(vaultPath)
			if !bytes.Equal(after, corrupted) {
				t.Fatal("Failed operation modified malformed vault")
			}
		})
	}
}

package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/member"
	"github.com/jarmo/secrets/secret"
)

func TestMemberIdentityWorksAcrossVaultsAndPasswordChanges(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "bob", []byte("bob-old")); err != nil {
		t.Fatal(err)
	}
	if err := member.Register(directory, "carol", []byte("carol-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-old"))
	if err != nil {
		t.Fatal(err)
	}
	_, carolKey, err := member.Authenticate(directory, "carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}

	production := filepath.Join(t.TempDir(), "production.json")
	development := filepath.Join(t.TempDir(), "development.json")
	for _, vaultPath := range []string{production, development} {
		if err := Initialize(vaultPath, []byte("initial-vault-password")); err != nil {
			t.Fatal(err)
		}
		if err := AssociateMember(vaultPath, []byte("initial-vault-password"), bob.Identity); err != nil {
			t.Fatal(err)
		}
		if err := WriteForMember(vaultPath, bobKey, []secret.Secret{secret.New("entry", filepath.Base(vaultPath))}); err != nil {
			t.Fatal(err)
		}
		entries, err := ReadForMember(vaultPath, bobKey)
		if err != nil || len(entries) != 1 || entries[0].Value != filepath.Base(vaultPath) {
			t.Fatalf("Member cannot access their vault: %v, %v", entries, err)
		}
		if _, err := ReadForMember(vaultPath, carolKey); err == nil {
			t.Fatal("Unauthorized member accessed a vault")
		}
		if entries, err := Read(vaultPath, []byte("initial-vault-password")); err != nil || len(entries) != 1 {
			t.Fatalf("Existing password access was broken: %v, %v", entries, err)
		}
	}

	if err := member.ChangePassword(directory, "bob", []byte("bob-old"), []byte("bob-new")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := member.Authenticate(directory, "bob", []byte("bob-old")); err == nil {
		t.Fatal("Old global password still works")
	}
	_, newKey, err := member.Authenticate(directory, "bob", []byte("bob-new"))
	if err != nil {
		t.Fatal(err)
	}
	for _, vaultPath := range []string{production, development} {
		if entries, err := ReadForMember(vaultPath, newKey); err != nil || len(entries) != 1 {
			t.Fatalf("Password change lost access to %s: %v", vaultPath, err)
		}
	}
}

func TestMemberAssociationDoesNotExposeGlobalIdentityOrRewriteVaultContents(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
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
		if err := AssociateMember(path, []byte("vault-password"), alice.Identity); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(after, []byte("alice")) || bytes.Contains(after, []byte(alice.Identity.PublicKey)) {
			t.Fatal("Vault exposed global username or reusable public key")
		}
		var updated crypto.Shared
		if err := json.Unmarshal(after, &updated); err != nil {
			t.Fatal(err)
		}
		if updated.Data != original.Data || updated.Nonce != original.Nonce || len(updated.Members) != 2 {
			t.Fatal("Adding identity changed vault contents or lost legacy access")
		}
		names = append(names, updated.Members[1].Name)
		if _, err := ReadForMember(path, aliceKey); err != nil {
			t.Fatal(err)
		}
		if err := AssociateMember(path, []byte("vault-password"), alice.Identity); err == nil {
			t.Fatal("Duplicate vault association was accepted")
		}
		stillSame, _ := os.ReadFile(path)
		if !bytes.Equal(after, stillSame) {
			t.Fatal("Duplicate association modified vault")
		}
	}
	if names[0] == names[1] || !strings.HasPrefix(names[0], "member-") {
		t.Fatal("Identity identifiers are linkable across vaults")
	}
}

func TestAssociateMemberConvertsLegacyVaultAndRejectsInvalidPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "bob", []byte("member-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := member.Authenticate(directory, "bob", []byte("member-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "legacy.json")
	entries := []secret.Secret{secret.New("api", "token")}
	before := writeLegacyVault(t, vaultPath, []byte("legacy-password"), entries)
	if err := AssociateMember(vaultPath, []byte("wrong"), bob.Identity); err == nil {
		t.Fatal("Wrong legacy password granted access")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("Failed association modified the legacy vault")
	}
	if _, err := ReadForMember(vaultPath, bobKey); err == nil {
		t.Fatal("A member accessed a legacy vault before conversion")
	}
	if err := AssociateMember(vaultPath, []byte("legacy-password"), bob.Identity); err != nil {
		t.Fatal(err)
	}
	converted, _ := os.ReadFile(vaultPath)
	if version, err := vaultVersion(converted); err != nil || version != 2 {
		t.Fatal("Legacy vault was not converted")
	}
	opened, err := ReadForMember(vaultPath, bobKey)
	if err != nil || len(opened) != 1 || opened[0] != entries[0] {
		t.Fatalf("Legacy conversion lost entries: %v, %v", opened, err)
	}
	if oldEntries, err := Read(vaultPath, []byte("legacy-password")); err != nil || len(oldEntries) != 1 {
		t.Fatalf("Legacy password stopped working: %v", err)
	}
}

func TestUnauthorizedMemberWriteDoesNotModifyVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(vaultPath, []byte("vault-password")); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMember(vaultPath, []byte("vault-password"), alice.Identity); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(vaultPath)
	if err := WriteForMember(vaultPath, bobKey, []secret.Secret{secret.New("bad", "data")}); err == nil {
		t.Fatal("Unauthorized member wrote to vault")
	}
	if err := WriteForMember(vaultPath, nil, nil); err == nil {
		t.Fatal("Nil private key was accepted")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("Failed member write modified vault")
	}
	if _, err := ReadForMember(vaultPath, aliceKey); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedIdentityMembershipIsRejected(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(vaultPath, []byte("vault-password")); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMember(vaultPath, []byte("vault-password"), bob.Identity); err != nil {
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
		{"invalid member key", func(s *crypto.Shared) { s.Members[1].VaultKey = "invalid" }},
		{"invalid identifier", func(s *crypto.Shared) { s.Members[1].Name = "member-broken" }},
		{"private key in global record", func(s *crypto.Shared) { s.Members[1].PrivateKey = s.Members[0].PrivateKey }},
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
			if _, err := ReadForMember(vaultPath, bobKey); err == nil {
				t.Fatal("Malformed member record unlocked the vault")
			}
			if err := AssociateMember(vaultPath, []byte("vault-password"), bob.Identity); err == nil {
				t.Fatal("Malformed member record was accepted")
			}
			after, _ := os.ReadFile(vaultPath)
			if !bytes.Equal(after, corrupted) {
				t.Fatal("Failed operation modified malformed vault")
			}
		})
	}
}

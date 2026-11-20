package storage

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/member"
	"github.com/jarmo/secrets/secret"
)

func TestInitializeForMemberCreatesMemberOnlyVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForMember(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		t.Fatal(err)
	}
	if shared.Version != 2 || len(shared.Members) != 1 || shared.Members[0].PublicKey != "" || shared.Members[0].PrivateKey.Data != "" {
		t.Fatalf("New vault contains password-based access: %+v", shared.Members)
	}
	if _, err := Read(vaultPath, []byte("alice-password")); err == nil {
		t.Fatal("Global member password was accepted as a vault password")
	}
	if secrets, err := ReadForMember(vaultPath, aliceKey); err != nil || len(secrets) != 0 {
		t.Fatalf("Member could not open empty vault: %+v %v", secrets, err)
	}
	if err := InitializeForMember(vaultPath, alice.Identity); !os.IsExist(err) {
		t.Fatalf("Existing vault was overwritten: %v", err)
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(data, unchanged) {
		t.Fatal("Second initialization modified vault")
	}
	if err := InitializeForMember(filepath.Join(t.TempDir(), "invalid.json"), crypto.Identity{}); err == nil {
		t.Fatal("Invalid identity created a vault")
	}
}

func TestAddingFirstMemberRetiresLegacyPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "legacy.json")
	entries := []secret.Secret{secret.New("api", "sensitive")}
	original := writeLegacyVault(t, vaultPath, []byte("legacy-password"), entries)
	if err := AssociateMemberRetiringPasswords(vaultPath, directory, []byte("wrong-password"), alice.Identity); err == nil {
		t.Fatal("Wrong password granted access")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(original, unchanged) {
		t.Fatal("Failed addition modified vault")
	}
	if err := AssociateMemberRetiringPasswords(vaultPath, directory, []byte("legacy-password"), alice.Identity); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(vaultPath, []byte("legacy-password")); err == nil {
		t.Fatal("Legacy password still opens vault")
	}
	opened, err := ReadForMember(vaultPath, aliceKey)
	if err != nil || len(opened) != 1 || opened[0] != entries[0] {
		t.Fatalf("Migration lost secrets: %+v %v", opened, err)
	}
}

func TestAddingMemberRetiresPasswordAndPreservesExistingMembers(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "carol"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("old-shared-password")
	if err := Initialize(vaultPath, password); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("service", "secret")}
	Write(vaultPath, password, entries)
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	carol, carolKey, err := member.Authenticate(directory, "carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a vault shared before automatic password retirement was introduced.
	if err := AssociateMember(vaultPath, password, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMember(vaultPath, password, bob.Identity); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(vaultPath)
	if err := AssociateMemberForMemberRetiringPasswords(vaultPath, directory, aliceKey, carol.Identity); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(vaultPath)
	if bytes.Equal(before, after) {
		t.Fatal("Member addition did not rotate the vault")
	}
	if _, err := Read(vaultPath, password); err == nil {
		t.Fatal("Old vault password retained access")
	}
	for _, recipient := range []struct {
		name       string
		privateKey *ecdh.PrivateKey
	}{
		{"alice", aliceKey},
		{"bob", bobKey},
		{"carol", carolKey},
	} {
		opened, err := ReadForMember(vaultPath, recipient.privateKey)
		if err != nil || len(opened) != 1 || opened[0] != entries[0] {
			t.Fatalf("%s lost access: %+v %v", recipient.name, opened, err)
		}
	}
	members, err := ListMembersForMember(vaultPath, directory, aliceKey)
	if err != nil || len(members) != 3 {
		t.Fatalf("Unexpected members: %+v %v", members, err)
	}
	for _, existing := range members {
		if existing.PasswordBased {
			t.Fatal("Password-based recipient was not removed")
		}
	}
}

func TestFailedPasswordRetirementPreservesVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "carol", "mallory"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("old-password")
	if err := Initialize(vaultPath, password); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "bob"} {
		record, err := member.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateMember(vaultPath, password, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	carol, _, err := member.Authenticate(directory, "carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, malloryKey, err := member.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(vaultPath)
	if err := AssociateMemberForMemberRetiringPasswords(vaultPath, directory, malloryKey, carol.Identity); err == nil {
		t.Fatal("Unauthorized account added member")
	}
	if err := os.Rename(filepath.Join(directory, "bob.json"), filepath.Join(directory, "bob.bak")); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMemberRetiringPasswords(vaultPath, directory, password, carol.Identity); err == nil {
		t.Fatal("Missing recipient account did not block rotation")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("Failed membership changes modified vault")
	}
}

func TestAddingMemberToPasswordVaultRetiresPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("vault-password")
	if err := Initialize(vaultPath, password); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("api", "token")}
	Write(vaultPath, password, entries)
	before, _ := os.ReadFile(vaultPath)
	if err := AssociateMemberRetiringPasswords(vaultPath, directory, password, bob.Identity); err != nil {
		t.Fatal(err)
	}
	updated, _ := os.ReadFile(vaultPath)
	if bytes.Equal(before, updated) {
		t.Fatal("Adding member did not replace the vault")
	}
	if _, err := Read(vaultPath, password); err == nil {
		t.Fatal("Original vault password still opens the vault")
	}
	if found, err := ReadForMember(vaultPath, bobKey); err != nil || len(found) != 1 || found[0] != entries[0] {
		t.Fatalf("New member cannot open vault: %+v %v", found, err)
	}
}

func TestExistingMemberCanRetirePasswordWithoutAddingAnAccount(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("old-password")
	if err := Initialize(vaultPath, password); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMember(vaultPath, password, alice.Identity); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(vaultPath)
	if err := AssociateMemberForMemberRetiringPasswords(vaultPath, directory, aliceKey, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(vaultPath, password); err == nil {
		t.Fatal("Original password still opens vault")
	}
	if _, err := ReadForMember(vaultPath, aliceKey); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(vaultPath)
	if bytes.Equal(after, before) {
		t.Fatal("Existing member did not rotate vault")
	}
	if err := AssociateMemberForMemberRetiringPasswords(vaultPath, directory, aliceKey, alice.Identity); err == nil {
		t.Fatal("Duplicate membership was accepted without a legacy password")
	}
	unchanged, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(after, unchanged) {
		t.Fatal("Duplicate addition modified vault")
	}
}

func TestMemberOnlyVaultAddsAnotherMemberWithoutRotatingContents(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, name := range []string{"alice", "bob"} {
		if err := member.Register(directory, name, []byte(name+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForMember(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("name", "value")}
	if err := WriteForMember(vaultPath, aliceKey, entries); err != nil {
		t.Fatal(err)
	}
	beforeData, _ := os.ReadFile(vaultPath)
	var before crypto.Shared
	if err := json.Unmarshal(beforeData, &before); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMemberForMemberRetiringPasswords(vaultPath, directory, aliceKey, bob.Identity); err != nil {
		t.Fatal(err)
	}
	updatedData, _ := os.ReadFile(vaultPath)
	var after crypto.Shared
	if err := json.Unmarshal(updatedData, &after); err != nil {
		t.Fatal(err)
	}
	if before.Data != after.Data || before.Nonce != after.Nonce || len(after.Members) != 2 {
		t.Fatal("Adding to a member-only vault unnecessarily rotated its encryption key")
	}
	if opened, err := ReadForMember(vaultPath, bobKey); err != nil || len(opened) != 1 || opened[0] != entries[0] {
		t.Fatalf("Bob cannot open member-only vault: %+v %v", opened, err)
	}
}

package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/member"
	"github.com/jarmo/secrets/secret"
)

func TestRemoveVaultPasswordRotatesKeyAndPreservesMemberAccess(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	keys := make(map[string][]byte)
	for _, username := range []string{"alice", "bob"} {
		password := []byte(username + "-password")
		if err := member.Register(directory, username, password); err != nil {
			t.Fatal(err)
		}
		_, privateKey, err := member.Authenticate(directory, username, password)
		if err != nil {
			t.Fatal(err)
		}
		keys[username] = privateKey.Bytes()
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	vaultPassword := []byte("original-vault-password")
	if err := Initialize(vaultPath, vaultPassword); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("service", "sensitive-value")}
	Write(vaultPath, vaultPassword, entries)
	for _, username := range []string{"alice", "bob"} {
		record, err := member.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateMember(vaultPath, vaultPassword, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	beforeBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var before crypto.Shared
	if err := json.Unmarshal(beforeBytes, &before); err != nil {
		t.Fatal(err)
	}
	aliceKey, err := memberKeyFromBytes(keys["alice"])
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveVaultPasswordForMember(vaultPath, directory, aliceKey); err != nil {
		t.Fatal(err)
	}
	afterBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var after crypto.Shared
	if err := json.Unmarshal(afterBytes, &after); err != nil {
		t.Fatal(err)
	}
	if before.Data == after.Data || before.Nonce == after.Nonce || len(after.Members) != 2 {
		t.Fatalf("Vault was not reencrypted without password recipients: %+v", after.Members)
	}
	for _, recipient := range after.Members {
		if recipient.PublicKey != "" || recipient.PrivateKey.Data != "" {
			t.Fatal("Password-based recipient remains in the vault")
		}
	}
	if _, err := Read(vaultPath, vaultPassword); err == nil {
		t.Fatal("Original vault password still decrypts the current vault")
	}
	if _, err := crypto.DecryptShared(vaultPassword, before); err != nil {
		t.Fatalf("Previous vault snapshot could not be decrypted: %v", err)
	}
	for _, username := range []string{"alice", "bob"} {
		privateKey, err := memberKeyFromBytes(keys[username])
		if err != nil {
			t.Fatal(err)
		}
		opened, err := ReadForMember(vaultPath, privateKey)
		if err != nil || len(opened) != 1 || opened[0] != entries[0] {
			t.Fatalf("Member %s lost access: %v", username, err)
		}
	}
	members, err := ListMembersForMember(vaultPath, directory, aliceKey)
	if err != nil || len(members) != 2 || members[0].PasswordBased || members[1].PasswordBased {
		t.Fatalf("Expected only global members: %+v, %v", members, err)
	}
	if err := RemoveVaultPasswordForMember(vaultPath, directory, aliceKey); err == nil {
		t.Fatal("Retired password credential twice")
	}
	unchanged, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(afterBytes, unchanged) {
		t.Fatalf("Failed operation modified vault: %v", err)
	}
	if err := WriteForMember(vaultPath, aliceKey, []secret.Secret{secret.New("new", "value")}); err != nil {
		t.Fatal(err)
	}
	bobKey, err := memberKeyFromBytes(keys["bob"])
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ReadForMember(vaultPath, bobKey); err != nil || len(result) != 1 || result[0].Value != "value" {
		t.Fatalf("Member edits stopped working after rotation: %v", err)
	}
	if err := RemoveMemberForMember(vaultPath, directory, "bob", aliceKey); err != nil {
		t.Fatalf("Member removal stopped working after password retirement: %v", err)
	}
	if _, err := ReadForMember(vaultPath, bobKey); err == nil {
		t.Fatal("Revoked member still decrypts vault")
	}
	if _, err := ReadForMember(vaultPath, aliceKey); err != nil {
		t.Fatalf("Remaining member lost access: %v", err)
	}
}

func TestRemoveVaultPasswordFailureDoesNotChangeVault(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "production.json")
	if err := Initialize(vaultPath, []byte("original-password")); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "bob"} {
		record, err := member.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateMember(vaultPath, []byte("original-password"), record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	_, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	_, malloryKey, err := member.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveVaultPasswordForMember(vaultPath, directory, malloryKey); err == nil {
		t.Fatal("Unauthorized member removed vault password")
	}
	if err := os.Rename(filepath.Join(directory, "bob.json"), filepath.Join(directory, "bob.backup")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVaultPasswordForMember(vaultPath, directory, aliceKey); err == nil {
		t.Fatal("Vault password removed despite unresolved member")
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("Failed vault password removal changed vault: %v", err)
	}
	if _, err := Read(vaultPath, []byte("original-password")); err != nil {
		t.Fatalf("Failed operation broke old password: %v", err)
	}
}

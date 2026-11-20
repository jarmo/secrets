package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/member"
	"github.com/jarmo/secrets/secret"
)

func TestMemberCredentialsManageVaultWithoutOriginalPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "carol", "mallory"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	vaultPassword := []byte("original-vault-password")
	if err := Initialize(vaultPath, vaultPassword); err != nil {
		t.Fatal(err)
	}
	alice, err := member.Load(directory, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateMember(vaultPath, vaultPassword, alice.Identity); err != nil {
		t.Fatal(err)
	}
	_, aliceKey, err := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"bob", "carol"} {
		record, err := member.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateMemberForMember(vaultPath, aliceKey, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	members, err := ListMembersForMember(vaultPath, directory, aliceKey)
	if err != nil || len(members) != 4 {
		t.Fatalf("Unexpected member list: %+v, %v", members, err)
	}
	if members[0].Name != "owner" || !members[0].PasswordBased || members[1].Name != "alice" || members[2].Name != "bob" || members[3].Name != "carol" {
		t.Fatalf("Unexpected members: %+v", members)
	}
	entries := []secret.Secret{secret.New("service", "token")}
	if err := WriteForMember(vaultPath, aliceKey, entries); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveMemberForMember(vaultPath, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, updated) {
		t.Fatal("Member removal did not rotate the vault")
	}
	for _, username := range []string{"alice", "carol"} {
		_, key, err := member.Authenticate(directory, username, []byte(username+"-password"))
		if err != nil {
			t.Fatal(err)
		}
		secrets, err := ReadForMember(vaultPath, key)
		if err != nil || len(secrets) != 1 || secrets[0].Value != "token" {
			t.Fatalf("Member %s lost access: %v", username, err)
		}
	}
	_, bobKey, err := member.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForMember(vaultPath, bobKey); err == nil {
		t.Fatal("Removed member still has access")
	}
	if secrets, err := Read(vaultPath, vaultPassword); err != nil || len(secrets) != 1 {
		t.Fatalf("Legacy password access was lost: %v", err)
	}
}

func TestMemberManagementRejectsUnauthorizedIdentityWithoutChanges(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := Initialize(vaultPath, []byte("original-password")); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"alice", "bob"} {
		record, _ := member.Load(directory, username)
		if err := AssociateMember(vaultPath, []byte("original-password"), record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	_, unauthorizedKey, err := member.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := member.New("carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateMemberForMember(vaultPath, unauthorizedKey, carol.Identity); err == nil {
		t.Fatal("Unauthorized identity granted vault access")
	}
	if _, err := ListMembersForMember(vaultPath, directory, unauthorizedKey); err == nil {
		t.Fatal("Unauthorized identity listed members")
	}
	if err := RemoveMemberForMember(vaultPath, directory, "bob", unauthorizedKey); err == nil {
		t.Fatal("Unauthorized identity removed a member")
	}
	updated, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(original, updated) {
		t.Fatalf("Unauthorized operation modified vault: %v", err)
	}
}

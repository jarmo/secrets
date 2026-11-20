package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/member"
	"github.com/jarmo/secrets/secret"
)

func TestDestroyMemberRevokesAllVaultsAndDeletesAccount(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "carol"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, _ := member.Authenticate(directory, "alice", []byte("alice-password"))
	bob, bobKey, _ := member.Authenticate(directory, "bob", []byte("bob-password"))
	carol, carolKey, _ := member.Authenticate(directory, "carol", []byte("carol-password"))
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	third := filepath.Join(t.TempDir(), "third.json")
	for _, vaultPath := range []string{first, second, third} {
		if err := InitializeForMember(vaultPath, alice.Identity); err != nil {
			t.Fatal(err)
		}
		if err := WriteForMember(vaultPath, aliceKey, []secret.Secret{secret.New("api", "token")}); err != nil {
			t.Fatal(err)
		}
	}
	for _, vaultPath := range []string{first, second} {
		if err := AssociateMemberForMember(vaultPath, aliceKey, bob.Identity); err != nil {
			t.Fatal(err)
		}
	}
	if err := AssociateMemberForMember(second, aliceKey, carol.Identity); err != nil {
		t.Fatal(err)
	}
	originalFirst, _ := os.ReadFile(first)
	originalThird, _ := os.ReadFile(third)
	if err := DestroyMember([]string{first, second, third, first}, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	if _, err := member.Load(directory, "bob"); !os.IsNotExist(err) {
		t.Fatalf("Bob's account still exists: %v", err)
	}
	for _, vaultPath := range []string{first, second} {
		if _, err := ReadForMember(vaultPath, bobKey); err == nil {
			t.Fatalf("Old Bob key still opens vault %s", vaultPath)
		}
		entries, err := ReadForMember(vaultPath, aliceKey)
		if err != nil || len(entries) != 1 || entries[0].Value != "token" {
			t.Fatalf("Alice lost access to %s: %v", vaultPath, err)
		}
	}
	if entries, err := ReadForMember(second, carolKey); err != nil || len(entries) != 1 {
		t.Fatalf("Carol lost access: %v", err)
	}
	updatedFirst, _ := os.ReadFile(first)
	if bytes.Equal(originalFirst, updatedFirst) {
		t.Fatal("Revocation did not rotate vault encryption")
	}
	updatedThird, _ := os.ReadFile(third)
	if !bytes.Equal(originalThird, updatedThird) {
		t.Fatal("Unrelated vault was modified")
	}
}

func TestDestroyMemberRejectsEmptyVaultConfiguration(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	_, aliceKey, _ := member.Authenticate(directory, "alice", []byte("alice-password"))
	if err := DestroyMember(nil, directory, "bob", aliceKey); err == nil {
		t.Fatal("Account deleted without inspecting configured vaults")
	}
	if _, err := member.Load(directory, "bob"); err != nil {
		t.Fatal(err)
	}
}

func TestDestroyMemberPreflightDoesNotPartiallyModifyVaults(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := member.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, _ := member.Authenticate(directory, "alice", []byte("alice-password"))
	bob, _, _ := member.Authenticate(directory, "bob", []byte("bob-password"))
	_, malloryKey, _ := member.Authenticate(directory, "mallory", []byte("mallory-password"))
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	if err := InitializeForMember(first, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := AssociateMemberForMember(first, aliceKey, bob.Identity); err != nil {
		t.Fatal(err)
	}
	if err := InitializeForMember(second, bob.Identity); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(first)
	if err := DestroyMember([]string{first, second}, directory, "bob", aliceKey); err == nil {
		t.Fatal("Allowed destroy without access to every configured vault")
	}
	if updated, _ := os.ReadFile(first); !bytes.Equal(before, updated) {
		t.Fatal("Failed preflight changed first vault")
	}
	if _, err := member.Load(directory, "bob"); err != nil {
		t.Fatal("Account deleted after failed preflight")
	}
	if err := DestroyMember([]string{first}, directory, "bob", malloryKey); err == nil {
		t.Fatal("Unauthorized actor removed member")
	}
	if err := DestroyMember([]string{first}, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	if err := DestroyMember([]string{second}, directory, "alice", aliceKey); err == nil {
		t.Fatal("Allowed destroying own account")
	}
}

func TestDestroyMemberRefusesLastMember(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "members")
	if err := member.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	if err := member.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, _ := member.Authenticate(directory, "alice", []byte("alice-password"))
	bob, bobKey, _ := member.Authenticate(directory, "bob", []byte("bob-password"))
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForMember(vaultPath, bob.Identity); err != nil {
		t.Fatal(err)
	}
	if err := DestroyMember([]string{vaultPath}, directory, "bob", aliceKey); err == nil {
		t.Fatal("Unrelated member was permitted to remove last member")
	}
	if err := AssociateMemberForMember(vaultPath, bobKey, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := DestroyMember([]string{vaultPath}, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
}

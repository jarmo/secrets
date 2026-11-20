package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/secret"
)

func TestDestroyUserRevokesAllVaultsAndDeletesAccount(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "carol"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, _ := user.Authenticate(directory, "alice", []byte("alice-password"))
	bob, bobKey, _ := user.Authenticate(directory, "bob", []byte("bob-password"))
	carol, carolKey, _ := user.Authenticate(directory, "carol", []byte("carol-password"))
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	third := filepath.Join(t.TempDir(), "third.json")
	for _, vaultPath := range []string{first, second, third} {
		if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
			t.Fatal(err)
		}
		if err := WriteForUser(vaultPath, aliceKey, []secret.Secret{secret.New("api", "token")}); err != nil {
			t.Fatal(err)
		}
	}
	for _, vaultPath := range []string{first, second} {
		if err := AssociateUserForUser(vaultPath, aliceKey, bob.Identity); err != nil {
			t.Fatal(err)
		}
	}
	if err := AssociateUserForUser(second, aliceKey, carol.Identity); err != nil {
		t.Fatal(err)
	}
	originalFirst, _ := os.ReadFile(first)
	originalThird, _ := os.ReadFile(third)
	if err := DestroyUser([]string{first, second, third, first}, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	if _, err := user.Load(directory, "bob"); !os.IsNotExist(err) {
		t.Fatalf("Bob's account still exists: %v", err)
	}
	for _, vaultPath := range []string{first, second} {
		if _, err := ReadForUser(vaultPath, bobKey); err == nil {
			t.Fatalf("Old Bob key still opens vault %s", vaultPath)
		}
		entries, err := ReadForUser(vaultPath, aliceKey)
		if err != nil || len(entries) != 1 || entries[0].Value != "token" {
			t.Fatalf("Alice lost access to %s: %v", vaultPath, err)
		}
	}
	if entries, err := ReadForUser(second, carolKey); err != nil || len(entries) != 1 {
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

func TestDestroyUserRejectsEmptyVaultConfiguration(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	_, aliceKey, _ := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err := DestroyUser(nil, directory, "bob", aliceKey); err == nil {
		t.Fatal("Account deleted without inspecting configured vaults")
	}
	if _, err := user.Load(directory, "bob"); err != nil {
		t.Fatal(err)
	}
}

func TestDestroyUserPreflightDoesNotPartiallyModifyVaults(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	alice, aliceKey, _ := user.Authenticate(directory, "alice", []byte("alice-password"))
	bob, _, _ := user.Authenticate(directory, "bob", []byte("bob-password"))
	_, malloryKey, _ := user.Authenticate(directory, "mallory", []byte("mallory-password"))
	first := filepath.Join(t.TempDir(), "first.json")
	second := filepath.Join(t.TempDir(), "second.json")
	if err := InitializeForUser(first, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(first, aliceKey, bob.Identity); err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(second, bob.Identity); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(first)
	if err := DestroyUser([]string{first, second}, directory, "bob", aliceKey); err == nil {
		t.Fatal("Allowed destroy without access to every configured vault")
	}
	if updated, _ := os.ReadFile(first); !bytes.Equal(before, updated) {
		t.Fatal("Failed preflight changed first vault")
	}
	if _, err := user.Load(directory, "bob"); err != nil {
		t.Fatal("Account deleted after failed preflight")
	}
	if err := DestroyUser([]string{first}, directory, "bob", malloryKey); err == nil {
		t.Fatal("Unauthorized actor removed user")
	}
	if err := DestroyUser([]string{first}, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	if err := DestroyUser([]string{second}, directory, "alice", aliceKey); err == nil {
		t.Fatal("Allowed destroying own account")
	}
}

func TestDestroyUserRefusesLastUser(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := user.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	if err := user.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, _ := user.Authenticate(directory, "alice", []byte("alice-password"))
	bob, bobKey, _ := user.Authenticate(directory, "bob", []byte("bob-password"))
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(vaultPath, bob.Identity); err != nil {
		t.Fatal(err)
	}
	if err := DestroyUser([]string{vaultPath}, directory, "bob", aliceKey); err == nil {
		t.Fatal("Unrelated user was permitted to remove last user")
	}
	if err := AssociateUserForUser(vaultPath, bobKey, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := DestroyUser([]string{vaultPath}, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
}

package user

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCaseInsensitiveAccountLifecycle(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	password := []byte("original-password")
	newPassword := []byte("replacement-password")
	code, _, err := CreatePending(directory, "AlIce")
	if err != nil {
		t.Fatal(err)
	}
	if names, err := ListPending(directory); err != nil || !reflect.DeepEqual(names, []string{"alice"}) {
		t.Fatalf("Unexpected pending names: %v, %v", names, err)
	}
	if _, _, err := CreatePending(directory, "ALICE"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Case variant created a second pending account: %v", err)
	}
	if err := Activate(directory, "aLIce", code, password); err != nil {
		t.Fatal(err)
	}
	if names, err := ListPending(directory); err != nil || len(names) != 0 {
		t.Fatalf("Activation left pending record: %v, %v", names, err)
	}
	if _, err := os.Stat(filepath.Join(directory, "alice.json")); err != nil {
		t.Fatal(err)
	}
	before, key, err := Authenticate(directory, "ALICE", password)
	if err != nil || before.Username != "alice" {
		t.Fatalf("Mixed-case authentication: %v, %v", before.Username, err)
	}
	if err := Register(directory, "Alice", password); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Case variant created a duplicate account: %v", err)
	}
	if _, _, err := CreatePending(directory, "ALICE"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Case variant created a pending account for an active user: %v", err)
	}
	if err := ChangePassword(directory, "ALIce", password, newPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Authenticate(directory, "Alice", password); err == nil {
		t.Fatal("Old password still works")
	}
	after, newKey, err := Authenticate(directory, "alice", newPassword)
	if err != nil || after.Username != "alice" || !newKey.Equal(key) {
		t.Fatalf("Password change did not preserve canonical identity: %v", err)
	}
	if names, err := List(directory); err != nil || !reflect.DeepEqual(names, []string{"alice"}) {
		t.Fatalf("Unexpected active names: %v, %v", names, err)
	}
	if err := Destroy(directory, "aLiCe"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); !os.IsNotExist(err) {
		t.Fatalf("Account not destroyed: %v", err)
	}
}

func TestDiscoveryRejectsNoncanonicalAccountFilename(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := Register(directory, "BoB", []byte("valid-password")); err != nil {
		t.Fatal(err)
	}
	account, err := Load(directory, "bob")
	if err != nil || account.Username != "bob" {
		t.Fatalf("Expected canonical account: %v", err)
	}
	data, err := json.Marshal(account)
	if err != nil {
		t.Fatal(err)
	}
	// A case-sensitive filesystem can contain both names. Discovery must
	// not resolve the second filename as a duplicate of the first account.
	alias, err := os.OpenFile(filepath.Join(directory, "BOB.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		t.Skip("Case-insensitive filesystem")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alias.Write(data); err != nil {
		alias.Close()
		t.Fatal(err)
	}
	if err := alias.Close(); err != nil {
		t.Fatal(err)
	}
	accounts, issues, err := ScanAccounts(directory)
	if err != nil || len(accounts) != 1 || accounts[0].Username != "bob" || len(issues) != 1 || issues[0].Filename != "BOB.json" {
		t.Fatalf("Unexpected discovery: %d, %v, %v", len(accounts), issues, err)
	}
	if _, err := LoadAll(directory); err == nil {
		t.Fatal("Strict discovery accepted noncanonical filename")
	}
	account.Username = "BOB"
	if err := account.Validate(); err == nil {
		t.Fatal("Noncanonical stored username was accepted")
	}
}

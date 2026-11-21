package user

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCreatePendingAndActivate(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	code, expiresAt, err := CreatePending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if expiresAt.Sub(time.Now()) < 47*time.Hour || expiresAt.Sub(time.Now()) > 49*time.Hour {
		t.Fatal("Unexpected setup code expiration")
	}
	if len(code) < 40 {
		t.Fatal("Setup code does not have sufficient entropy")
	}
	if _, err := Load(directory, "bob"); !os.IsNotExist(err) {
		t.Fatalf("Pending account already has a user identity: %v", err)
	}
	pendingPath := pendingUserPath(directory, "bob")
	fileData, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(fileData, []byte(code)) || bytes.Contains(fileData, []byte("PrivateKey")) {
		t.Fatal("Setup record contains secret code or user keys")
	}
	info, err := os.Stat(pendingPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("Setup file is not private: %v", err)
	}
	if err := Activate(directory, "bob", code, []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Authenticate(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("Setup file should be deleted: %v", err)
	}
	if err := Activate(directory, "bob", code, []byte("new-password")); err == nil {
		t.Fatal("Setup code was reused")
	}
	if _, _, err := Authenticate(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatalf("Code reuse changed account: %v", err)
	}
}

func TestPendingCannotBeClaimedWithoutCode(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	code, _, err := CreatePending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreatePending(directory, "bob"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Pending account should not be replaced: %v", err)
	}
	wrongCodeBytes := make([]byte, 32)
	for i := range wrongCodeBytes {
		wrongCodeBytes[i] = 0xff
	}
	for _, invalid := range []string{"", "wrong", base64.RawURLEncoding.EncodeToString(wrongCodeBytes)} {
		if err := Activate(directory, "bob", invalid, []byte("malicious-password")); err == nil {
			t.Fatalf("Accepted invalid setup code: %q", invalid)
		}
	}
	if err := Activate(directory, "bob", code, nil); err == nil {
		t.Fatal("Accepted empty user password")
	}
	for _, length := range []int{11, 1025} {
		if err := Activate(directory, "bob", code, bytes.Repeat([]byte("x"), length)); err == nil {
			t.Fatalf("Accepted %d-byte password", length)
		}
		if _, err := Load(directory, "bob"); !os.IsNotExist(err) {
			t.Fatalf("Invalid password created an account: %v", err)
		}
	}
	if _, err := Load(directory, "bob"); !os.IsNotExist(err) {
		t.Fatalf("Incorrect attempt created account: %v", err)
	}
	if err := Activate(directory, "bob", code, []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreatePending(directory, "bob"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("An active account could be recreated: %v", err)
	}
}

func TestExpiredSetupCodeCanBeReissued(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	oldCode, _, err := CreatePending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := loadPending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	pending.ExpiresAt = time.Now().Add(-time.Hour)
	data, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingUserPath(directory, "bob"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Activate(directory, "bob", oldCode, []byte("password")); err == nil {
		t.Fatal("Accepted expired setup code")
	}
	newCode, _, err := CreatePending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if newCode == oldCode {
		t.Fatal("Reissued setup code did not change")
	}
	if err := Activate(directory, "bob", oldCode, []byte("wrong-password")); err == nil {
		t.Fatal("Old setup code remained valid")
	}
	if err := Activate(directory, "bob", newCode, []byte("new-password")); err != nil {
		t.Fatal(err)
	}
}

func TestPendingRejectsUnsafeInput(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"", "../bob", "Bob", "a/b", "."} {
		if _, _, err := CreatePending(directory, username); err == nil {
			t.Fatalf("Accepted invalid username: %q", username)
		}
	}
	_, _, err := CreatePending(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	pendingPath := pendingUserPath(directory, "bob")
	if err := os.Chmod(pendingPath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Activate(directory, "bob", "anything", []byte("password")); err == nil {
		t.Fatal("Accepted publicly readable setup record")
	}
	if _, _, err := CreatePending(directory, "bob"); err == nil {
		t.Fatal("Overwrote unsafe pending record")
	}
}

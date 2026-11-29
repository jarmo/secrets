package user

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUserRegistrationAndAuthentication(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	if err := Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}

	bob, bobKey, err := Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	alice, aliceKey, err := Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	if bob.Username != "bob" || alice.Username != "alice" || bytes.Equal(bobKey.Bytes(), aliceKey.Bytes()) {
		t.Fatal("Users must have independent identities")
	}
	if _, _, err := Authenticate(directory, "bob", []byte("alice-password")); err == nil {
		t.Fatal("Another user's password unlocked Bob's identity")
	}
	if _, _, err := Authenticate(directory, "bob", []byte("wrong")); err == nil {
		t.Fatal("Incorrect password unlocked the identity")
	}
	if err := Register(directory, "bob", []byte("replacement-password")); !os.IsExist(err) {
		t.Fatalf("Duplicate registration should fail without replacement, got: %v", err)
	}
	if _, _, err := Authenticate(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatalf("Duplicate registration changed Bob's key: %v", err)
	}
	file, err := os.ReadFile(filepath.Join(directory, "bob.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte("bob-password")) || bytes.Contains(file, bobKey.Bytes()) {
		t.Fatal("User file contains unencrypted credentials")
	}
	info, err := os.Stat(filepath.Join(directory, "bob.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("User file is not private: %v, %v", info, err)
	}
	info, err = os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("User directory is not private: %v, %v", info, err)
	}
}

func TestUserPasswordChangePreservesIdentity(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := Register(directory, "bob", []byte("old-password")); err != nil {
		t.Fatal(err)
	}
	before, beforeKey, err := Authenticate(directory, "bob", []byte("old-password"))
	if err != nil {
		t.Fatal(err)
	}
	originalFile, err := os.ReadFile(filepath.Join(directory, "bob.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.ChangePassword([]byte("old-password"), []byte("old-password")); !errors.Is(err, ErrPasswordUnchanged) {
		t.Fatalf("Unchanged password accepted by User.ChangePassword: %v", err)
	}
	if err := ChangePassword(directory, "bob", []byte("old-password"), []byte("old-password")); !errors.Is(err, ErrPasswordUnchanged) {
		t.Fatalf("Unchanged password accepted by ChangePassword: %v", err)
	}
	if unchangedFile, err := os.ReadFile(filepath.Join(directory, "bob.json")); err != nil || !bytes.Equal(originalFile, unchangedFile) {
		t.Fatalf("Unchanged password modified the account: %v", err)
	}
	if err := ChangePassword(directory, "bob", []byte("wrong"), []byte("new-password")); err == nil {
		t.Fatal("Password change accepted an incorrect current password")
	}
	afterFailedChange, _ := os.ReadFile(filepath.Join(directory, "bob.json"))
	if !bytes.Equal(originalFile, afterFailedChange) {
		t.Fatal("A failed password change modified the account")
	}
	if err := ChangePassword(directory, "bob", []byte("old-password"), []byte("new-password")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Authenticate(directory, "bob", []byte("old-password")); err == nil {
		t.Fatal("The old password still works")
	}
	after, afterKey, err := Authenticate(directory, "bob", []byte("new-password"))
	if err != nil {
		t.Fatal(err)
	}
	if before.Identity.PublicKey != after.Identity.PublicKey || !bytes.Equal(beforeKey.Bytes(), afterKey.Bytes()) {
		t.Fatal("Changing a password changed the user's key")
	}
	if before.Identity.PrivateKey.Data == after.Identity.PrivateKey.Data {
		t.Fatal("Changing a password reused the encrypted private key")
	}
}

func TestUserRejectsInvalidInput(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"", ".", "..", "../alice", "Alice", "alice/bob", "bob ", "a@b", "a" + string(bytes.Repeat([]byte("a"), 64))} {
		if err := Register(directory, username, []byte("valid-password")); err == nil {
			t.Fatalf("Accepted invalid username %q", username)
		}
	}
	if err := Register(directory, "bob", nil); err == nil {
		t.Fatal("Accepted an empty password")
	}
	if err := Register(directory, "bob", []byte("valid-password")); err != nil {
		t.Fatal(err)
	}
	bob, err := Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	bob.Identity.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := bob.Unlock([]byte("valid-password")); err == nil {
		t.Fatal("Tampering with the public key went undetected")
	}
	bob, _ = Load(directory, "bob")
	bob.Identity.PrivateKey.Params["Memory"] = 1 << 30
	if _, err := bob.Unlock([]byte("valid-password")); err == nil {
		t.Fatal("Unbounded Argon2 parameters were accepted")
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "bob"); err == nil {
		t.Fatal("User directory with public access was accepted")
	}
}

func TestUserRejectsUnsafeStoredFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := Register(directory, "bob", []byte("valid-password")); err != nil {
		t.Fatal(err)
	}
	accountPath := filepath.Join(directory, "bob.json")
	accountData, err := os.ReadFile(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(accountPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "bob"); err == nil {
		t.Fatal("A publicly readable account file was accepted")
	}
	if err := os.Chmod(accountPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(accountPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(directory, "actual.json"), accountPath); err != nil {
		t.Skipf("Symlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "actual.json"), accountData, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "bob"); err == nil {
		t.Fatal("A symlinked user record was accepted")
	}
}

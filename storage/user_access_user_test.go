package storage

import (
	"bytes"

	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/user"
)

func TestUserCredentialsManageVaultWithoutOriginalPassword(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "carol", "mallory"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"bob", "carol"} {
		record, err := user.Load(directory, username)
		if err != nil {
			t.Fatal(err)
		}
		if err := AssociateUserForUser(vaultPath, aliceKey, record.Identity); err != nil {
			t.Fatal(err)
		}
	}
	users, err := ListUsersForUser(vaultPath, directory, aliceKey)
	if err != nil || len(users) != 3 {
		t.Fatalf("Unexpected user list: %+v, %v", users, err)
	}
	if users[0].Name != "alice" || users[1].Name != "bob" || users[2].Name != "carol" {
		t.Fatalf("Unexpected users: %+v", users)
	}
	entries := []secret.Secret{secret.New("service", "token")}
	if err := WriteForUser(vaultPath, aliceKey, entries); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", aliceKey); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, updated) {
		t.Fatal("User removal did not rotate the vault")
	}
	for _, username := range []string{"alice", "carol"} {
		_, key, err := user.Authenticate(directory, username, []byte(username+"-password"))
		if err != nil {
			t.Fatal(err)
		}
		secrets, err := ReadForUser(vaultPath, key)
		if err != nil || len(secrets) != 1 || secrets[0].Value != "token" {
			t.Fatalf("User %s lost access: %v", username, err)
		}
	}
	_, bobKey, err := user.Authenticate(directory, "bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Removed user still has access")
	}
}

func TestUserManagementRejectsUnauthorizedIdentityWithoutChanges(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, username := range []string{"alice", "bob", "mallory"} {
		if err := user.Register(directory, username, []byte(username+"-password")); err != nil {
			t.Fatal(err)
		}
	}
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	alice, aliceKey, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeForUser(vaultPath, alice.Identity); err != nil {
		t.Fatal(err)
	}
	bob, err := user.Load(directory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, aliceKey, bob.Identity); err != nil {
		t.Fatal(err)
	}
	_, unauthorizedKey, err := user.Authenticate(directory, "mallory", []byte("mallory-password"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := user.New("carol", []byte("carol-password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(vaultPath, unauthorizedKey, carol.Identity); err == nil {
		t.Fatal("Unauthorized identity granted vault access")
	}
	if _, err := ListUsersForUser(vaultPath, directory, unauthorizedKey); err == nil {
		t.Fatal("Unauthorized identity listed users")
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", unauthorizedKey); err == nil {
		t.Fatal("Unauthorized identity removed a user")
	}
	updated, err := os.ReadFile(vaultPath)
	if err != nil || !bytes.Equal(original, updated) {
		t.Fatalf("Unauthorized operation modified vault: %v", err)
	}
}

func TestUserManagementSkipsUnrelatedInvalidAccounts(t *testing.T) {
	directory, vaultPath, aliceKey, bobKey, carolKey := recoveryVault(t)
	for _, filename := range []string{"broken.json", "alice.sync-conflict-20261201-101500-ABCDEFG.json"} {
		if err := os.WriteFile(filepath.Join(directory, filename), []byte("bad"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	users, report, err := ListUsersForUserWithReport(vaultPath, directory, aliceKey)
	if err != nil || len(users) != 3 || len(report.SkippedAccounts) != 2 {
		t.Fatalf("List: %+v %+v %v", users, report, err)
	}
	report, err = RemoveUserForUserWithReport(vaultPath, directory, "bob", aliceKey, false)
	if err != nil || len(report.SkippedAccounts) != 2 || report.UnknownRemoved != 0 {
		t.Fatalf("Remove: %+v %v", report, err)
	}
	if _, err := ReadForUser(vaultPath, bobKey); err == nil {
		t.Fatal("Bob retained access")
	}
	report, err = DestroyUserWithReport([]string{vaultPath}, directory, "carol", aliceKey)
	if err != nil || len(report.SkippedAccounts) != 2 {
		t.Fatalf("Destroy: %+v %v", report, err)
	}
	if _, err := user.Load(directory, "carol"); !os.IsNotExist(err) {
		t.Fatalf("Carol's account was not destroyed: %v", err)
	}
	if _, err := ReadForUser(vaultPath, carolKey); err == nil {
		t.Fatal("Carol retained access")
	}
	if _, err := ReadForUser(vaultPath, aliceKey); err != nil {
		t.Fatal(err)
	}
}

func recoveryVault(t *testing.T) (string, string, *crypto.IdentityPrivateKey, *crypto.IdentityPrivateKey, *crypto.IdentityPrivateKey) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "users")
	vaultPath := filepath.Join(t.TempDir(), "vault.json")
	keys := make([]*crypto.IdentityPrivateKey, 0, 3)
	for i, name := range []string{"alice", "bob", "carol"} {
		password := []byte(name + "-password")
		if err := user.Register(directory, name, password); err != nil {
			t.Fatal(err)
		}
		account, key, err := user.Authenticate(directory, name, password)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
		if i == 0 {
			err = InitializeForUser(vaultPath, account.Identity)
		} else {
			err = AssociateUsername(vaultPath, keys[0], directory, name)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteForUser(vaultPath, keys[0], []secret.Secret{secret.New("service", "token")}); err != nil {
		t.Fatal(err)
	}
	return directory, vaultPath, keys[0], keys[1], keys[2]
}

func TestMembershipRecoveryRequiresExplicitConsent(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("corrupt=%t", corrupt), func(t *testing.T) {
			directory, vaultPath, aliceKey, bobKey, carolKey := recoveryVault(t)
			carolPath := filepath.Join(directory, "carol.json")
			if corrupt {
				if err := os.WriteFile(carolPath, []byte("bad"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Remove(carolPath); err != nil {
					t.Fatal(err)
				}
			}
			original, err := os.ReadFile(vaultPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ListUsersForUser(vaultPath, directory, aliceKey); err == nil {
				t.Fatal("Listed incomplete membership")
			}
			if err := RemoveUserForUser(vaultPath, directory, "bob", aliceKey); err == nil {
				t.Fatal("Dropped unknown recipient without consent")
			}
			if err := DestroyUser([]string{vaultPath}, directory, "bob", aliceKey); err == nil {
				t.Fatal("Destroyed account with unresolved membership")
			}
			if _, err := user.Load(directory, "bob"); err != nil {
				t.Fatal(err)
			}
			unauthorized, err := user.New("mallory", []byte("mallory-password"))
			if err != nil {
				t.Fatal(err)
			}
			unauthorizedKey, err := unauthorized.Unlock([]byte("mallory-password"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := RemoveUserForUserWithReport(vaultPath, directory, "", unauthorizedKey, true); err == nil {
				t.Fatal("Unauthorized recovery accepted")
			}
			if _, err := RemoveUserForUserWithReport(vaultPath, directory, "carol", aliceKey, true); err == nil {
				t.Fatal("Guessed unresolved recipient by name")
			}
			if _, err := RemoveUserForUserWithReport(vaultPath, directory, "alice", carolKey, true); err == nil {
				t.Fatal("Implicitly dropped acting identity")
			}
			if data, err := os.ReadFile(vaultPath); err != nil || !bytes.Equal(original, data) {
				t.Fatal("Failed recovery modified vault")
			}
			report, err := RemoveUserForUserWithReport(vaultPath, directory, "bob", aliceKey, true)
			if err != nil || report.UnknownRemoved != 1 {
				t.Fatalf("Recovery: %+v %v", report, err)
			}
			for _, key := range []*crypto.IdentityPrivateKey{bobKey, carolKey} {
				if _, err := ReadForUser(vaultPath, key); err == nil {
					t.Fatal("Revoked recipient retained access")
				}
			}
			secrets, err := ReadForUser(vaultPath, aliceKey)
			if err != nil || len(secrets) != 1 || secrets[0].Value != "token" {
				t.Fatalf("Data lost: %v", err)
			}
			after, err := os.ReadFile(vaultPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := RemoveUserForUserWithReport(vaultPath, directory, "alice", aliceKey, true); err == nil {
				t.Fatal("Removed last recipient")
			}
			if _, err := RemoveUserForUserWithReport(vaultPath, directory, "", aliceKey, true); err == nil {
				t.Fatal("No-op recovery accepted")
			}
			if data, err := os.ReadFile(vaultPath); err != nil || !bytes.Equal(after, data) {
				t.Fatal("Failed recovery modified vault")
			}
		})
	}
}

func TestRemoveUnknownOnlyWithJunkEntry(t *testing.T) {
	directory, vaultPath, aliceKey, bobKey, carolKey := recoveryVault(t)
	shared, err := loadUserVault(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	// An opaque, well-formed identifier with a wrapped key that does not match it.
	junk := shared.Users[0]
	junk.Name = "user-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	shared.Users = append(shared.Users, junk)
	if err := saveVault(vaultPath, shared); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserForUser(vaultPath, directory, "bob", aliceKey); err == nil {
		t.Fatal("Strict removal accepted junk")
	}
	report, err := RemoveUserForUserWithReport(vaultPath, directory, "", aliceKey, true)
	if err != nil || report.UnknownRemoved != 1 {
		t.Fatalf("Recovery: %+v %v", report, err)
	}
	updated, err := loadUserVault(vaultPath)
	if err != nil || len(updated.Users) != 3 {
		t.Fatalf("Unexpected recipients: %+v %v", updated.Users, err)
	}
	if updated.Users[0].Name == shared.Users[0].Name {
		t.Fatal("Vault key not rotated")
	}
	for _, key := range []*crypto.IdentityPrivateKey{aliceKey, bobKey, carolKey} {
		if _, err := ReadForUser(vaultPath, key); err != nil {
			t.Fatal(err)
		}
	}
}

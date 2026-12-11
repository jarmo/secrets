package storage

import (
	"bytes"

	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/vault"
)

func mutationVault(t *testing.T) (string, *crypto.IdentityPrivateKey) {
	t.Helper()
	password := []byte("alice-password")
	alice, err := user.New("alice", password)
	if err != nil {
		t.Fatal(err)
	}
	key, err := alice.Unlock(password)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := InitializeForUser(path, alice.Identity); err != nil {
		t.Fatal(err)
	}
	return path, key
}

func TestSecretMutationsPreserveConcurrentUpdates(t *testing.T) {
	path, key := mutationVault(t)
	first, err := AddSecret(path, key, "first", "old")
	if err != nil {
		t.Fatal(err)
	}
	second, err := AddSecret(path, key, "second", "delete me")
	if err != nil {
		t.Fatal(err)
	}

	// Three independent writers share a vault, but never a decrypted snapshot.
	start := make(chan struct{})
	results := make(chan error, 3)
	var writers sync.WaitGroup
	for _, operation := range []func() error{
		func() error {
			_, err := AddSecret(path, key, "third", "added")
			return err
		},
		func() error {
			_, err := EditSecret(path, key, first.Id, "first", "edited")
			return err
		},
		func() error {
			_, err := DeleteSecret(path, key, second.Id)
			return err
		},
	} {
		writers.Add(1)
		go func(operation func() error) {
			defer writers.Done()
			<-start
			results <- operation()
		}(operation)
	}
	close(start)
	writers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	entries, err := ReadForUser(path, key)
	if err != nil || len(entries) != 2 {
		t.Fatalf("Expected two remaining secrets: %v, %v", entries, err)
	}
	values := make(map[string]string)
	for _, entry := range entries {
		values[entry.Name] = entry.Value
		if entry.Name == "first" && entry.Id != first.Id {
			t.Fatal("Editing changed the secret ID")
		}
	}
	if values["first"] != "edited" || values["third"] != "added" {
		t.Fatalf("Concurrent changes were lost: %v", values)
	}
}

func TestSecretMutationHoldsLockDuringReadAndUpdate(t *testing.T) {
	path, key := mutationVault(t)
	// The mutation callback must run with the same sidecar lock used by all
	// other writers, not merely acquire that lock for the final save.
	err := updateVault(path, func(shared crypto.Shared) (crypto.Shared, error) {
		other, err := lock(path)
		if err == nil || err.Error() != "Failed to lock "+path {
			if err == nil {
				other.Unlock()
			}
			t.Fatalf("Mutation ran without exclusive lock: %v", err)
		}
		return crypto.ReencryptSharedForUser(key, shared, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddSecret(path, key, "after", "lock released"); err != nil {
		t.Fatal(err)
	}
}

func TestSecretMutationsRejectFailedOperationsWithoutWriting(t *testing.T) {
	path, key := mutationVault(t)
	entry, err := AddSecret(path, key, "entry", "value")
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := DeleteSecret(path, key, entry.Id)
	if err != nil || deleted != entry {
		t.Fatalf("Deletion did not return the deleted secret: %v, %v", deleted, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EditSecret(path, key, entry.Id, "resurrected", "bad"); !errors.Is(err, vault.ErrSecretNotFound) {
		t.Fatalf("Deleted secret could be edited: %v", err)
	}
	if _, err := DeleteSecret(path, key, uuid.Nil); !errors.Is(err, vault.ErrSecretNotFound) {
		t.Fatalf("Missing secret was accepted: %v", err)
	}
	if _, err := AddSecret(path, nil, "unauthorized", "bad"); err == nil {
		t.Fatal("Missing key was accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("A failed mutation changed the vault")
	}
	if _, err := AddSecret(path, key, "valid", "after failure"); err != nil {
		t.Fatal(err)
	}
}

func TestSecretMutationRejectsUnauthenticatedCiphertext(t *testing.T) {
	path, key := mutationVault(t)
	shared, err := loadUserVault(path)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(shared.Data)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	shared.Data = base64.StdEncoding.EncodeToString(ciphertext)
	before, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddSecret(path, key, "bad", "bad"); err == nil {
		t.Fatal("Mutation accepted unauthenticated ciphertext")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("Invalid vault was overwritten")
	}
}

func TestSecretMutationRechecksRevokedAccess(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	password := []byte("bob-password")
	if err := user.Register(directory, "bob", password); err != nil {
		t.Fatal(err)
	}
	bob, bobKey, err := user.Authenticate(directory, "bob", password)
	if err != nil {
		t.Fatal(err)
	}
	// The rotation requires all recipient identities, including the owner.
	if err := user.Register(directory, "alice", []byte("alice-password")); err != nil {
		t.Fatal(err)
	}
	alice, key, err := user.Authenticate(directory, "alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "shared.json")
	if err := InitializeForUser(path, alice.Identity); err != nil {
		t.Fatal(err)
	}
	if err := AssociateUserForUser(path, key, bob.Identity); err != nil {
		t.Fatal(err)
	}
	if err := CanAccessForUser(path, bobKey); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserForUser(path, directory, "bob", key); err != nil {
		t.Fatal(err)
	}
	if _, err := AddSecret(path, bobKey, "revoked", "bad"); err == nil {
		t.Fatal("Previously authorized key could still modify vault")
	}
	if entries, err := ReadForUser(path, key); err != nil || len(entries) != 0 {
		t.Fatalf("Revoked user changed vault: %v, %v", entries, err)
	}
}

func TestSecretTimestampsPersistAcrossVaultMutations(t *testing.T) {
	path, key := mutationVault(t)
	legacy := secret.Secret{Id: uuid.New(), Name: "legacy", Value: "old"}
	untouched := secret.Secret{Id: uuid.New(), Name: "untouched", Value: "old"}
	created := time.Now().UTC().Add(-2 * time.Hour)
	existing := secret.Secret{Id: uuid.New(), Name: "existing", Value: "old", CreatedAt: created, UpdatedAt: created}
	if err := WriteForUser(path, key, []secret.Secret{legacy, untouched, existing}); err != nil {
		t.Fatal(err)
	}
	added, err := AddSecret(path, key, "added", "value")
	if err != nil {
		t.Fatal(err)
	}
	if added.CreatedAt.IsZero() || added.CreatedAt != added.UpdatedAt {
		t.Fatal("Missing new timestamps")
	}
	edited, err := EditSecret(path, key, legacy.Id, legacy.Name, "new")
	if err != nil {
		t.Fatal(err)
	}
	if edited.CreatedAt.IsZero() || edited.CreatedAt != edited.UpdatedAt {
		t.Fatal("Missing legacy edit timestamps")
	}
	updated, err := EditSecret(path, key, existing.Id, "renamed", existing.Value)
	if err != nil {
		t.Fatal(err)
	}
	if updated.CreatedAt != created || !updated.UpdatedAt.After(created) {
		t.Fatal("Incorrect timestamp on edit")
	}
	unchanged, err := EditSecret(path, key, existing.Id, updated.Name, updated.Value)
	if err != nil || unchanged != updated {
		t.Fatal("Unchanged save modified timestamps", err)
	}
	entries, err := ReadForUser(path, key)
	if err != nil {
		t.Fatal(err)
	}
	want := []secret.Secret{edited, untouched, updated, added}
	if len(entries) != len(want) {
		t.Fatal("Unexpected number of secrets")
	}
	for i, entry := range entries {
		if entry != want[i] {
			t.Fatalf("Secret %d changed during encrypted round trip", i)
		}
	}
	if err := WriteForUser(path, key, entries); err != nil {
		t.Fatal(err)
	}
	entries, err = ReadForUser(path, key)
	if err != nil || len(entries) != len(want) {
		t.Fatal("Vault rewrite failed", err)
	}
	for i, entry := range entries {
		if entry != want[i] {
			t.Fatalf("Secret %d changed during vault rewrite", i)
		}
	}
}

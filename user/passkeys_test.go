package user

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestPasskeysSeparateAndBoundToIdentity(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	password := []byte("original secure password 123")
	if err := Register(directory, "alice", password); err != nil {
		t.Fatal(err)
	}
	account, private, err := Authenticate(directory, "alice", password)
	if err != nil {
		t.Fatal(err)
	}
	store := PasskeyStore{Directory: directory, Origin: "https://secrets.example.com"}
	before, err := os.ReadFile(userPath(directory, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	if records, err := store.Load(account); err != nil || len(records.Keys) != 0 {
		t.Fatalf("Missing records: %v, %v", records, err)
	}
	if _, err := os.Stat(filepath.Join(directory, "passkeys")); !os.IsNotExist(err) {
		t.Fatal("Read created passkey directory")
	}
	prf := bytes.Repeat([]byte{0x42}, 32)
	id := base64.RawURLEncoding.EncodeToString([]byte("credential"))
	key, err := store.NewPasskey(account, private, id, "Laptop", json.RawMessage(`{"publicKey":"test"}`), prf)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(account, func(records *PasskeyRecords) error {
		records.Keys = append(records.Keys, key)
		records.VerifyPassword(account, time.Now())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(userPath(directory, "alice"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("Passkey rewrote password account")
	}
	mixedCaseAccount, err := Load(directory, "ALIce")
	if err != nil || mixedCaseAccount.Fingerprint() != account.Fingerprint() || !bytes.Equal(store.Handle(mixedCaseAccount), store.Handle(account)) || !bytes.Equal(store.Salt(mixedCaseAccount), store.Salt(account)) {
		t.Fatalf("Case variant changed the passkey binding: %v", err)
	}
	loaded, err := store.Load(mixedCaseAccount)
	if err != nil || len(loaded.Keys) != 1 {
		t.Fatalf("Passkey not persisted: %v", err)
	}
	if loaded.PasswordReminder(account, time.Now()) {
		t.Fatal("Fresh password verification was not recorded")
	}
	if !loaded.PasswordReminder(account, time.Now().Add(31*24*time.Hour)) {
		t.Fatal("Expired reminder was not raised")
	}
	if unlocked, err := store.Unlock(mixedCaseAccount, loaded.Keys[0], prf); err != nil || !unlocked.Equal(private) {
		t.Fatalf("Unable to unlock: %v", err)
	}
	if _, err := store.Unlock(account, loaded.Keys[0], bytes.Repeat([]byte{0x43}, 32)); err == nil {
		t.Fatal("Wrong PRF accepted")
	}
	if _, err := store.Unlock(account, loaded.Keys[0], make([]byte, 32)); err == nil {
		t.Fatal("Zero PRF accepted")
	}
	classical := loaded.Keys[0]
	classical.EncryptedKey = make([]byte, 48)
	if _, err := store.Unlock(account, classical, prf); err == nil {
		t.Fatal("Classical passkey wrapper unlocked")
	}
	if err := store.Update(account, func(records *PasskeyRecords) error {
		records.Keys[0] = classical
		return nil
	}); err == nil {
		t.Fatal("Classical passkey wrapper persisted")
	}
	bad := loaded.Keys[0]
	bad.ID += "a"
	if _, err := store.Unlock(account, bad, prf); err == nil {
		t.Fatal("Wrong credential ID accepted")
	}
	other := PasskeyStore{Directory: directory, Origin: "https://other.example.com"}
	if _, err := other.Unlock(account, key, prf); err == nil {
		t.Fatal("Wrong origin accepted")
	}
	if bytes.Equal(store.Salt(account), other.Salt(account)) {
		t.Fatal("Origin not bound to salt")
	}
	if accounts, err := LoadAll(directory); err != nil || len(accounts) != 1 {
		t.Fatalf("Passkey directory broke CLI discovery: %v", err)
	}
	file, mode, err := store.location(account, false)
	if err != nil || mode != 0600 {
		t.Fatalf("Unexpected mode %o, %v", mode, err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(prf))) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(private.Bytes()))) {
		t.Fatal("Persisted secret material")
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("Unexpected file mode: %v", err)
	}
	// Legacy files used the stable handle alone and record version 1.
	legacyFile := filepath.Join(directory, "passkeys", hex.EncodeToString(store.Handle(account))+".json")
	legacyRecords := loaded
	legacyRecords.Version = 1
	legacyData, err := json.Marshal(legacyRecords)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyFile, legacyData, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if old, err := store.Load(account); err != nil || len(old.Keys) != 0 {
		t.Fatal("Legacy records were loaded", err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ChangePassword(directory, "alice", password, []byte("new secure password 456")); err != nil {
		t.Fatal(err)
	}
	changed, err := Load(directory, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if records, err := store.Load(changed); err != nil || len(records.Keys) != 0 {
		t.Fatal("Password change did not revoke passkeys")
	}
	if _, err := store.Unlock(changed, key, prf); err == nil {
		t.Fatal("Old passkey unlocked changed account")
	}
	// Restoring the previous wrapper at the new location cannot unlock it.
	changedFile, _, err := store.location(changed, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(changedFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if restored, err := store.Load(changed); err != nil {
		t.Fatal(err)
	} else if _, err := store.Unlock(changed, restored.Keys[0], prf); err == nil {
		t.Fatal("Restored wrapper unlocked changed account")
	}
	if err := store.Update(account, func(*PasskeyRecords) error { return nil }); err == nil {
		t.Fatal("Stale account mutation accepted")
	}
	if err := Destroy(directory, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := Register(directory, "alice", password); err != nil {
		t.Fatal(err)
	}
	recreated, err := Load(directory, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if records, err := store.Load(recreated); err != nil || len(records.Keys) != 0 {
		t.Fatal("Recreated account inherited old passkey")
	}
	if _, err := store.Unlock(recreated, key, prf); err == nil {
		t.Fatal("Old passkey unlocked recreated account")
	}
	if err := os.RemoveAll(filepath.Join(directory, "passkeys")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Authenticate(directory, "alice", password); err != nil {
		t.Fatal("Password recovery depends on passkeys", err)
	}
}

func TestPasskeyUpdatesPreserveConcurrentChangesAndRejectUnsafeFiles(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	password := []byte("original secure password 123")
	if err := Register(directory, "alice", password); err != nil {
		t.Fatal(err)
	}
	account, private, err := Authenticate(directory, "alice", password)
	if err != nil {
		t.Fatal(err)
	}
	store := PasskeyStore{Directory: directory, Origin: "http://localhost:8080"}
	// Initialize the directory before exercising concurrent updates.
	if err := store.Update(account, func(*PasskeyRecords) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		id := base64.RawURLEncoding.EncodeToString([]byte{byte(i)})
		key, err := store.NewPasskey(account, private, id, "Device", json.RawMessage(`{"publicKey":"test"}`), bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The existing lock has a short timeout; retry only lock contention.
			for attempt := 0; attempt < 8; attempt++ {
				err := store.Update(account, func(records *PasskeyRecords) error { records.Keys = append(records.Keys, key); return nil })
				if err == nil {
					errs <- nil
					return
				}
				if attempt == 7 {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	records, err := store.Load(account)
	if err != nil || len(records.Keys) != 8 {
		t.Fatalf("Concurrent updates: %d, %v", len(records.Keys), err)
	}
	path, _, err := store.location(account, false)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("abort")
	if err := store.Update(account, func(records *PasskeyRecords) error { records.Keys = nil; return failure }); !errors.Is(err, failure) {
		t.Fatal("Failed mutation not reported")
	}
	if current, err := os.ReadFile(path); err != nil || !bytes.Equal(original, current) {
		t.Fatal("Failed mutation changed record")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(account); err == nil {
		t.Fatal("Public passkey record accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(userPath(directory, "alice"), path); err != nil {
		t.Skipf("Symlink unavailable: %v", err)
	}
	if _, err := store.Load(account); err == nil {
		t.Fatal("Symlink accepted")
	}
	if _, _, err := Authenticate(directory, "alice", password); err != nil {
		t.Fatal("Invalid passkey storage blocked password login", err)
	}
}

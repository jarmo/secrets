package securefile_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/internal/securefile"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/storage"
	"github.com/jarmo/secrets/storage/path"
	"github.com/jarmo/secrets/user"
	"golang.org/x/sys/windows"
)

func privateACL(t *testing.T, directory bool) string {
	t.Helper()
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	return "D:P(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)(A;" + flags + ";FA;;;" + current.User.Sid.String() + ")"
}

func setACL(t *testing.T, file, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsAccountVaultAndPasskeyLifecycle(t *testing.T) {
	root := t.TempDir()
	// The parent may allow other accounts to read, but newly created UsersDir
	// must not inherit those grants.
	setACL(t, root, privateACL(t, true)+"(A;OICI;FR;;;WD)")
	directory := filepath.Join(root, "users")
	password := []byte("old-password")
	code, _, err := user.CreatePending(directory, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := user.Activate(directory, "ALICE", code, password); err != nil {
		t.Fatal(err)
	}
	account, key, err := user.Authenticate(directory, "Alice", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := user.Register(directory, "bob", []byte("bob-password")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, "alice.json")
	// Changing an existing file's ACL must be detected before authentication.
	setACL(t, file, privateACL(t, false)+"(A;;FR;;;WD)")
	if _, err := user.Load(directory, "alice"); err == nil {
		t.Fatal("Public account file was accepted")
	}
	setACL(t, file, privateACL(t, false))
	vault := filepath.Join(root, "vault.json")
	if err := storage.InitializeForUser(vault, account.Identity); err != nil {
		t.Fatal(err)
	}
	entry := secret.New("name", "value")
	if err := storage.WriteForUser(vault, key, []secret.Secret{entry}); err != nil {
		t.Fatal(err)
	}
	store := user.PasskeyStore{Directory: directory, Origin: "https://example.com"}
	prf := bytes.Repeat([]byte{0x42}, 32)
	id := base64.RawURLEncoding.EncodeToString([]byte("credential"))
	passkey, err := store.NewPasskey(account, key, id, "Test", json.RawMessage(`{"publicKey":"test"}`), prf)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(account, func(records *user.PasskeyRecords) error {
		records.Keys = append(records.Keys, passkey)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	records, err := store.Load(account)
	if err != nil || len(records.Keys) != 1 {
		t.Fatalf("passkey load: %v", err)
	}
	if unlocked, err := store.Unlock(account, records.Keys[0], prf); err != nil || !unlocked.Equal(key) {
		t.Fatalf("passkey unlock: %v", err)
	}
	newPassword := []byte("new-password")
	if err := user.ChangePassword(directory, "alice", password, newPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := user.Authenticate(directory, "alice", password); err == nil {
		t.Fatal("Old password still works")
	}
	current, newKey, err := user.Authenticate(directory, "alice", newPassword)
	if err != nil {
		t.Fatal(err)
	}
	if records, err := store.Load(current); err != nil || len(records.Keys) != 0 {
		t.Fatalf("Old passkeys still present: %v", err)
	}
	if entries, err := storage.ReadForUser(vault, newKey); err != nil || len(entries) != 1 || entries[0] != entry {
		t.Fatalf("Vault update lost data: %v, %v", entries, err)
	}
	// A directory with extra inherited grants must not be accepted, even
	// when its own direct grants are private.
	setACL(t, directory, privateACL(t, true)+"(A;OICIIO;FR;;;WD)")
	if _, err := user.Load(directory, "alice"); err == nil {
		t.Fatal("Unsafe inheritable account directory ACL was accepted")
	}
	setACL(t, directory, privateACL(t, true))
	if err := user.Destroy(directory, "bob"); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsConfigurationACL(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "config.json")
	data, err := json.Marshal(map[string]string{"UsersDir": root})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	setACL(t, file, privateACL(t, false)+"(A;;FR;;;WD)")
	if directory, err := path.UsersDirectory(file); err != nil || directory != root {
		t.Fatalf("read-only public config: %s %v", directory, err)
	}
	setACL(t, file, privateACL(t, false)+"(A;;FW;;;WD)")
	if _, err := path.UsersDirectory(file); err == nil {
		t.Fatal("Publicly writable config was accepted")
	}
}

func TestWindowsPrivateWritesRejectUnsafeInheritance(t *testing.T) {
	root := t.TempDir()
	setACL(t, root, privateACL(t, true)+"(A;OICI;FR;;;WD)")
	file := filepath.Join(root, "account.json")
	if err := securefile.WriteExclusivePrivate(file, []byte("data"), 0600); err == nil {
		t.Fatal("Write into unsafe inherited ACL succeeded")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("Failed private write left a file: %v", err)
	}
	if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securefile.ReplacePrivate(file, []byte("new"), 0600, ".private-*"); err == nil {
		t.Fatal("Unsafe replacement succeeded")
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "old" {
		t.Fatalf("Failed replacement changed data: %q, %v", data, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatalf("Temporary file leaked: %v, %v", entries, err)
	}
	invalid := errors.New("unsafe ACL")
	policy := securefile.ReadPolicy{MaxSize: 64, AllowedMode: 0600, InvalidFile: invalid, ChangedFile: invalid}
	if _, err := policy.Read(file); !errors.Is(err, invalid) {
		t.Fatalf("Unsafe account ACL: %v", err)
	}
	setACL(t, file, privateACL(t, false))
	if data, err := policy.Read(file); err != nil || string(data) != "old" {
		t.Fatalf("Safe account ACL: %q, %v", data, err)
	}
}

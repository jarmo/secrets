package user

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func sharedUsersDirectory(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("setgid directories are not supported on Windows")
	}
	directory := filepath.Join(t.TempDir(), "users")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, os.ModeSetgid|0770); err != nil {
		t.Skipf("setgid directories are unavailable: %v", err)
	}
	info, err := os.Stat(directory)
	if err != nil || info.Mode()&os.ModeSetgid == 0 {
		t.Skip("setgid directory mode not supported by filesystem")
	}
	return directory
}

func checkFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %04o; want %04o", path, got, want)
	}
}

func TestSharedGroupUserLifecycle(t *testing.T) {
	directory := sharedUsersDirectory(t)
	code, _, err := CreatePending(directory, "alice")
	if err != nil {
		t.Fatal(err)
	}
	pending := pendingUserPath(directory, "alice")
	checkFileMode(t, pending, 0660)
	if err := Activate(directory, "alice", code, []byte("original-password")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("Pending record was not removed: %v", err)
	}
	account := userPath(directory, "alice")
	checkFileMode(t, account, 0660)
	if _, _, err := Authenticate(directory, "alice", []byte("original-password")); err != nil {
		t.Fatal(err)
	}
	if err := ChangePassword(directory, "alice", []byte("original-password"), []byte("replacement-password")); err != nil {
		t.Fatal(err)
	}
	checkFileMode(t, account, 0660)
	if _, _, err := Authenticate(directory, "alice", []byte("replacement-password")); err != nil {
		t.Fatal(err)
	}
	if err := Destroy(directory, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(account); !os.IsNotExist(err) {
		t.Fatalf("Account was not removed: %v", err)
	}
}

func TestSharedGroupModeRejectsUnsafeAccess(t *testing.T) {
	directory := sharedUsersDirectory(t)
	if err := Register(directory, "alice", []byte("account-password")); err != nil {
		t.Fatal(err)
	}
	account := userPath(directory, "alice")
	if err := os.Chmod(account, 0664); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); err == nil {
		t.Fatal("Accepted world-readable account")
	}
	if err := os.Chmod(account, 0670); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); err == nil {
		t.Fatal("Accepted group-executable account")
	}
	if err := os.Chmod(account, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0770); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); err == nil {
		t.Fatal("Accepted group-writable directory without setgid")
	}
	if err := os.Chmod(directory, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); err == nil {
		t.Fatal("Accepted world-accessible directory")
	}
}

func TestSharedGroupPendingRecordRejectsPublicMode(t *testing.T) {
	directory := sharedUsersDirectory(t)
	code, _, err := CreatePending(directory, "alice")
	if err != nil {
		t.Fatal(err)
	}
	pending := pendingUserPath(directory, "alice")
	if err := os.Chmod(pending, 0664); err != nil {
		t.Fatal(err)
	}
	if err := Activate(directory, "alice", code, []byte("account-password")); err == nil {
		t.Fatal("Accepted public pending record")
	}
	if err := os.Chmod(pending, 0660); err != nil {
		t.Fatal(err)
	}
	if err := Activate(directory, "alice", code, []byte("account-password")); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateDirectoryRejectsGroupReadableAccount(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := Register(directory, "alice", []byte("account-password")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(userPath(directory, "alice"), 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice"); err == nil {
		t.Fatal("Group-readable account accepted without shared directory")
	}
}

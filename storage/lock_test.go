package storage

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVaultLockCreatesGroupReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not supported on Windows")
	}
	path := filepath.Join(t.TempDir(), "vault.json")
	locker, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Unlock()
	assertLockPermissions(t, path+".lock", 0640)
}

func TestVaultLockPreservesExistingPermissionsWithoutReplacingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not supported on Windows")
	}
	for _, mode := range []os.FileMode{0600, 0640, 0660, 0644} {
		path := filepath.Join(t.TempDir(), "vault.json")
		lockPath := path + ".lock"
		if err := os.WriteFile(path, []byte("vault data"), 0660); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0660); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lockPath, nil, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockPath, mode); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		locker, err := lock(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := locker.Unlock(); err != nil {
			t.Fatal(err)
		}
		after := assertLockPermissions(t, lockPath, mode)
		if !os.SameFile(before, after) || after.Size() != 0 {
			t.Fatal("Existing lock file was replaced or modified")
		}
		assertLockPermissions(t, path, 0660)
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "vault data" {
			t.Fatalf("Vault data changed: %q, %v", data, err)
		}
	}
}

func TestVaultLockPreservesExclusiveLocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	locker, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	other, err := lock(path)
	if err == nil || err.Error() != "Failed to lock "+path {
		if err == nil {
			other.Unlock()
		}
		locker.Unlock()
		t.Fatalf("Second lock should be excluded: %v", err)
	}
	if err := locker.Unlock(); err != nil {
		t.Fatal(err)
	}
	other, err = lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestVaultLockRejectsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not supported on Windows")
	}
	path := filepath.Join(t.TempDir(), "vault.json")
	target := filepath.Join(filepath.Dir(path), "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".lock"); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if locker, err := lock(path); err == nil {
		locker.Unlock()
		t.Fatal("Symlink lock was accepted")
	}
	assertLockPermissions(t, target, 0600)
}

func assertLockPermissions(t *testing.T, path string, mode os.FileMode) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != mode {
		t.Fatalf("Unexpected permissions for %s: got %04o, want %04o", path, info.Mode().Perm(), mode)
	}
	return info
}

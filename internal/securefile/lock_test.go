package securefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLockRejectsDanglingSymlinkWithoutCreatingTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	target := filepath.Join(filepath.Dir(path), "missing")
	if err := os.Symlink(target, path+".lock"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if lock, err := Lock(path, 0640, "Vault"); err == nil {
		lock.Unlock()
		t.Fatal("Accepted dangling lock symlink")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("Lock opened symlink target: %v", err)
	}
}

func TestLockRejectsDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := os.Mkdir(path+".lock", 0700); err != nil {
		t.Fatal(err)
	}
	if lock, err := Lock(path, 0640, "Vault"); err == nil {
		lock.Unlock()
		t.Fatal("Accepted directory as lock")
	}
}

func TestLockDescriptorExcludesSecondLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	first, err := Lock(path, 0640, "Vault")
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Lock(path, 0640, "Vault"); err == nil {
		second.Unlock()
		first.Unlock()
		t.Fatal("Second lock succeeded")
	}
	if err := first.Unlock(); err != nil {
		t.Fatal(err)
	}
	second, err := Lock(path, 0640, "Vault")
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Unlock(); err != nil {
		t.Fatal(err)
	}
}

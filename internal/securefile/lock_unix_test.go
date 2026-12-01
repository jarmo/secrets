//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package securefile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLockRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := syscall.Mkfifo(path+".lock", 0600); err != nil {
		t.Fatal(err)
	}
	if lock, err := Lock(path, 0640, "Vault"); err == nil {
		lock.Unlock()
		t.Fatal("Accepted FIFO as lock")
	}
}

func TestOpenedLockDescriptorDoesNotFollowReplacement(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "vault.json.lock")
	file, err := openLockFile(path, 0640)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(directory, "missing")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if acquired, err := tryLockFile(file); err != nil || !acquired {
		t.Fatalf("Original descriptor could not be locked: %v", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("Replacement symlink target was created: %v", err)
	}
	if second, err := openLockFile(path, 0640); err == nil {
		second.Close()
		t.Fatal("Replacement symlink accepted")
	}
}

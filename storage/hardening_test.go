package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultReadRejectsOversizeBeforeParsing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxVaultFileSize + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := Read(path, []byte("ignored")); err == nil {
		t.Fatal("Oversized vault was accepted")
	}
}

func TestVaultRejectsSymlinksAndDoesNotModifyTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "vault.json")
	original := []byte(`{"Version":2}`)
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := Read(link, nil); err == nil {
		t.Fatal("Read followed a symlink")
	}
	if err := writeVaultFile(link, []byte(`{}`)); err == nil {
		t.Fatal("Write followed a symlink")
	}
	data, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(data, original) {
		t.Fatal("Symlink target changed")
	}
}

func TestVaultAtomicWriteKeepsPrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeVaultFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new" {
		t.Fatalf("Vault not replaced: %s %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("Unexpected vault permissions: %v %v", info, err)
	}
}

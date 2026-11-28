package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadMalformedJSONReturnsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := os.WriteFile(path, []byte("{not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(path, nil); err == nil {
		t.Fatal("expected malformed JSON to return an error")
	}
}

func TestReadDirectoryReturnsError(t *testing.T) {
	if _, err := ReadForUser(t.TempDir(), nil); err == nil {
		t.Fatal("expected an I/O error when vault path is a directory")
	}
}

func TestReadMissingVaultReturnsError(t *testing.T) {
	if _, err := ReadForUser(filepath.Join(t.TempDir(), "missing.json"), nil); !os.IsNotExist(err) {
		t.Fatalf("expected missing vault error, got: %v", err)
	}
}

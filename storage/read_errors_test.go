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
	if _, err := Read(path, []byte("password")); err == nil {
		t.Fatal("expected malformed JSON to return an error")
	}
}

func TestReadDirectoryReturnsError(t *testing.T) {
	if _, err := Read(t.TempDir(), []byte("password")); err == nil {
		t.Fatal("expected an I/O error when vault path is a directory")
	}
}

func TestReadMissingVaultStillReturnsEmptySecrets(t *testing.T) {
	secrets, err := Read(filepath.Join(t.TempDir(), "missing.json"), []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 0 {
		t.Fatalf("expected empty secrets, got: %v", secrets)
	}
}

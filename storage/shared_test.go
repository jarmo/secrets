package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSharedReadRejectsUnknownFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := os.WriteFile(path, []byte(`{"Version":99}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(path, nil); err == nil {
		t.Fatal("Unsupported vault format was not rejected")
	}
}

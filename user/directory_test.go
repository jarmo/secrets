package user

import (
	"path/filepath"
	"testing"
)

func TestDefaultDirectory(t *testing.T) {
	configurationDirectory := t.TempDir()
	usersDirectory := filepath.Join(configurationDirectory, "users")
	if got := DefaultDirectory(configurationDirectory); got != usersDirectory {
		t.Fatalf("Expected user directory %q, got %q", usersDirectory, got)
	}
}

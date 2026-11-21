package path

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigurationRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(`[]`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if _, err := Aliases(link); err == nil {
		t.Fatal("Read a configuration symlink")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Store followed a configuration symlink")
		}
	}()
	Store(link, "vault.json", "vault")
}

func TestConfigurationDoesNotClobberMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	const invalid = "{broken"
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Store accepted malformed config")
			}
		}()
		Store(path, "vault.json", "vault")
	}()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != invalid {
		t.Fatalf("Malformed config overwritten: %q %v", data, err)
	}
}

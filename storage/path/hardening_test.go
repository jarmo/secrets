package path

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigurationRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if _, err := VaultNames(link); err == nil {
		t.Fatal("Read a configuration symlink")
	}
	if _, err := NewVaultPath(link, "vault"); err == nil {
		t.Fatal("Initialization accepted a configuration symlink")
	}
}

func TestConfigurationDoesNotClobberMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	const invalid = "{broken"
	if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewVaultPath(path, "vault"); err == nil {
		t.Fatal("Initialization accepted malformed config")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != invalid {
		t.Fatalf("Malformed config overwritten: %q %v", data, err)
	}
}

func TestVaultDiscoveryRejectsSymlinks(t *testing.T) {
	directory := t.TempDir()
	configuration := filepath.Join(t.TempDir(), "config.json")
	writeConfig := func(dir string) {
		data, err := json.Marshal(map[string]string{"VaultsDir": dir})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(configuration, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(directory)
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "link.json")); err != nil {
		t.Skip(err)
	}
	if names, err := VaultNames(configuration); err != nil || len(names) != 0 {
		t.Fatalf("Discovered symlink: %v, %v", names, err)
	}
	if _, err := Get(configuration, "link"); err == nil {
		t.Fatal("Resolved symlink")
	}
	if _, err := VaultPaths(configuration); err == nil {
		t.Fatal("Destruction discovery skipped symlink")
	}
	link := filepath.Join(t.TempDir(), "vaults")
	if err := os.Symlink(directory, link); err != nil {
		t.Skip(err)
	}
	writeConfig(link)
	if _, err := VaultNames(configuration); err == nil {
		t.Fatal("Followed vault directory symlink")
	}
	writeConfig(filepath.Join(directory, "missing"))
	if _, err := VaultNames(configuration); err == nil {
		t.Fatal("Missing configured directory was accepted")
	}
	if _, err := NewVaultPath(configuration, "vault"); err == nil {
		t.Fatal("Created missing configured directory")
	}
}

package path

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyConfigurationKeepsAliasesAndMigratesOnWrite(t *testing.T) {
	configurationPath := filepath.Join(t.TempDir(), "config.json")
	original := `[ { "Path": "/vault/one.json", "Alias": "one" } ]`
	if err := os.WriteFile(configurationPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if users, err := UsersDirectory(configurationPath); err != nil || users != "" {
		t.Fatalf("Legacy user directory: %q, %v", users, err)
	}
	if vault, err := Get(configurationPath, "one"); err != nil || vault != "/vault/one.json" {
		t.Fatalf("Legacy vault: %q, %v", vault, err)
	}
	Store(configurationPath, "/vault/two.json", "two")
	data, err := os.ReadFile(configurationPath)
	if err != nil {
		t.Fatal(err)
	}
	var updated struct {
		Vaults []config
	}
	if err := json.Unmarshal(data, &updated); err != nil || len(updated.Vaults) != 2 {
		t.Fatalf("Legacy migration failed: %s, %v", data, err)
	}
	if aliases, err := Aliases(configurationPath); err != nil || len(aliases) != 2 {
		t.Fatalf("Aliases after migration: %v, %v", aliases, err)
	}
}

func TestConfiguredUsersDirectoryIsPreservedOnVaultStore(t *testing.T) {
	configurationPath := filepath.Join(t.TempDir(), "config.json")
	usersDirectory := filepath.Join(t.TempDir(), "dropbox", "users")
	data, err := json.Marshal(struct {
		UsersDir string
		Vaults   []config
	}{usersDirectory, []config{{Path: "/vault/one.json", Alias: "one"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configurationPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if actual, err := UsersDirectory(configurationPath); err != nil || actual != usersDirectory {
			t.Fatalf("Configured users directory: %q, %v", actual, err)
		}
		Store(configurationPath, "/vault/another.json", "another")
	}
	if vault, err := Get(configurationPath, "one"); err != nil || vault != "/vault/one.json" {
		t.Fatalf("Original vault changed: %q, %v", vault, err)
	}
}

func TestMissingConfigHasNoConfiguredUsersDirectory(t *testing.T) {
	users, err := UsersDirectory(filepath.Join(t.TempDir(), "missing.json"))
	if users != "" || err != nil {
		t.Fatalf("Missing config: %q, %v", users, err)
	}
}

func TestUsersDirectoryRejectsInvalidConfigurations(t *testing.T) {
	for _, contents := range []string{
		`{"UsersDir":"relative/users", "Vaults":[]}`,
		`{"UsersDir":42,"Vaults":[]}`,
		`{"UsersDir":"/tmp/accounts","Vaults":"not-an-array"}`,
		`{"UsersDir":`,
		`null`,
	} {
		configurationPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(configurationPath, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := UsersDirectory(configurationPath); err == nil {
			t.Fatalf("Accepted invalid configuration: %s", contents)
		}
	}
}

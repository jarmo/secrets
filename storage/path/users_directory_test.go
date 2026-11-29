package path

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestConfiguredDirectories(t *testing.T) {
	configurationPath := filepath.Join(t.TempDir(), "config.json")
	usersDirectory := filepath.Join(t.TempDir(), "users")
	vaultsDirectory := t.TempDir()
	data, err := json.Marshal(map[string]string{"UsersDir": usersDirectory, "VaultsDir": vaultsDirectory})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configurationPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if actual, err := UsersDirectory(configurationPath); err != nil || actual != usersDirectory {
		t.Fatalf("Configured users directory: %q, %v", actual, err)
	}
	if actual, err := VaultsDirectory(configurationPath); err != nil || actual != vaultsDirectory {
		t.Fatalf("Configured vaults directory: %q, %v", actual, err)
	}
	if actual, err := NewVaultPath(configurationPath, "new"); err != nil || actual != filepath.Join(vaultsDirectory, "new.json") {
		t.Fatalf("New vault path: %q, %v", actual, err)
	}
	if actual, err := os.ReadFile(configurationPath); err != nil || string(actual) != string(data) {
		t.Fatalf("Configuration changed: %s, %v", actual, err)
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
		`{"UsersDir":"relative/users"}`,
		`{"VaultsDir":"relative/vaults"}`,
		`{"UsersDir":42}`,
		`{"VaultsDir":null}`,
		`{"VaultsDir":"/one","VaultsDir":"/two"}`,
		`{"vaultsDir":"/one"}`,
		`{"VaultsDir":"/one"} {}`,
		`[{"Path":"/vault/one.json","Alias":"one"}]`,
		`{"UsersDir":"/tmp/accounts","Vaults":[]}`,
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

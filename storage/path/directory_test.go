package path

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveDefaultDirectories(t *testing.T) {
	home, profile, xdg := t.TempDir(), t.TempDir(), t.TempDir()
	for _, tc := range []struct {
		name, xdg, home, profile, want string
	}{
		{"XDG", xdg, home, profile, filepath.Join(xdg, "secrets")},
		{"HOME", "", home, profile, filepath.Join(home, ".config", "secrets")},
		{"USERPROFILE", "", "", profile, filepath.Join(profile, ".config", "secrets")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", tc.xdg)
			t.Setenv("HOME", tc.home)
			t.Setenv("USERPROFILE", tc.profile)
			configuration, err := ResolveConfigurationPath("")
			if err != nil || configuration != filepath.Join(tc.want, "config.json") {
				t.Fatalf("Configuration: %q, %v", configuration, err)
			}
			if directory, err := ResolveUsersDirectory("", ""); err != nil || directory != filepath.Join(tc.want, "users") {
				t.Fatalf("Users directory: %q, %v", directory, err)
			}
			if directory, err := VaultsDirectory(""); err != nil || directory != filepath.Join(tc.want, "vaults") {
				t.Fatalf("Vaults directory: %q, %v", directory, err)
			}
			if _, err := os.Stat(tc.want); !os.IsNotExist(err) {
				t.Fatalf("Resolution created the default directory: %v", err)
			}
		})
	}
}

func TestResolveUsersDirectoryPrecedence(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	configuration := filepath.Join(t.TempDir(), "config.json")
	configured := filepath.Join(t.TempDir(), "users")
	override := filepath.Join(t.TempDir(), "override")
	// User-only operations must not inspect or require the vault directory.
	data, err := json.Marshal(map[string]string{"UsersDir": configured, "VaultsDir": filepath.Join(t.TempDir(), "missing")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configuration, data, 0600); err != nil {
		t.Fatal(err)
	}
	if directory, err := ResolveUsersDirectory(configuration, ""); err != nil || directory != configured {
		t.Fatalf("Configured directory: %q, %v", directory, err)
	}
	if directory, err := ResolveUsersDirectory(configuration, override); err != nil || directory != override {
		t.Fatalf("Override: %q, %v", directory, err)
	}
	if err := os.WriteFile(configuration, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if directory, err := ResolveUsersDirectory(configuration, ""); err != nil || directory != filepath.Join(xdg, "secrets", "users") {
		t.Fatalf("Custom configuration changed default directory: %q, %v", directory, err)
	}
	if err := os.WriteFile(configuration, []byte(`{"Vaults":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveUsersDirectory(configuration, override); err == nil {
		t.Fatal("Explicit configuration was not validated")
	}
}

func TestResolveDirectoriesWithoutHome(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if _, err := ResolveConfigurationPath(""); err == nil {
		t.Fatal("Resolved default configuration without home")
	}
	if _, err := ResolveUsersDirectory("", ""); err == nil {
		t.Fatal("Resolved default users directory without home")
	}
	if _, err := VaultsDirectory(""); err == nil {
		t.Fatal("Resolved default vaults directory without home")
	}
	configuration := filepath.Join(t.TempDir(), "config.json")
	configured, override := t.TempDir(), t.TempDir()
	data, err := json.Marshal(map[string]string{"UsersDir": configured})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configuration, data, 0600); err != nil {
		t.Fatal(err)
	}
	if actual, err := ResolveConfigurationPath(configuration); err != nil || actual != configuration {
		t.Fatalf("Explicit configuration: %q, %v", actual, err)
	}
	if actual, err := ResolveUsersDirectory(configuration, ""); err != nil || actual != configured {
		t.Fatalf("Configured users directory: %q, %v", actual, err)
	}
	if actual, err := ResolveUsersDirectory("", override); err != nil || actual != override {
		t.Fatalf("Standalone override: %q, %v", actual, err)
	}
	if actual, err := ResolveUsersDirectory(configuration, override); err != nil || actual != override {
		t.Fatalf("Override with configuration: %q, %v", actual, err)
	}
}

package path

import (
  "os"
  "path/filepath"
  "testing"
)

func TestAliases(t *testing.T) {
  configuration := filepath.Join(t.TempDir(), "vaults.json")
  Store(configuration, "first.json", "production")
  Store(configuration, "second.json", "development")
  aliases, err := Aliases(configuration)
  if err != nil {
    t.Fatal(err)
  }
  if len(aliases) != 2 || aliases[0] != "production" || aliases[1] != "development" {
    t.Fatalf("Unexpected vault aliases: %v", aliases)
  }
}

func TestStoreCreatesConfigurationDirectory(t *testing.T) {
  configuration := filepath.Join(t.TempDir(), "new", "secrets", "config.json")
  Store(configuration, "foo.json", "foo")

  vaultPath, err := Get(configuration, "foo")
  if err != nil {
    t.Fatal(err)
  }
  expectedVaultPath, err := filepath.Abs("foo.json")
  if err != nil {
    t.Fatal(err)
  }
  if vaultPath != expectedVaultPath {
    t.Fatalf("Unexpected vault path: %s", vaultPath)
  }

  directory, err := os.Stat(filepath.Dir(configuration))
  if err != nil {
    t.Fatal(err)
  }
  if directory.Mode().Perm()&0077 != 0 {
    t.Fatalf("Configuration directory is accessible to other users: %s", directory.Mode())
  }

  file, err := os.Stat(configuration)
  if err != nil {
    t.Fatal(err)
  }
  if file.Mode().Perm()&0077 != 0 {
    t.Fatalf("Configuration file is accessible to other users: %s", file.Mode())
  }
}

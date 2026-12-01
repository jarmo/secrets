package path

import (
  "encoding/json"
  "os"
  "path/filepath"
  "reflect"
  "testing"
)

func TestVaultNames(t *testing.T) {
  directory := t.TempDir()
  configuration := filepath.Join(t.TempDir(), "config.json")
  data, err := json.Marshal(map[string]string{"VaultsDir": directory})
  if err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(configuration, data, 0600); err != nil {
    t.Fatal(err)
  }
  for _, name := range []string{"production.json", "development.json", "Dev.json", "development-2.json", ".hidden.json", "production.json.lock", "backup.tmp", "invalid name.json"} {
    if err := os.WriteFile(filepath.Join(directory, name), nil, 0600); err != nil {
      t.Fatal(err)
    }
  }
  if err := os.Mkdir(filepath.Join(directory, "nested.json"), 0700); err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(filepath.Join(directory, "nested.json", "nested.json"), nil, 0600); err != nil {
    t.Fatal(err)
  }
  names, err := VaultNames(configuration)
  if err != nil || !reflect.DeepEqual(names, []string{"Dev", "development", "development-2", "production"}) {
    t.Fatalf("Unexpected vault names: %v, %v", names, err)
  }
  if _, err := VaultPaths(configuration); err == nil {
    t.Fatal("Unsafe filename was silently skipped during destruction discovery")
  }
  if err := os.Remove(filepath.Join(directory, "invalid name.json")); err != nil {
    t.Fatal(err)
  }
  paths, err := VaultPaths(configuration)
  if err != nil || len(paths) != len(names) {
    t.Fatalf("Unexpected vault paths: %v, %v", paths, err)
  }
  for _, name := range names {
    if actual, err := Get(configuration, name); err != nil || actual != filepath.Join(directory, name+".json") {
      t.Fatalf("Unexpected path: %q, %v", actual, err)
    }
  }
  for _, name := range []string{"", ".", "..", "../production", "a/b", `a\b`, ".hidden", "missing", "nested", "production.json", "PRODUCTION"} {
    if _, err := Get(configuration, name); err == nil {
      t.Fatalf("Resolved invalid or missing vault: %q", name)
    }
  }
  if err := os.Rename(filepath.Join(directory, "production.json"), filepath.Join(directory, "renamed.json")); err != nil {
    t.Fatal(err)
  }
  if _, err := Get(configuration, "renamed"); err != nil {
    t.Fatal(err)
  }
  if _, err := Get(configuration, "production"); err == nil {
    t.Fatal("Old name still resolves after rename")
  }
}

func TestDefaultVaultDirectory(t *testing.T) {
  home := t.TempDir()
  t.Setenv("XDG_CONFIG_HOME", home)
  configuration := filepath.Join(home, "secrets", "config.json")
  if names, err := VaultNames(configuration); err != nil || len(names) != 0 {
    t.Fatalf("Missing default directory: %v, %v", names, err)
  }
  if _, err := VaultPaths(configuration); err == nil {
    t.Fatal("Missing directory accepted for destruction discovery")
  }
  vaultPath, err := NewVaultPath(configuration, "foo")
  if err != nil || vaultPath != filepath.Join(home, "secrets", "vaults", "foo.json") {
    t.Fatalf("Unexpected new vault path: %q, %v", vaultPath, err)
  }
  directory, err := os.Stat(filepath.Dir(vaultPath))
  if err != nil || directory.Mode().Perm()&0077 != 0 {
    t.Fatalf("Default vault directory is not private: %v, %v", directory, err)
  }
  if _, err := os.Stat(configuration); !os.IsNotExist(err) {
    t.Fatalf("Configuration file was created: %v", err)
  }
  if _, err := NewVaultPath(configuration, "../escape"); err == nil {
    t.Fatal("Accepted traversal in new vault name")
  }
}

func TestVaultSourceDirectoryOverride(t *testing.T) {
  configured := t.TempDir()
  override := t.TempDir()
  configuration := filepath.Join(t.TempDir(), "config.json")
  data, err := json.Marshal(map[string]string{"VaultsDir": configured})
  if err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(configuration, data, 0600); err != nil {
    t.Fatal(err)
  }
  for _, file := range []string{filepath.Join(configured, "configured.json"), filepath.Join(override, "override.json")} {
    if err := os.WriteFile(file, nil, 0600); err != nil {
      t.Fatal(err)
    }
  }
  source := VaultSource{ConfigurationPath: configuration, Directory: override}
  vaults, err := source.Vaults()
  expected := filepath.Join(override, "override.json")
  if err != nil || !reflect.DeepEqual(vaults, []VaultFile{{Name: "override", Path: expected}}) {
    t.Fatalf("Unexpected override vaults: %v, %v", vaults, err)
  }
  if actual, err := source.Get("override"); err != nil || actual != expected {
    t.Fatalf("Unexpected override path: %q, %v", actual, err)
  }
  for _, name := range []string{"configured", "../configured", "OVERRIDE"} {
    if _, err := source.Get(name); err == nil {
      t.Fatalf("Resolved vault outside the selected names: %q", name)
    }
  }
  if names, err := VaultNames(configuration); err != nil || !reflect.DeepEqual(names, []string{"configured"}) {
    t.Fatalf("Configuration-based discovery changed: %v, %v", names, err)
  }
  if err := os.Symlink(expected, filepath.Join(override, "link.json")); err != nil {
    t.Skip(err)
  }
  if _, err := source.Get("link"); err == nil {
    t.Fatal("Resolved symlinked vault")
  }
  if vaults, err := source.Vaults(); err != nil || len(vaults) != 1 {
    t.Fatalf("Symlinked vault was not ignored: %v, %v", vaults, err)
  }
  if err := os.Rename(expected, filepath.Join(override, "renamed.json")); err != nil {
    t.Fatal(err)
  }
  if _, err := source.Get("renamed"); err != nil {
    t.Fatal(err)
  }
  if _, err := source.Get("override"); err == nil {
    t.Fatal("Old vault name still resolves")
  }
  link := filepath.Join(t.TempDir(), "link")
  if err := os.Symlink(override, link); err != nil {
    t.Skip(err)
  }
  for _, directory := range []string{"relative", filepath.Join(override, "missing"), link, filepath.Join(override, "renamed.json")} {
    source.Directory = directory
    if _, err := source.Vaults(); err == nil {
      t.Fatalf("Accepted invalid override directory: %q", directory)
    }
    if _, err := source.Get("configured"); err == nil {
      t.Fatalf("Fell back to configuration with invalid override: %q", directory)
    }
  }
}

func TestConfigurationRejectsWritablePermissions(t *testing.T) {
 file := filepath.Join(t.TempDir(), "config.json")
 if err := os.WriteFile(file, []byte(`{}`), 0600); err != nil { t.Fatal(err) }
 for _, mode := range []os.FileMode{0600, 0644, 0664, 0666, 0620, 0602} {
  if err := os.Chmod(file, mode); err != nil { t.Fatal(err) }
  if info, err := os.Stat(file); err != nil || info.Mode().Perm() != mode { t.Skip("Filesystem does not support POSIX permissions") }
  if _, err := loadConfiguration(file); (err != nil) != (mode&0022 != 0) { t.Fatalf("Mode %o: %v", mode, err) }
 }
}

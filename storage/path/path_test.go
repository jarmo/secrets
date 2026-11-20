package path

import (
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

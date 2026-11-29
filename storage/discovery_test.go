package storage

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/storage/path"
	"github.com/jarmo/secrets/user"
)

func TestAccessibleVaults(t *testing.T) {
	directory := t.TempDir()
	alice, err := user.New("alice", []byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := alice.Unlock([]byte("alice-password"))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := user.New("bob", []byte("bob-password"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zeta", "alpha"} {
		if err := InitializeForUser(filepath.Join(directory, name+".json"), alice.Identity); err != nil {
			t.Fatal(err)
		}
	}
	if err := InitializeForUser(filepath.Join(directory, "private.json"), bob.Identity); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "bad.json"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(directory, "alpha.json"), filepath.Join(directory, "linked.json")); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(directory, "alpha.json")
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(shared.Data)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	shared.Data = base64.StdEncoding.EncodeToString(ciphertext)
	data, err = json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadForUser(vaultPath, key); err == nil {
		t.Fatal("Tampered ciphertext decrypted")
	}
	source := path.VaultSource{Directory: directory}
	want := []path.VaultFile{{Name: "alpha", Path: vaultPath}, {Name: "zeta", Path: filepath.Join(directory, "zeta.json")}}
	if vaults, err := AccessibleVaults(source, key); err != nil || !reflect.DeepEqual(vaults, want) {
		t.Fatalf("Unexpected accessible vaults: %v, %v", vaults, err)
	}
	if vaults, err := AccessibleVaults(source, nil); err != nil || len(vaults) != 0 {
		t.Fatalf("Unauthenticated discovery: %v, %v", vaults, err)
	}
	if _, err := AccessibleVaults(path.VaultSource{Directory: filepath.Join(directory, "missing")}, key); err == nil {
		t.Fatal("Directory discovery error was ignored")
	}
}

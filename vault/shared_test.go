package vault

import (
	"encoding/json"
	"io/ioutil"
	"path/filepath"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/storage"
)

func TestChangePasswordWithSharedVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	shared, err := crypto.EncryptShared([]byte("original"), "alice", []secret.Secret{secret.New("name", "value")})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := ioutil.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ChangePassword(path, []byte("original"), []byte("new"), []byte("mismatched")); err == nil {
		t.Fatal("Password confirmation mismatch was accepted")
	}
	if err := ChangePassword(path, []byte("original"), []byte("new-password"), []byte("new-password")); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Read(path, []byte("original")); err == nil {
		t.Fatal("Old password still unlocks shared vault")
	}
	if entries, err := storage.Read(path, []byte("new-password")); err != nil || len(entries) != 1 || entries[0].Value != "value" {
		t.Fatalf("New password cannot read secrets: %v, %v", entries, err)
	}
}

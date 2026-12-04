package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/jarmo/secrets/secret"
)

func TestHybridRequiresBothKeyComponentsAndAuthenticatesWrapper(t *testing.T) {
	identity, key := testIdentity(t)
	shared, err := EncryptSharedForIdentity(identity, []secret.Secret{secret.New("name", "value")})
	if err != nil {
		t.Fatal(err)
	}
	classicalOnly := &IdentityPrivateKey{classical: key.classical}
	otherClassical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other := testIdentity(t)
	for _, wrong := range []*IdentityPrivateKey{classicalOnly, {classical: otherClassical, quantum: key.quantum}, {classical: key.classical, quantum: other.quantum}} {
		if _, err := DecryptSharedForUser(wrong, shared); err == nil {
			t.Fatal("Hybrid wrapper accepted one missing or incorrect component")
		}
	}
	wrapped, err := base64.StdEncoding.DecodeString(shared.Users[0].VaultKey)
	if err != nil || len(wrapped) != hybridWrappedSize {
		t.Fatalf("Wrapper length: %d %v", len(wrapped), err)
	}
	for _, offset := range []int{0, 32, hybridHeaderSize, len(wrapped) - 1} {
		tampered := shared
		tampered.Users = append([]SharedUser(nil), shared.Users...)
		candidate := bytes.Clone(wrapped)
		candidate[offset] ^= 1
		tampered.Users[0].VaultKey = base64.StdEncoding.EncodeToString(candidate)
		if _, err := DecryptSharedForUser(key, tampered); err == nil {
			t.Fatalf("Tampering accepted at %d", offset)
		}
	}
	downgraded := shared
	downgraded.Version = 2
	if _, err := DecryptSharedForUser(key, downgraded); err == nil {
		t.Fatal("Version downgrade accepted")
	}
}

func TestHybridMigrationRotatesActualDataKey(t *testing.T) {
	password := []byte("test-password")
	classical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := &IdentityPrivateKey{classical: classical}
	oldIdentity, err := encryptIdentity(password, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	var vaultKey [32]byte
	if _, err := rand.Read(vaultKey[:]); err != nil {
		t.Fatal(err)
	}
	entries := []secret.Secret{secret.New("name", "value")}
	data, nonce, err := encryptSharedData(&vaultKey, entries)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := wrapSharedKey(classical.PublicKey(), &vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	shared := Shared{Version: 2, Data: data, Nonce: nonce, Users: []SharedUser{{Name: identityUserName(&vaultKey, oldKey.PublicKey(), 2), VaultKey: wrapped}}}
	hybrid, key, err := UpgradeIdentity(password, oldIdentity)
	if err != nil {
		t.Fatal(err)
	}
	updated, result, err := MigrateShared(key, shared, []NamedIdentity{{Username: "alice", Identity: hybrid}})
	if err != nil || !result.Migrated {
		t.Fatalf("Migrate: %+v %v", result, err)
	}
	newVaultKey, err := unlockIdentity(key, updated)
	if err != nil || newVaultKey == vaultKey {
		t.Fatalf("Vault key not rotated: %v", err)
	}
	if _, err := decryptSharedData(&vaultKey, updated); err == nil {
		t.Fatal("Historical data key decrypts new vault")
	}
	if got, err := DecryptSharedForUser(key, updated); err != nil || len(got) != 1 || got[0] != entries[0] {
		t.Fatalf("Migration lost data: %v", err)
	}
}

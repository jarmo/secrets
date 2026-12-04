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

func TestIdentityParsersRequireBothComponents(t *testing.T) {
	identity, key := testIdentity(t)
	if _, err := NewIdentityPrivateKey(key.classical.Bytes()); err == nil {
		t.Fatal("Classical private key parsed")
	}
	identity.PublicKey = base64.StdEncoding.EncodeToString(key.classical.PublicKey().Bytes())
	if _, err := identity.ParsePublicKey(); err == nil {
		t.Fatal("Classical public key parsed")
	}
	if err := ValidateIdentity(identity); err == nil {
		t.Fatal("Classical identity validated")
	}
	if _, err := EncryptSharedForIdentity(identity, nil); err == nil {
		t.Fatal("Classical identity initialized vault")
	}
}

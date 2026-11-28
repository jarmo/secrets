package storage

import (
	"crypto/ecdh"
	"encoding/json"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
)

func AssociateUserForUser(path string, privateKey *ecdh.PrivateKey, identity crypto.Identity) error {
	if err := requireVault(path); err != nil {
		return err
	}
	fileLock, err := lock(path)
	if err != nil {
		return err
	}
	defer fileLock.Unlock()

	shared, err := loadUserVault(path)
	if err != nil {
		return err
	}
	updated, err := crypto.AssociateIdentityForUser(privateKey, shared, identity)
	if err != nil {
		return err
	}
	return saveVault(path, updated)
}

func CanAccessForUser(path string, privateKey *ecdh.PrivateKey) error {
	shared, err := loadUserVault(path)
	if err != nil {
		return err
	}
	return crypto.CanAccessSharedForUser(privateKey, shared)
}

func ReadForUser(path string, privateKey *ecdh.PrivateKey) ([]secret.Secret, error) {
	shared, err := loadUserVault(path)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptSharedForUser(privateKey, shared)
}

func WriteForUser(path string, privateKey *ecdh.PrivateKey, secrets []secret.Secret) error {
	if err := requireVault(path); err != nil {
		return err
	}
	fileLock, err := lock(path)
	if err != nil {
		return err
	}
	defer fileLock.Unlock()

	shared, err := loadUserVault(path)
	if err != nil {
		return err
	}
	updated, err := crypto.ReencryptSharedForUser(privateKey, shared, secrets)
	if err != nil {
		return err
	}
	return saveVault(path, updated)
}

func loadUserVault(path string) (crypto.Shared, error) {
	data, err := readVaultFile(path)
	if err != nil {
		return crypto.Shared{}, err
	}
	_, err = vaultVersion(data)
	if err != nil {
		return crypto.Shared{}, err
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		return crypto.Shared{}, err
	}
	return shared, nil
}

func requireVault(path string) error {
	_, err := readVaultFile(path)
	return err
}

func saveVault(path string, shared crypto.Shared) error {
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		return err
	}
	return writeVaultFile(path, data)
}

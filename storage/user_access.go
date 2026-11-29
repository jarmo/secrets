package storage

import (
	"crypto/ecdh"
	"os"
	"strings"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

func ListUsersForUser(vaultPath, usersDirectory string, privateKey *ecdh.PrivateKey) ([]crypto.VaultUser, error) {
	shared, err := loadUserVault(vaultPath)
	if err != nil {
		return nil, err
	}
	identities, err := loadNamedIdentities(usersDirectory)
	if err != nil {
		return nil, err
	}
	return crypto.ListSharedUsersForUser(privateKey, shared, identities)
}

func RemoveUserForUser(vaultPath, usersDirectory, username string, privateKey *ecdh.PrivateKey) error {
	return updateVault(vaultPath, func(shared crypto.Shared) (crypto.Shared, error) {
		identities, err := loadNamedIdentities(usersDirectory)
		if err != nil {
			return crypto.Shared{}, err
		}
		return crypto.RemoveSharedIdentityForUser(privateKey, shared, username, identities)
	})
}

func loadNamedIdentities(directory string) ([]crypto.NamedIdentity, error) {
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	identities := make([]crypto.NamedIdentity, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || strings.HasSuffix(entry.Name(), ".pending.json") {
			continue
		}
		username := strings.TrimSuffix(entry.Name(), ".json")
		record, err := user.Load(directory, username)
		if err != nil {
			return nil, err
		}
		identities = append(identities, crypto.NamedIdentity{Username: username, Identity: record.Identity})
	}
	return identities, nil
}

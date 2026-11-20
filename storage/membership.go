package storage

import (
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/member"
)

func ListMembers(vaultPath, membersDirectory string, password []byte) ([]crypto.VaultMember, error) {
	shared, err := loadMemberVault(vaultPath)
	if err != nil {
		return nil, err
	}
	identities, err := loadNamedIdentities(membersDirectory)
	if err != nil {
		return nil, err
	}
	return crypto.ListSharedMembers(password, shared, identities)
}

func ListMembersForMember(vaultPath, membersDirectory string, privateKey *ecdh.PrivateKey) ([]crypto.VaultMember, error) {
	shared, err := loadMemberVault(vaultPath)
	if err != nil {
		return nil, err
	}
	identities, err := loadNamedIdentities(membersDirectory)
	if err != nil {
		return nil, err
	}
	return crypto.ListSharedMembersForMember(privateKey, shared, identities)
}

func RemoveMember(vaultPath, membersDirectory, username string, password []byte) error {
	if err := requireVault(vaultPath); err != nil {
		return err
	}
	fileLock, err := lock(vaultPath)
	if err != nil {
		return err
	}
	defer fileLock.Unlock()

	shared, err := loadMemberVault(vaultPath)
	if err != nil {
		return err
	}
	identities, err := loadNamedIdentities(membersDirectory)
	if err != nil {
		return err
	}
	updated, err := crypto.RemoveSharedIdentity(password, shared, username, identities)
	if err != nil {
		return err
	}
	return saveRotatedVault(vaultPath, updated)
}

func RemoveMemberForMember(vaultPath, membersDirectory, username string, privateKey *ecdh.PrivateKey) error {
	if err := requireVault(vaultPath); err != nil {
		return err
	}
	fileLock, err := lock(vaultPath)
	if err != nil {
		return err
	}
	defer fileLock.Unlock()

	shared, err := loadMemberVault(vaultPath)
	if err != nil {
		return err
	}
	identities, err := loadNamedIdentities(membersDirectory)
	if err != nil {
		return err
	}
	updated, err := crypto.RemoveSharedIdentityForMember(privateKey, shared, username, identities)
	if err != nil {
		return err
	}
	return saveRotatedVault(vaultPath, updated)
}

func RemoveVaultPasswordForMember(vaultPath, membersDirectory string, privateKey *ecdh.PrivateKey) error {
	if err := requireVault(vaultPath); err != nil {
		return err
	}
	fileLock, err := lock(vaultPath)
	if err != nil {
		return err
	}
	defer fileLock.Unlock()

	shared, err := loadMemberVault(vaultPath)
	if err != nil {
		return err
	}
	identities, err := loadNamedIdentities(membersDirectory)
	if err != nil {
		return err
	}
	updated, err := crypto.RemoveSharedPasswordsForMember(privateKey, shared, identities)
	if err != nil {
		return err
	}
	return saveRotatedVault(vaultPath, updated)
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
		record, err := member.Load(directory, username)
		if err != nil {
			return nil, err
		}
		identities = append(identities, crypto.NamedIdentity{Username: username, Identity: record.Identity})
	}
	return identities, nil
}

func saveRotatedVault(path string, shared crypto.Shared) error {
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".vault-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

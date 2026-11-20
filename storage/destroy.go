package storage

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jarmo/secrets/member"
)

func DestroyMember(vaultPaths []string, membersDirectory, username string, actingKey *ecdh.PrivateKey) error {
	if len(vaultPaths) == 0 {
		return errors.New("No configured vaults to verify membership against")
	}
	if actingKey == nil {
		return errors.New("Member authentication is required")
	}
	record, err := member.Load(membersDirectory, username)
	if err != nil {
		return err
	}
	if record.Identity.PublicKey == base64.StdEncoding.EncodeToString(actingKey.PublicKey().Bytes()) {
		return errors.New("A member cannot destroy their own account")
	}

	var affectedVaults []string
	checked := make(map[string]bool)
	for _, vaultPath := range vaultPaths {
		absolutePath, err := filepath.Abs(vaultPath)
		if err != nil {
			return err
		}
		if checked[absolutePath] {
			continue
		}
		checked[absolutePath] = true
		if err := requireVault(absolutePath); err != nil {
			return fmt.Errorf("Vault %s: %w", absolutePath, err)
		}
		data, err := os.ReadFile(absolutePath)
		if err != nil {
			return err
		}
		version, err := vaultVersion(data)
		if err != nil {
			return fmt.Errorf("Vault %s: %w", absolutePath, err)
		}
		if version == 0 {
			continue
		}
		members, err := ListMembersForMember(absolutePath, membersDirectory, actingKey)
		if err != nil {
			return fmt.Errorf("Cannot inspect vault %s: %w", absolutePath, err)
		}
		found := false
		remainingMembers := 0
		for _, vaultMember := range members {
			if vaultMember.PasswordBased {
				continue
			}
			if vaultMember.Name == username {
				found = true
			} else {
				remainingMembers++
			}
		}
		if found {
			if remainingMembers == 0 {
				return fmt.Errorf("Cannot destroy the last member of vault %s", absolutePath)
			}
			affectedVaults = append(affectedVaults, absolutePath)
		}
	}

	for _, vaultPath := range affectedVaults {
		if err := RemoveMemberForMember(vaultPath, membersDirectory, username, actingKey); err != nil {
			return fmt.Errorf("Cannot remove member from vault %s: %w", vaultPath, err)
		}
	}
	return member.Destroy(membersDirectory, username)
}

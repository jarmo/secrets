package storage

import (
	"encoding/json"

	"github.com/jarmo/secrets/crypto"
)

func InitializeForUser(path string, identity crypto.Identity) error {
	shared, err := crypto.EncryptSharedForIdentity(identity, nil)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		return err
	}
	return initializeVaultFile(path, data)
}

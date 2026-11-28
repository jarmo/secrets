package storage

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/jarmo/secrets/crypto"
)

func vaultVersion(data []byte) (int, error) {
	var header struct{ Version int }
	if err := json.Unmarshal(data, &header); err != nil {
		return 0, err
	}
	if header.Version == 0 {
		return 0, crypto.ErrLegacyVault
	}
	if header.Version != 2 {
		return 0, fmt.Errorf("Unsupported vault version: %d", header.Version)
	}
	return header.Version, nil
}

func initializeVaultFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if int64(len(data)) > maxVaultFileSize {
		file.Close()
		os.Remove(path)
		return fmt.Errorf("Vault exceeds maximum size of %d bytes", maxVaultFileSize)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}



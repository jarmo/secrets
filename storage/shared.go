package storage

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"os"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
)

func vaultVersion(data []byte) (int, error) {
	var header struct{ Version int }
	if err := json.Unmarshal(data, &header); err != nil {
		return 0, err
	}
	if header.Version != 0 && header.Version != 2 {
		return 0, fmt.Errorf("Unsupported vault version: %d", header.Version)
	}
	return header.Version, nil
}

// Ordinary writes preserve the existing vault format; they never migrate v1.
func encryptForStorage(path string, password []byte, secrets []secret.Secret) ([]byte, error) {
	existing, err := ioutil.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(existing) == 0 {
		return json.MarshalIndent(crypto.Encrypt(password, secrets), "", "  ")
	}
	version, err := vaultVersion(existing)
	if err != nil {
		return nil, err
	}
	if version == 0 {
		return json.MarshalIndent(crypto.Encrypt(password, secrets), "", "  ")
	}
	var shared crypto.Shared
	if err := json.Unmarshal(existing, &shared); err != nil {
		return nil, err
	}
	updated, err := crypto.ReencryptShared(password, shared, secrets)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(updated, "", "  ")
}

// ChangeSharedPassword updates the password of a v2 member. It reports false
// for legacy vaults so that the existing password-change flow can handle them.
func ChangeSharedPassword(path string, oldPassword, newPassword []byte) (bool, error) {
	fileLock, err := lock(path)
	if err != nil {
		return false, err
	}
	defer fileLock.Unlock()

	data, err := ioutil.ReadFile(path)
	if err != nil {
		return false, err
	}
	version, err := vaultVersion(data)
	if err != nil {
		return false, err
	}
	if version == 0 {
		return false, nil
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		return true, err
	}
	updated, err := crypto.ChangeSharedPassword(oldPassword, newPassword, shared)
	if err != nil {
		return true, err
	}
	output, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return true, err
	}
	return true, ioutil.WriteFile(path, output, 0600)
}

package member

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const setupCodeLifetime = 48 * time.Hour

const maxPendingFileSize = 4 * 1024

type pendingMember struct {
	Version       int
	Username      string
	SetupCodeHash string
	ExpiresAt     time.Time
}

func CreatePending(directory, username string) (string, time.Time, error) {
	if !validUsername.MatchString(username) {
		return "", time.Time{}, errors.New("Invalid member username")
	}
	if err := ensurePrivateDirectory(directory); err != nil {
		return "", time.Time{}, err
	}
	if _, err := os.Lstat(memberPath(directory, username)); err == nil {
		return "", time.Time{}, fmt.Errorf("Member %s already exists: %w", username, os.ErrExist)
	} else if !os.IsNotExist(err) {
		return "", time.Time{}, err
	}

	pendingPath := pendingMemberPath(directory, username)
	if existing, err := loadPending(directory, username); err == nil {
		if time.Now().Before(existing.ExpiresAt) {
			return "", time.Time{}, fmt.Errorf("Member %s is awaiting activation: %w", username, os.ErrExist)
		}
		if err := os.Remove(pendingPath); err != nil {
			return "", time.Time{}, err
		}
	} else if !os.IsNotExist(err) {
		return "", time.Time{}, err
	}

	codeBytes := make([]byte, 32)
	if _, err := rand.Read(codeBytes); err != nil {
		return "", time.Time{}, err
	}
	expiresAt := time.Now().UTC().Add(setupCodeLifetime)
	codeHash := sha256.Sum256(codeBytes)
	pending := pendingMember{
		Version:       1,
		Username:      username,
		SetupCodeHash: base64.RawURLEncoding.EncodeToString(codeHash[:]),
		ExpiresAt:     expiresAt,
	}
	data, err := json.MarshalIndent(pending, "", "  ")
	if err != nil {
		return "", time.Time{}, err
	}
	if err := writeExclusiveFile(pendingPath, data); err != nil {
		return "", time.Time{}, err
	}
	return base64.RawURLEncoding.EncodeToString(codeBytes), expiresAt, nil
}

func Activate(directory, username, setupCode string, password []byte) error {
	pending, err := loadPending(directory, username)
	if err != nil {
		return err
	}
	if !time.Now().Before(pending.ExpiresAt) {
		return errors.New("Member setup code has expired")
	}
	codeBytes, err := base64.RawURLEncoding.DecodeString(setupCode)
	if err != nil || len(codeBytes) != 32 {
		return errors.New("Invalid member setup code")
	}
	storedHash, err := base64.RawURLEncoding.DecodeString(pending.SetupCodeHash)
	if err != nil || len(storedHash) != sha256.Size {
		return errors.New("Invalid member setup record")
	}
	codeHash := sha256.Sum256(codeBytes)
	if subtle.ConstantTimeCompare(storedHash, codeHash[:]) != 1 {
		return errors.New("Invalid member setup code")
	}
	if err := Register(directory, username, password); err != nil {
		return err
	}
	return os.Remove(pendingMemberPath(directory, username))
}

func loadPending(directory, username string) (pendingMember, error) {
	if !validUsername.MatchString(username) {
		return pendingMember{}, errors.New("Invalid member username")
	}
	if err := checkPrivateDirectory(directory); err != nil {
		return pendingMember{}, err
	}
	path := pendingMemberPath(directory, username)
	info, err := os.Lstat(path)
	if err != nil {
		return pendingMember{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxPendingFileSize {
		return pendingMember{}, errors.New("Invalid member setup file")
	}
	file, err := os.Open(path)
	if err != nil {
		return pendingMember{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPendingFileSize+1))
	if err != nil {
		return pendingMember{}, err
	}
	if len(data) > maxPendingFileSize {
		return pendingMember{}, errors.New("Invalid member setup file")
	}
	var pending pendingMember
	if err := json.Unmarshal(data, &pending); err != nil {
		return pendingMember{}, err
	}
	if pending.Version != 1 || pending.Username != username || pending.ExpiresAt.IsZero() {
		return pendingMember{}, errors.New("Invalid member setup record")
	}
	if _, err := base64.RawURLEncoding.DecodeString(pending.SetupCodeHash); err != nil {
		return pendingMember{}, fmt.Errorf("Invalid member setup record: %w", err)
	}
	return pending, nil
}

func pendingMemberPath(directory, username string) string {
	return filepath.Join(directory, username+".pending.json")
}

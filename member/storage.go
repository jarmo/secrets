package member

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxMemberFileSize = 16 * 1024

func Register(directory, username string, password []byte) error {
	member, err := New(username, password)
	if err != nil {
		return err
	}
	if err := ensurePrivateDirectory(directory); err != nil {
		return err
	}
	data, err := json.MarshalIndent(member, "", "  ")
	if err != nil {
		return err
	}
	return writeExclusiveFile(memberPath(directory, username), data)
}

func Load(directory, username string) (Member, error) {
	if !validUsername.MatchString(username) {
		return Member{}, errors.New("Invalid member username")
	}
	if err := checkPrivateDirectory(directory); err != nil {
		return Member{}, err
	}
	path := memberPath(directory, username)
	info, err := os.Lstat(path)
	if err != nil {
		return Member{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxMemberFileSize {
		return Member{}, errors.New("Invalid member file")
	}
	file, err := os.Open(path)
	if err != nil {
		return Member{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxMemberFileSize+1))
	if err != nil {
		return Member{}, err
	}
	if len(data) > maxMemberFileSize {
		return Member{}, errors.New("Invalid member file")
	}
	var member Member
	if err := json.Unmarshal(data, &member); err != nil {
		return Member{}, err
	}
	if member.Username != username {
		return Member{}, errors.New("Member username does not match its file")
	}
	return member, member.Validate()
}

func Authenticate(directory, username string, password []byte) (Member, *ecdh.PrivateKey, error) {
	member, err := Load(directory, username)
	if err != nil {
		return Member{}, nil, err
	}
	privateKey, err := member.Unlock(password)
	if err != nil {
		return Member{}, nil, err
	}
	return member, privateKey, nil
}

func ChangePassword(directory, username string, currentPassword, newPassword []byte) error {
	member, err := Load(directory, username)
	if err != nil {
		return err
	}
	updated, err := member.ChangePassword(currentPassword, newPassword)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".member-*")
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
	return os.Rename(file.Name(), memberPath(directory, username))
}

func memberPath(directory, username string) string {
	return filepath.Join(directory, username+".json")
}

func ensurePrivateDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	return checkPrivateDirectory(directory)
}

func checkPrivateDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("Member directory must be private: %s", directory)
	}
	return nil
}

func writeExclusiveFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(file.Name())
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(file.Name())
		return err
	}
	if err := file.Close(); err != nil {
		os.Remove(file.Name())
		return err
	}
	return nil
}

func Destroy(directory, username string) error {
	if _, err := Load(directory, username); err != nil {
		return err
	}
	return os.Remove(memberPath(directory, username))
}

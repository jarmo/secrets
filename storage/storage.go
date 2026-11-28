package storage

import (
	"errors"
	"time"
	"os"

	"github.com/juju/fslock"
)

func lock(path string) (*fslock.Lock, error) {
	// Lock a stable sidecar inode: vault files are replaced atomically by rename.
	// Locking the vault inode itself would no longer serialize later writers.
	lockPath := path + ".lock"
	if err := prepareVaultLock(lockPath); err != nil {
		return nil, err
	}
	lock := fslock.New(lockPath)
	for i := 0; i < 5; i++ {
		err := lock.TryLock()
		if err == nil {
			return lock, nil
		}
		time.Sleep(100 * time.Millisecond)
	}

	return nil, errors.New("Failed to lock " + path)
}

func prepareVaultLock(lockPath string) error {
	for {
		info, err := os.Lstat(lockPath)
		if os.IsNotExist(err) {
			file, err := os.OpenFile(lockPath, os.O_RDONLY|os.O_CREATE|os.O_EXCL, 0640)
			if os.IsExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			defer file.Close()
			return file.Chmod(0640)
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("Vault lock must be a regular file")
		}
		return nil
	}
}

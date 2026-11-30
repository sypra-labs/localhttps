//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// Windows user configuration directories inherit the current user's ACL. Go's
// portable API cannot inspect those ACLs, but it still rejects links and forces
// restrictive creation modes where the filesystem supports them.
func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("LocalHTTPS private directory must be a real directory")
	}
	return nil
}

func verifyOwnedFile(path string, _ bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("LocalHTTPS private file must be a regular file")
	}
	return nil
}

func readOwnedFile(path string, secret bool) ([]byte, error) {
	if err := verifyOwnedFile(path, secret); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func writeOwnedFile(path string, content []byte, mode os.FileMode, secret bool) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("LocalHTTPS private file must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return verifyOwnedFile(path, secret)
}

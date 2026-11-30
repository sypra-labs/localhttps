//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ensurePrivateDirectory makes a directory usable only by the daemon owner.
func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	if err := os.Chmod(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Getuid()) || info.Mode().Perm()&0077 != 0 {
		return errors.New("LocalHTTPS private directory is not owner-only")
	}
	return nil
}

// verifyOwnedFile rejects links, non-regular files, foreign owners, and files
// that are writable by another user. secret additionally rejects all group and
// other access, which is required for private keys and control tokens.
func verifyOwnedFile(path string, secret bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Getuid()) {
		return errors.New("LocalHTTPS private file must be an owner-controlled regular file")
	}
	permissions := info.Mode().Perm()
	if permissions&0022 != 0 || (secret && permissions&0077 != 0) {
		return errors.New("LocalHTTPS private file permissions are unsafe")
	}
	return nil
}

func readOwnedFile(path string, secret bool) ([]byte, error) {
	if err := verifyOwnedFile(path, secret); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// writeOwnedFile stages content in the same private directory, fsyncs it, then
// atomically replaces the destination. The containing directories are
// owner-only, so another user cannot race the final path between these checks.
func writeOwnedFile(path string, content []byte, mode os.FileMode, secret bool) error {
	if info, err := os.Lstat(path); err == nil {
		if err := verifyOwnedFile(path, secret); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("LocalHTTPS private file must be regular")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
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
	if err := verifyOwnedFile(path, secret); err != nil {
		return fmt.Errorf("secure write verification failed: %w", err)
	}
	return nil
}

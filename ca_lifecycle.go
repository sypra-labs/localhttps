package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func initializeCA(dataDir string) (*CA, error) {
	rootDir := rootCADirectory(dataDir)
	for _, name := range []string{"root-ca.crt", "root-ca.key"} {
		if _, err := os.Lstat(filepath.Join(rootDir, name)); err == nil {
			return nil, errors.New("LocalHTTPS CA already exists; use cert diagnose, renew-issuer, or rotate-root")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return loadOrCreateCA(dataDir)
}

// removeCA removes the generated root, intermediates, leaves, and retained
// replacement copies for this root scope. It cannot remove an already-imported
// trust-store record; that is intentionally left to the operating system.
func removeCA(dataDir string) error {
	rootDir := rootCADirectory(dataDir)
	if err := clearRootScopeIssuers(dataDir); err != nil {
		return err
	}
	entries, err := os.ReadDir(rootDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (!strings.HasPrefix(name, "root-ca.crt") && !strings.HasPrefix(name, "root-ca.key")) {
			continue
		}
		if err := os.Remove(filepath.Join(rootDir, name)); err != nil {
			return err
		}
	}
	return nil
}

// rotateRootCA replaces the trust anchor for the root scope that contains
// dataDir. It is intentionally explicit because every browser must trust the
// replacement root. Replaced root files are retained beside the new files.
func rotateRootCA(dataDir string) (*CA, error) {
	rootDir := rootCADirectory(dataDir)
	stamp := time.Now().UTC().Format("20060102T150405Z")
	for _, name := range []string{"root-ca.crt", "root-ca.key"} {
		path := filepath.Join(rootDir, name)
		if _, err := os.Lstat(path); err == nil {
			if err := os.Rename(path, path+".replaced-"+stamp); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if err := clearRootScopeIssuers(dataDir); err != nil {
		return nil, err
	}
	return loadOrCreateCA(dataDir)
}

func requireCADaemonStopped(dataDir string) error {
	_, err := os.Lstat(filepath.Join(dataDir, daemonLockName))
	if err == nil {
		return errors.New("stop the LocalHTTPS daemon before changing CA lifecycle state")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// clearRootScopeIssuers removes only derived issuer and leaf material. The
// root is retained by rotateRootCA as a timestamped replacement copy.
func clearRootScopeIssuers(dataDir string) error {
	rootDir := rootCADirectory(dataDir)
	baseDir := filepath.Dir(rootDir)
	directories := []string{rootDir}
	entries, err := os.ReadDir(filepath.Join(baseDir, "namespaces"))
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				directories = append(directories, filepath.Join(baseDir, "namespaces", entry.Name(), "pki"))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, directory := range directories {
		entries, err := os.ReadDir(directory)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == "root-ca.crt" || name == "root-ca.key" || entry.IsDir() {
				continue
			}
			if filepath.Ext(name) == ".crt" || filepath.Ext(name) == ".key" {
				if err := os.Remove(filepath.Join(directory, name)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

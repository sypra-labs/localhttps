package main

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// recoverConfigFile accepts only content validated by the caller. If an
// interrupted write or damaged primary file is found, it restores the newest
// usable temporary or backup copy and preserves the bad primary for diagnosis.
func recoverConfigFile(path string, valid func([]byte) bool) ([]byte, bool, error) {
	primary, err := os.ReadFile(path)
	if err == nil && valid(primary) {
		return primary, false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	primaryExists := err == nil
	for _, candidate := range []string{path + ".tmp", path + ".bak"} {
		content, readErr := os.ReadFile(candidate)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return nil, false, readErr
		}
		if !valid(content) {
			continue
		}
		if primaryExists {
			quarantine := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405.000000000Z")
			if err := os.Rename(path, quarantine); err != nil {
				return nil, false, err
			}
		}
		if err := writeConfigFile(path, content); err != nil {
			return nil, false, err
		}
		if candidate == path+".tmp" {
			_ = os.Remove(candidate)
		}
		return content, true, nil
	}
	if primaryExists {
		quarantine := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405.000000000Z")
		if err := os.Rename(path, quarantine); err != nil {
			return nil, false, err
		}
	}
	return nil, false, nil
}

// writeConfigFile creates a last-known-good backup before atomically replacing
// the primary configuration. All configuration files remain owner-readable.
func writeConfigFile(path string, content []byte) error {
	if previous, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".bak", previous, 0600); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary := filepath.Clean(path) + ".tmp"
	if err := os.WriteFile(temporary, content, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

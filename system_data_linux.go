//go:build linux

package main

import (
	"os"
	"path/filepath"
)

const systemDataPath = "/var/lib/localhttps"
const systemCertificatePath = "/etc/localhttps/root-ca.crt"

func systemDataDirectory() (string, error) { return systemDataPath, nil }

func systemRootCertificatePath() (string, bool) { return systemCertificatePath, true }

// publishSystemRootCertificate makes only the public root certificate
// available to desktop users. The CA key remains under the daemon's private
// state directory.
func publishSystemRootCertificate(dataDir string) error {
	certificate, err := os.ReadFile(filepath.Join(dataDir, "pki", "root-ca.crt"))
	if err != nil {
		return err
	}
	directory := filepath.Dir(systemCertificatePath)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0755); err != nil {
		return err
	}
	temporary := systemCertificatePath + ".tmp"
	if err := os.WriteFile(temporary, certificate, 0644); err != nil {
		return err
	}
	return os.Rename(temporary, systemCertificatePath)
}

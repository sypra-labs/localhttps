package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func trustRoot() error {
	dataDir, err := dataDirectory()
	if err != nil {
		return err
	}
	if _, err := loadOrCreateCA(dataDir); err != nil {
		return err
	}
	certificate := filepath.Join(dataDir, "pki", "root-ca.crt")
	return trustCertificate(certificate)
}

func trustSystemRoot() error {
	certificate, ok := systemRootCertificatePath()
	if !ok {
		return errors.New("system-mode certificate trust is available only on Linux")
	}
	if _, err := os.Stat(certificate); err != nil {
		return fmt.Errorf("system-mode root certificate is unavailable; start the system daemon first: %w", err)
	}
	return trustCertificate(certificate)
}

func trustCertificate(certificate string) error {
	switch runtime.GOOS {
	case "windows":
		if err := runTrustCommand("certutil", "-user", "-f", "-addstore", "Root", certificate); err != nil {
			return fmt.Errorf("could not access the Windows Current User trust store; run 'localhttps trust' from an interactive PowerShell session for the browser user: %w", err)
		}
		return nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		return runTrustCommand("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", filepath.Join(home, "Library", "Keychains", "login.keychain-db"), certificate)
	case "linux":
		if _, err := exec.LookPath("update-ca-certificates"); err == nil {
			if err := runTrustCommand("sudo", "install", "-Dm644", certificate, "/usr/local/share/ca-certificates/localhttps-root-ca.crt"); err != nil {
				return err
			}
			return runTrustCommand("sudo", "update-ca-certificates")
		}
		if _, err := exec.LookPath("update-ca-trust"); err == nil {
			if err := runTrustCommand("sudo", "install", "-Dm644", certificate, "/etc/pki/ca-trust/source/anchors/localhttps-root-ca.crt"); err != nil {
				return err
			}
			return runTrustCommand("sudo", "update-ca-trust")
		}
		return errors.New("could not find a supported Linux trust-store updater; run 'localhttps trust-guide'")
	default:
		return fmt.Errorf("automatic certificate trust is not supported on %s; run 'localhttps trust-guide'", runtime.GOOS)
	}
}

func runTrustCommand(name string, args ...string) error {
	output, err := exec.Command(name, args...).CombinedOutput()
	if err == nil {
		return nil
	}
	message := strings.TrimSpace(string(output))
	if message == "" {
		return fmt.Errorf("%s failed: %w", name, err)
	}
	return fmt.Errorf("%s failed: %w: %s", name, err, message)
}

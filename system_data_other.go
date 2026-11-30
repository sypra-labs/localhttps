//go:build !linux

package main

import "errors"

func systemDataDirectory() (string, error) {
	return "", errors.New("system mode is available only on Linux")
}

func systemRootCertificatePath() (string, bool) { return "", false }

func publishSystemRootCertificate(_ string) error {
	return errors.New("system mode is available only on Linux")
}

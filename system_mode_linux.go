//go:build linux

package main

import (
	"errors"
	"os"
)

func validateSystemMode() error {
	if os.Geteuid() != 0 {
		return errors.New("system mode must run as root so it can provide a privileged gateway")
	}
	return nil
}

//go:build !linux

package main

import "errors"

func validateSystemMode() error {
	return errors.New("system mode currently requires Linux peer-credential support; use personal mode on this platform")
}

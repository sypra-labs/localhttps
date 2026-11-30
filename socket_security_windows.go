//go:build windows

package main

import "os"

func ensureSocketDirectory(path string) error {
	return os.MkdirAll(path, 0700)
}

func socketOwnedByCurrentUser(info os.FileInfo) bool {
	return false
}

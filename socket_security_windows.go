//go:build windows

package main

import "os"

func ensureSocketDirectory(path string) error {
	return os.MkdirAll(path, 0700)
}

func verifySocketDirectory(path string) error { return ensureSocketDirectory(path) }

func socketOwnedByCurrentUser(info os.FileInfo) bool {
	return false
}

func socketOwnedByUID(info os.FileInfo, uid uint32) bool {
	return false
}

func socketOwnerUID(info os.FileInfo) (uint32, bool) {
	return 0, false
}

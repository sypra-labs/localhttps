//go:build !linux

package main

import "fmt"

func systemUsername(uid uint32) (string, error) {
	return "", fmt.Errorf("username-based system routing is available only on Linux (UID %d)", uid)
}

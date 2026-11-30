//go:build linux

package main

import (
	"fmt"
	"os/user"
	"strconv"
	"strings"
)

func systemUsername(uid uint32) (string, error) {
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", fmt.Errorf("resolve Linux user for UID %d: %w", uid, err)
	}
	name := strings.ToLower(strings.TrimSpace(account.Username))
	if !validName(name) {
		return "", fmt.Errorf("Linux username %q is not a valid LocalHTTPS hostname label", account.Username)
	}
	return name, nil
}

//go:build !windows

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
)

func routerSocketPath(dataDir string) string {
	return filepath.Join(dataDir, "router", "localhttps-router.sock")
}

// openUnixRouterSocket exposes the personal resolver to a system gateway. The
// socket is owner-only; root may connect solely to forward a delegated system
// hostname after it has verified the owner's namespace delegation.
func openUnixRouterSocket(dataDir string) (net.Listener, func(), bool, error) {
	directory := filepath.Dir(routerSocketPath(dataDir))
	if err := ensureSocketDirectory(directory); err != nil {
		return nil, nil, true, err
	}
	path := routerSocketPath(dataDir)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || !socketOwnedByCurrentUser(info) {
			return nil, nil, true, errors.New("LocalHTTPS router socket path is not an owner-controlled socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, nil, true, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, true, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, true, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		_ = os.Remove(path)
		return nil, nil, true, err
	}
	return listener, func() { _ = listener.Close(); _ = os.Remove(path) }, true, nil
}

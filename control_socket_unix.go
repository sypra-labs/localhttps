//go:build !windows

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func controlSocketPath(dataDir string) string {
	return filepath.Join(dataDir, "control", "localhttps.sock")
}

func openUnixControlSocket(dataDir string) (net.Listener, func(), bool, error) {
	directory := filepath.Dir(controlSocketPath(dataDir))
	if err := ensureSocketDirectory(directory); err != nil {
		return nil, nil, true, err
	}
	path := controlSocketPath(dataDir)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || !socketOwnedByCurrentUser(info) {
			return nil, nil, true, errors.New("LocalHTTPS control socket path is not an owner-controlled socket")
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
	cleanup := func() {
		_ = listener.Close()
		_ = os.Remove(path)
	}
	return listener, cleanup, true, nil
}

func unixControlClient(dataDir string) (*http.Client, bool) {
	path := controlSocketPath(dataDir)
	if _, err := os.Lstat(path); err != nil {
		return nil, false
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}, true
}

//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
)

const systemControlSocket = "/run/localhttps/control.sock"

func openSystemControlSocket() (net.Listener, func(), bool, error) {
	directory := filepath.Dir(systemControlSocket)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return nil, nil, true, err
	}
	if err := os.Chmod(directory, 0755); err != nil {
		return nil, nil, true, err
	}
	if err := verifySystemControlDirectory(directory); err != nil {
		return nil, nil, true, err
	}
	if err := os.Remove(systemControlSocket); err != nil && !os.IsNotExist(err) {
		return nil, nil, true, err
	}
	listener, err := net.Listen("unix", systemControlSocket)
	if err != nil {
		return nil, nil, true, err
	}
	if err := os.Chmod(systemControlSocket, 0666); err != nil {
		_ = listener.Close()
		_ = os.Remove(systemControlSocket)
		return nil, nil, true, err
	}
	return listener, func() { _ = listener.Close(); _ = os.Remove(systemControlSocket) }, true, nil
}

func verifySystemControlDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("system control directory must be a real directory")
	}
	if !socketOwnedByUID(info, 0) {
		return errors.New("system control directory must be owned by root")
	}
	if info.Mode().Perm()&0022 != 0 {
		return errors.New("system control directory must not be writable by group or other users")
	}
	return nil
}

func peerUID(conn any) (uint32, bool) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var credential *syscall.Ucred
	var controlErr error
	err = raw.Control(func(fd uintptr) {
		credential, controlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || controlErr != nil || credential == nil {
		return 0, false
	}
	return credential.Uid, true
}

func systemControlClient() (*http.Client, bool) {
	if _, err := os.Lstat(systemControlSocket); err != nil {
		return nil, false
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", systemControlSocket)
	}
	return &http.Client{Transport: transport}, true
}

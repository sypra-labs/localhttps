package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const daemonLockName = "daemon.lock"
const staleDaemonLockAge = 30 * time.Second

// daemonLock gives each LocalHTTPS data directory one daemon owner. It is an
// on-disk lease rather than a process-local mutex, so independently launched
// copies of the executable cannot both become gateways for the same namespace.
type daemonLock struct{ path string }

func acquireDaemonLock(dataDir string) (*daemonLock, error) {
	if err := ensurePrivateDirectory(dataDir); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, daemonLockName)
	for attempt := 0; attempt < 2; attempt++ {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			_, writeErr := file.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			closeErr := file.Close()
			if writeErr != nil {
				_ = os.Remove(path)
				return nil, writeErr
			}
			if closeErr != nil {
				_ = os.Remove(path)
				return nil, closeErr
			}
			return &daemonLock{path: path}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, statErr := os.Lstat(path)
		if statErr != nil {
			return nil, statErr
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("LocalHTTPS daemon lock is not a regular file")
		}
		if time.Since(info.ModTime()) < staleDaemonLockAge || daemonControlReachable(dataDir) {
			return nil, errors.New("LocalHTTPS daemon is already running or starting")
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale LocalHTTPS daemon lock: %w", err)
		}
	}
	return nil, errors.New("could not acquire LocalHTTPS daemon lock")
}

func (l *daemonLock) release() {
	if l != nil {
		_ = os.Remove(l.path)
	}
}

func daemonControlReachable(dataDir string) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(controlPortForData(dataDir))), 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

//go:build linux

package main

import (
	"errors"
	"net"
	"syscall"
)

// verifyConnectedSocketOwner closes the path-replacement gap between Lstat and
// Dial by checking the peer credentials of the process serving the socket.
func verifyConnectedSocketOwner(conn net.Conn, expectedUID uint32) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("Unix upstream connection is invalid")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var credential *syscall.Ucred
	var controlErr error
	err = raw.Control(func(fd uintptr) {
		credential, controlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || controlErr != nil || credential == nil {
		return errors.New("could not verify Unix upstream peer credentials")
	}
	if credential.Uid != expectedUID {
		return errors.New("Unix upstream peer does not belong to the delegated user")
	}
	return nil
}

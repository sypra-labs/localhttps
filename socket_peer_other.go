//go:build !linux

package main

import "net"

// Non-Linux personal mode has already verified the socket inode owner before
// dialing. Linux system mode adds peer-credential verification after dialing.
func verifyConnectedSocketOwner(_ net.Conn, _ uint32) error { return nil }

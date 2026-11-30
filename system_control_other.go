//go:build !linux

package main

import (
	"net"
	"net/http"
)

func openSystemControlSocket() (net.Listener, func(), bool, error) {
	return nil, nil, false, nil
}

func peerUID(conn any) (uint32, bool) {
	return 0, false
}

func systemControlClient() (*http.Client, bool) {
	return nil, false
}

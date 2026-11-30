//go:build windows

package main

import (
	"net"
	"net/http"
)

func openUnixControlSocket(dataDir string) (net.Listener, func(), bool, error) {
	return nil, nil, false, nil
}

func unixControlClient(dataDir string) (*http.Client, bool) {
	return nil, false
}

//go:build windows

package main

import (
	"net"
)

func routerSocketPath(dataDir string) string { return "" }

func openUnixRouterSocket(dataDir string) (net.Listener, func(), bool, error) {
	return nil, nil, false, nil
}

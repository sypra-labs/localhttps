package main

import (
	"context"
	"errors"
	"net/http"
)

// shutdownServers stops accepting new connections, waits for in-flight HTTP
// requests within ctx, and then releases all cached upstream connections.
func shutdownServers(ctx context.Context, servers []*http.Server, proxies *proxyManager) error {
	var result error
	for _, server := range servers {
		result = errors.Join(result, server.Shutdown(ctx))
	}
	if proxies != nil {
		proxies.close()
	}
	return result
}

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func httpsRedirectHandler(httpsPort int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostWithoutPort(r.Host)
		if host == "" || !strings.HasSuffix(host, ".localhost") {
			http.NotFound(w, r)
			return
		}
		authority := host
		if httpsPort != 443 {
			authority = net.JoinHostPort(host, strconv.Itoa(httpsPort))
		}
		http.Redirect(w, r, "https://"+authority+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

type gateway struct {
	manager          *Manager
	ca               *CA
	csrf             string
	dashboardEnabled bool
	proxies          *proxyManager
	proxyMu          sync.Mutex
}

type proxyManager struct {
	mu      sync.Mutex
	proxies map[string]*httputil.ReverseProxy
}

func newProxyManager() *proxyManager {
	return &proxyManager{proxies: map[string]*httputil.ReverseProxy{}}
}

func (g *gateway) proxyManager() *proxyManager {
	g.proxyMu.Lock()
	defer g.proxyMu.Unlock()
	if g.proxies == nil {
		g.proxies = newProxyManager()
	}
	return g.proxies
}

func (m *proxyManager) proxyFor(route Route) (*httputil.ReverseProxy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := route.Upstream
	if route.SocketUID != nil {
		key = fmt.Sprintf("%s#uid=%d", route.Upstream, *route.SocketUID)
	}
	if proxy, ok := m.proxies[key]; ok {
		return proxy, nil
	}
	target, err := validateUpstream(route.Upstream)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport
	if target.Scheme == "http+unix" {
		socketPath := target.Path
		target = &url.URL{Scheme: "http", Host: "localhost"}
		unixTransport := http.DefaultTransport.(*http.Transport).Clone()
		expectedUID := route.SocketUID
		unixTransport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			info, err := os.Lstat(socketPath)
			if err != nil || info.Mode()&os.ModeSocket == 0 {
				return nil, fmt.Errorf("Unix upstream socket is unavailable")
			}
			if expectedUID != nil && !socketOwnedByUID(info, *expectedUID) {
				return nil, fmt.Errorf("Unix upstream socket ownership changed")
			}
			if expectedUID == nil && !socketOwnedByCurrentUser(info) {
				return nil, fmt.Errorf("Unix upstream socket is not owned by the current user")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
			if err != nil {
				return nil, err
			}
			ownerUID := uint32(os.Getuid())
			if expectedUID != nil {
				ownerUID = *expectedUID
			}
			if err := verifyConnectedSocketOwner(conn, ownerUID); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		}
		transport = unixTransport
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			http.Error(rw, "Upstream unavailable: "+err.Error(), http.StatusBadGateway)
		},
	}
	m.proxies[key] = proxy
	return proxy, nil
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostWithoutPort(r.Host)
	if host == dashboardHost {
		if !g.dashboardEnabled {
			http.NotFound(w, r)
			return
		}
		g.dashboard(w, r)
		return
	}
	if !strings.HasSuffix(host, ".localhost") {
		http.NotFound(w, r)
		return
	}
	route, ok := g.manager.route(strings.TrimSuffix(host, ".localhost"))
	if !ok {
		http.Error(w, "No LocalHTTPS mapping for "+host, http.StatusNotFound)
		return
	}
	proxy, err := g.proxyManager().proxyFor(route)
	if err != nil {
		http.Error(w, "Invalid configured upstream", http.StatusBadGateway)
		return
	}
	proxy.ServeHTTP(w, r)
}

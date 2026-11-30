package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	proxyDialTimeout            = 5 * time.Second
	proxyTLSHandshakeTimeout    = 5 * time.Second
	proxyResponseHeaderTimeout  = 20 * time.Second
	proxyIdleConnectionTimeout  = 90 * time.Second
	proxyCacheIdleTTL           = 5 * time.Minute
	proxyMaxRequestBody         = 32 << 20
	proxyMaxConcurrentRequests  = 128
	proxyMaxResponseHeaderBytes = 64 << 10
	proxyMaxConnsPerHost        = 32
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
	caMu             sync.RWMutex
	csrf             string
	stop             func()
	dashboardEnabled bool
	health           *daemonHealth
	proxies          *proxyManager
	proxyMu          sync.Mutex
	requestMu        sync.Mutex
	proxyRequests    chan struct{}
}

func (g *gateway) acquireProxyRequest() bool {
	g.requestMu.Lock()
	if g.proxyRequests == nil {
		g.proxyRequests = make(chan struct{}, proxyMaxConcurrentRequests)
	}
	requests := g.proxyRequests
	g.requestMu.Unlock()
	select {
	case requests <- struct{}{}:
		return true
	default:
		return false
	}
}

func (g *gateway) releaseProxyRequest() { <-g.proxyRequests }

func (g *gateway) certificateFor(host string) (*tls.Certificate, error) {
	g.caMu.RLock()
	ca := g.ca
	g.caMu.RUnlock()
	if ca == nil {
		return nil, errors.New("LocalHTTPS CA is unavailable")
	}
	return ca.certificateFor(host)
}

func (g *gateway) renewIssuer() error {
	g.caMu.Lock()
	defer g.caMu.Unlock()
	return g.ca.renewIssuer()
}

func (g *gateway) rotateRoot() error {
	ca, err := rotateRootCA(g.manager.dataDir)
	if err != nil {
		return err
	}
	g.caMu.Lock()
	g.ca = ca
	g.caMu.Unlock()
	return nil
}

type proxyManager struct {
	mu      sync.Mutex
	proxies map[string]proxyEntry
}

type proxyEntry struct {
	proxy     *httputil.ReverseProxy
	transport http.RoundTripper
	lastUsed  time.Time
}

func newProxyManager() *proxyManager {
	return &proxyManager{proxies: map[string]proxyEntry{}}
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
	key += fmt.Sprintf("#host=%s#clean=%t", route.HostRewrite, route.CleanURL)
	if entry, ok := m.proxies[key]; ok {
		entry.lastUsed = time.Now()
		m.proxies[key] = entry
		return entry.proxy, nil
	}
	target, err := validateUpstream(route.Upstream)
	if err != nil {
		return nil, err
	}
	transport := configuredProxyTransport()
	if target.Scheme == "http+unix" {
		socketPath := target.Path
		target = &url.URL{Scheme: "http", Host: "localhost"}
		unixTransport := configuredProxyTransport()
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
			pr.SetXForwarded()
			if route.HostRewrite != "" {
				pr.Out.Host = route.HostRewrite
			} else if route.CleanURL {
				pr.Out.Host = target.Host
			} else {
				pr.Out.Host = pr.In.Host
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				respondError(rw, http.StatusRequestEntityTooLarge, "proxy request body", err)
				return
			}
			respondError(rw, http.StatusBadGateway, "proxy "+route.Name, err)
		},
	}
	m.proxies[key] = proxyEntry{proxy: proxy, transport: transport, lastUsed: time.Now()}
	return proxy, nil
}

func configuredProxyTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = dialLoopbackTCP
	transport.TLSHandshakeTimeout = proxyTLSHandshakeTimeout
	transport.ResponseHeaderTimeout = proxyResponseHeaderTimeout
	transport.IdleConnTimeout = proxyIdleConnectionTimeout
	transport.MaxIdleConns = 100
	transport.MaxIdleConnsPerHost = 10
	transport.MaxConnsPerHost = proxyMaxConnsPerHost
	transport.MaxResponseHeaderBytes = proxyMaxResponseHeaderBytes
	return transport
}

func (m *proxyManager) cleanup(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, entry := range m.proxies {
		if now.Sub(entry.lastUsed) < proxyCacheIdleTTL {
			continue
		}
		closeIdleTransport(entry.transport)
		delete(m.proxies, key)
	}
}

func (m *proxyManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, entry := range m.proxies {
		closeIdleTransport(entry.transport)
		delete(m.proxies, key)
	}
}

func closeIdleTransport(transport http.RoundTripper) {
	if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (m *proxyManager) watch(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	defer m.close()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			m.cleanup(now)
		}
	}
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostWithoutPort(r.Host)
	if host == dashboardHost {
		setDashboardSecurityHeaders(w)
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			health := g.health
			if health == nil {
				health = newDaemonHealth()
				health.ready.Store(true)
			}
			health.serve(w, r)
			return
		}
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
		respondError(w, http.StatusNotFound, "resolve route "+host, errors.New("no route mapping"))
		return
	}
	if r.ContentLength > proxyMaxRequestBody {
		respondError(w, http.StatusRequestEntityTooLarge, "proxy request body", errors.New("content length exceeds proxy limit"))
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, proxyMaxRequestBody)
	}
	if !g.acquireProxyRequest() {
		respondError(w, http.StatusServiceUnavailable, "proxy concurrency limit", errors.New("proxy request limit reached"))
		return
	}
	defer g.releaseProxyRequest()
	proxy, err := g.proxyManager().proxyFor(route)
	if err != nil {
		respondError(w, http.StatusBadGateway, "configure proxy for "+route.Name, err)
		return
	}
	proxy.ServeHTTP(w, r)
}

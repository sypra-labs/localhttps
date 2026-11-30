package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type Route struct {
	Name        string    `json:"name"`
	Upstream    string    `json:"upstream"`
	CleanURL    bool      `json:"cleanURL,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	Discovered  bool      `json:"-"`
	SocketUID   *uint32   `json:"-"`
	HostRewrite string    `json:"-"`
}

type persistedState struct {
	Routes map[string]Route `json:"routes"`
}

type Manager struct {
	mu            sync.RWMutex
	dataDir       string
	state         persistedState
	services      map[string]discoveredService
	delegates     map[string]delegate
	registry      *serviceRegistry
	directSockets bool
}

func newManager(dataDir string) (*Manager, error) {
	if err := ensurePrivateDirectory(dataDir); err != nil {
		return nil, err
	}
	m := &Manager{dataDir: dataDir, state: persistedState{Routes: map[string]Route{}}, services: map[string]discoveredService{}, delegates: map[string]delegate{}}
	if runtime.GOOS != "windows" {
		if err := ensureSocketDirectory(socketDirectory(dataDir)); err != nil {
			return nil, err
		}
	}
	routesPath := filepath.Join(dataDir, "routes.json")
	b, _, err := recoverConfigFile(routesPath, func(content []byte) bool {
		var candidate persistedState
		return json.Unmarshal(content, &candidate) == nil
	})
	if err != nil {
		return nil, fmt.Errorf("recover routes: %w", err)
	}
	if b != nil && json.Unmarshal(b, &m.state) != nil {
		return nil, errors.New("recovered routes could not be decoded")
	}
	if m.state.Routes == nil {
		m.state.Routes = map[string]Route{}
	}
	if err := m.loadDelegates(); err != nil {
		return nil, err
	}
	m.directSockets = true
	m.registry = newServiceRegistry(manualRouteSource{m}, leasedTCPSource{m})
	return m, nil
}

func (m *Manager) saveLocked() error {
	b, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	return writeConfigFile(filepath.Join(m.dataDir, "routes.json"), b)
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 63 || name == "localhttps" {
		return false
	}
	for i, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
		if r == '-' && (i == 0 || i == len(name)-1) {
			return false
		}
	}
	return true
}

func validHostnamePrefix(prefix string) bool {
	if len(prefix) == 0 || len(prefix) > 253 {
		return false
	}
	for _, label := range strings.Split(prefix, ".") {
		if !validName(label) {
			return false
		}
	}
	return true
}

type ipLookup func(context.Context, string) ([]net.IP, error)

func defaultIPLookup(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

func validateUpstream(raw string) (*url.URL, error) {
	return validateUpstreamWithLookup(raw, defaultIPLookup)
}

func validateUpstreamWithLookup(raw string, lookup ipLookup) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return nil, errors.New("upstream must be an http://, https://, or http+unix:///absolute/path.sock URL")
	}
	if u.Scheme == "http+unix" {
		if runtime.GOOS == "windows" {
			return nil, errors.New("http+unix upstreams are not supported on Windows")
		}
		if u.Host != "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || !filepath.IsAbs(u.Path) {
			return nil, errors.New("http+unix upstream must use http+unix:///absolute/path.sock without host, query, credentials, or fragment")
		}
		return u, nil
	}
	if u.Host == "" {
		return nil, errors.New("upstream must be a complete http:// or https:// URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("upstream must use http/https without credentials or a fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host != "localhost" && net.ParseIP(host) == nil {
		return nil, errors.New("upstream must be localhost, 127.0.0.1, or ::1")
	}
	resolveContext, cancel := context.WithTimeout(context.Background(), proxyDialTimeout)
	defer cancel()
	if _, err := resolveLoopbackHostWithLookup(resolveContext, host, lookup); err != nil {
		return nil, fmt.Errorf("upstream address must resolve only to loopback: %w", err)
	}
	return u, nil
}

func resolveLoopbackHost(ctx context.Context, host string) ([]net.IP, error) {
	return resolveLoopbackHostWithLookup(ctx, host, defaultIPLookup)
}

func resolveLoopbackHostWithLookup(ctx context.Context, host string, lookup ipLookup) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return nil, errors.New("address is not loopback")
		}
		return []net.IP{ip}, nil
	}
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		if err == nil {
			err = errors.New("no addresses found")
		}
		return nil, err
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			return nil, errors.New("hostname resolved to a non-loopback address")
		}
	}
	return addresses, nil
}

// dialLoopbackTCP resolves a hostname immediately before every connection and
// dials the vetted numeric address. This prevents a DNS change after route
// creation from redirecting a proxy request off the local machine.
func dialLoopbackTCP(ctx context.Context, network, address string) (net.Conn, error) {
	return dialLoopbackTCPWithLookup(ctx, network, address, defaultIPLookup)
}

func dialLoopbackTCPWithLookup(ctx context.Context, network, address string, lookup ipLookup) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := resolveLoopbackHostWithLookup(ctx, strings.TrimSuffix(strings.ToLower(host), "."), lookup)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: proxyDialTimeout, KeepAlive: 30 * time.Second}
	var dialErr error
	for _, candidate := range addresses {
		connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(candidate.String(), port))
		if err == nil {
			return connection, nil
		}
		dialErr = err
	}
	return nil, dialErr
}

func (m *Manager) add(name, upstream string) (Route, error) {
	return m.addWithOptions(name, upstream, false)
}

// addWithOptions creates a persistent route. cleanURL makes the upstream see
// its own authority rather than the public <name>.localhost authority.
func (m *Manager) addWithOptions(name, upstream string, cleanURL bool) (Route, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !validName(name) {
		return Route{}, errors.New("name must be a lowercase DNS label; 'localhttps' is reserved")
	}
	if _, err := validateUpstream(upstream); err != nil {
		return Route{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.state.Routes[name]; exists {
		return Route{}, fmt.Errorf("route %q already exists", name)
	}
	r := Route{Name: name, Upstream: upstream, CleanURL: cleanURL, CreatedAt: time.Now().UTC()}
	m.state.Routes[name] = r
	if err := m.saveLocked(); err != nil {
		delete(m.state.Routes, name)
		return Route{}, err
	}
	return r, nil
}

func (m *Manager) remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	name = strings.ToLower(strings.TrimSpace(name))
	if _, exists := m.state.Routes[name]; !exists {
		return fmt.Errorf("route %q does not exist", name)
	}
	delete(m.state.Routes, name)
	return m.saveLocked()
}

func (m *Manager) routes() []Route {
	return m.registry.List()
}

func (m *Manager) route(name string) (Route, bool) {
	if route, ok := m.registry.Lookup(name); ok {
		return route, true
	}
	// Unix socket discovery is intentionally direct and on demand. It has no
	// persistent registry entry; the proxy performs the actual verified dial
	// only when a request needs the route.
	if m.directSockets {
		return socketRoute(m.dataDir, name)
	}
	return Route{}, false
}

func socketDirectory(dataDir string) string {
	return filepath.Join(dataDir, "sockets")
}

func socketRoute(dataDir, name string) (Route, bool) {
	if runtime.GOOS == "windows" || !validName(name) {
		return Route{}, false
	}
	if err := verifySocketDirectory(socketDirectory(dataDir)); err != nil {
		return Route{}, false
	}
	path := filepath.Join(socketDirectory(dataDir), name+".sock")
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || !socketOwnedByCurrentUser(info) {
		return Route{}, false
	}
	uid, ok := socketOwnerUID(info)
	if !ok {
		return Route{}, false
	}
	upstream := (&url.URL{Scheme: "http+unix", Path: path}).String()
	return Route{Name: name, Upstream: upstream, Discovered: true, SocketUID: &uid}, true
}

func socketRoutes(dataDir string) []Route {
	if runtime.GOOS == "windows" {
		return nil
	}
	entries, err := os.ReadDir(socketDirectory(dataDir))
	if err != nil {
		return nil
	}
	routes := make([]Route, 0)
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), ".sock")
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sock") {
			continue
		}
		if route, ok := socketRoute(dataDir, name); ok {
			routes = append(routes, route)
		}
	}
	return routes
}

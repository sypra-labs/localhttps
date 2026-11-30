package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Route struct {
	Name      string    `json:"name"`
	Upstream  string    `json:"upstream"`
	CreatedAt time.Time `json:"createdAt"`
}

type persistedState struct {
	Routes map[string]Route `json:"routes"`
}

type Manager struct {
	mu      sync.RWMutex
	dataDir string
	state   persistedState
}

func newManager(dataDir string) (*Manager, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}
	m := &Manager{dataDir: dataDir, state: persistedState{Routes: map[string]Route{}}}
	b, err := os.ReadFile(filepath.Join(dataDir, "routes.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, &m.state); err != nil {
			return nil, fmt.Errorf("read routes: %w", err)
		}
	}
	if m.state.Routes == nil {
		m.state.Routes = map[string]Route{}
	}
	return m, nil
}

func (m *Manager) saveLocked() error {
	b, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(m.dataDir, "routes.json.tmp")
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(m.dataDir, "routes.json"))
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

func validateUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("upstream must be a complete http:// or https:// URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("upstream must use http/https without credentials or a fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("upstream must be localhost, 127.0.0.1, or ::1")
	}
	return u, nil
}

func (m *Manager) add(name, upstream string) (Route, error) {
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
	r := Route{Name: name, Upstream: upstream, CreatedAt: time.Now().UTC()}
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
	m.mu.RLock()
	defer m.mu.RUnlock()
	routes := make([]Route, 0, len(m.state.Routes))
	for _, r := range m.state.Routes {
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Name < routes[j].Name })
	return routes
}

func (m *Manager) route(name string) (Route, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.state.Routes[name]
	return r, ok
}

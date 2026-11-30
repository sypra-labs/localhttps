package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

type systemService struct {
	UID        uint32 `json:"uid"`
	Name       string `json:"name"`
	SocketPath string `json:"socketPath"`
}

type systemNamespace struct {
	UID        uint32 `json:"uid"`
	Username   string `json:"username"`
	SocketPath string `json:"socketPath"`
}

type systemServiceRegistry struct {
	mu         sync.RWMutex
	services   map[string]systemService
	namespaces map[string]systemNamespace
}

func newSystemServiceRegistry() *systemServiceRegistry {
	return &systemServiceRegistry{services: map[string]systemService{}, namespaces: map[string]systemNamespace{}}
}

func systemRouteName(uid uint32, name string) (string, error) {
	username, err := systemUsername(uid)
	if err != nil {
		return "", err
	}
	return systemRouteNameForUsername(username, name)
}

func systemRouteNameForUsername(username, name string) (string, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if !validName(username) {
		return "", errors.New("system username cannot be represented as a hostname label")
	}
	name = strings.TrimSpace(name)
	if name != strings.ToLower(name) {
		return "", errors.New("service name must be a lowercase DNS label")
	}
	if !validName(name) {
		return "", errors.New("service name must be a lowercase DNS label")
	}
	qualified := fmt.Sprintf("%s.%s", name, username)
	if !validHostnamePrefix(qualified) {
		return "", errors.New("qualified system route name is invalid")
	}
	return qualified, nil
}

func (r *systemServiceRegistry) register(uid uint32, name, socketPath string) (systemService, string, error) {
	routeName, err := systemRouteName(uid, name)
	if err != nil {
		return systemService{}, "", err
	}
	if !filepath.IsAbs(socketPath) {
		return systemService{}, "", errors.New("system service socket path must be absolute")
	}
	if err := verifySocketOwner(socketPath, uid); err != nil {
		return systemService{}, "", err
	}
	service := systemService{UID: uid, Name: routeName, SocketPath: socketPath}
	r.mu.Lock()
	r.services[routeName] = service
	r.mu.Unlock()
	return service, routeName + ".localhost", nil
}

// delegateNamespace maps every <service>.<username>.localhost hostname to a
// single user-owned socket. The upstream receives <service>.localhost as Host.
func (r *systemServiceRegistry) delegateNamespace(uid uint32, socketPath string) (systemNamespace, string, error) {
	username, err := systemUsername(uid)
	if err != nil {
		return systemNamespace{}, "", err
	}
	if !filepath.IsAbs(socketPath) {
		return systemNamespace{}, "", errors.New("system namespace socket path must be absolute")
	}
	if err := verifySocketOwner(socketPath, uid); err != nil {
		return systemNamespace{}, "", err
	}
	namespace := systemNamespace{UID: uid, Username: username, SocketPath: socketPath}
	r.mu.Lock()
	if current, exists := r.namespaces[username]; exists && current.UID != uid {
		r.mu.Unlock()
		return systemNamespace{}, "", errors.New("username namespace is already delegated to another user")
	}
	r.namespaces[username] = namespace
	r.mu.Unlock()
	return namespace, "*." + username + ".localhost", nil
}

func (r *systemServiceRegistry) removeNamespace(uid uint32) error {
	username, err := systemUsername(uid)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	namespace, ok := r.namespaces[username]
	if !ok || namespace.UID != uid {
		return errors.New("system namespace is not delegated")
	}
	delete(r.namespaces, username)
	return nil
}

func (r *systemServiceRegistry) namespaceForUser(uid uint32) (systemNamespace, bool) {
	username, err := systemUsername(uid)
	if err != nil {
		return systemNamespace{}, false
	}
	r.mu.RLock()
	namespace, ok := r.namespaces[username]
	r.mu.RUnlock()
	if !ok || namespace.UID != uid || verifySocketOwner(namespace.SocketPath, uid) != nil {
		return systemNamespace{}, false
	}
	return namespace, true
}

func (r *systemServiceRegistry) remove(uid uint32, name string) error {
	routeName, err := systemRouteName(uid, name)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.services[routeName]; !ok {
		return errors.New("system service is not registered")
	}
	delete(r.services, routeName)
	return nil
}

func (r *systemServiceRegistry) Lookup(name string) (Route, bool) {
	r.mu.RLock()
	service, ok := r.services[name]
	namespaces := make([]systemNamespace, 0, len(r.namespaces))
	for _, namespace := range r.namespaces {
		namespaces = append(namespaces, namespace)
	}
	r.mu.RUnlock()
	if ok && verifySocketOwner(service.SocketPath, service.UID) == nil {
		upstream := (&url.URL{Scheme: "http+unix", Path: service.SocketPath}).String()
		uid := service.UID
		return Route{Name: service.Name, Upstream: upstream, Discovered: true, SocketUID: &uid}, true
	}
	for _, namespace := range namespaces {
		suffix := "." + namespace.Username
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		serviceName := strings.TrimSuffix(name, suffix)
		if !validName(serviceName) || verifySocketOwner(namespace.SocketPath, namespace.UID) != nil {
			return Route{}, false
		}
		upstream := (&url.URL{Scheme: "http+unix", Path: namespace.SocketPath}).String()
		uid := namespace.UID
		return Route{Name: name, Upstream: upstream, Discovered: true, SocketUID: &uid, HostRewrite: serviceName + ".localhost"}, true
	}
	return Route{}, false
}

func (r *systemServiceRegistry) List() []Route {
	r.mu.RLock()
	services := make([]systemService, 0, len(r.services))
	for _, service := range r.services {
		services = append(services, service)
	}
	r.mu.RUnlock()
	routes := make([]Route, 0, len(services))
	for _, service := range services {
		if route, ok := r.Lookup(service.Name); ok {
			routes = append(routes, route)
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Name < routes[j].Name })
	return routes
}

// ListForUser keeps the system control plane namespace-scoped: a caller may
// inspect only the socket registrations attached to its kernel UID.
func (r *systemServiceRegistry) ListForUser(uid uint32) []Route {
	r.mu.RLock()
	services := make([]systemService, 0)
	for _, service := range r.services {
		if service.UID == uid {
			services = append(services, service)
		}
	}
	r.mu.RUnlock()
	routes := make([]Route, 0, len(services))
	for _, service := range services {
		if route, ok := r.Lookup(service.Name); ok {
			routes = append(routes, route)
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Name < routes[j].Name })
	return routes
}

func verifySocketOwner(path string, uid uint32) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("target is not a Unix-domain socket")
	}
	if !socketOwnedByUID(info, uid) {
		return errors.New("target socket is not owned by the delegated user")
	}
	return nil
}

type systemSocketSource struct{ registry *systemServiceRegistry }

func (systemSocketSource) Name() string { return "system-delegated-socket" }
func (s systemSocketSource) Lookup(name string) (Route, bool) {
	return s.registry.Lookup(name)
}
func (s systemSocketSource) List() []Route { return s.registry.List() }

func (m *Manager) enableSystemRegistry() *systemServiceRegistry {
	registry := newSystemServiceRegistry()
	// A system gateway deliberately forwards only peer-authenticated delegated
	// sockets. Personal manual routes, TCP leases, and per-user discovery are
	// separate trust domains and never become root gateway routes implicitly.
	m.directSockets = false
	m.registry = newServiceRegistry(systemSocketSource{registry})
	return registry
}

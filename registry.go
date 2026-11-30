package main

import (
	"net"
	"sort"
	"sync"
	"time"
)

// ServiceSource contributes routes to the gateway. Sources are ordered: the
// first successful lookup wins, allowing explicit routes to override discovery.
type ServiceSource interface {
	Name() string
	Lookup(name string) (Route, bool)
	List() []Route
}

type serviceRegistry struct {
	sources []ServiceSource
}

func newServiceRegistry(sources ...ServiceSource) *serviceRegistry {
	return &serviceRegistry{sources: sources}
}

func (r *serviceRegistry) Lookup(name string) (Route, bool) {
	for _, source := range r.sources {
		if route, ok := source.Lookup(name); ok {
			return route, true
		}
	}
	return Route{}, false
}

func (r *serviceRegistry) List() []Route {
	known := map[string]bool{}
	routes := make([]Route, 0)
	for _, source := range r.sources {
		for _, route := range source.List() {
			// List and lookup must agree even when a lease expires or a socket
			// disappears halfway through a registry enumeration.
			confirmed, ok := source.Lookup(route.Name)
			if ok && !known[confirmed.Name] {
				routes = append(routes, confirmed)
				known[confirmed.Name] = true
			}
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Name < routes[j].Name })
	return routes
}

type manualRouteSource struct{ manager *Manager }

func (manualRouteSource) Name() string { return "manual" }

func (s manualRouteSource) Lookup(name string) (Route, bool) {
	s.manager.mu.RLock()
	defer s.manager.mu.RUnlock()
	route, ok := s.manager.state.Routes[name]
	return route, ok
}

func (s manualRouteSource) List() []Route {
	s.manager.mu.RLock()
	defer s.manager.mu.RUnlock()
	routes := make([]Route, 0, len(s.manager.state.Routes))
	for _, route := range s.manager.state.Routes {
		routes = append(routes, route)
	}
	return routes
}

type socketCheck struct {
	checkedAt time.Time
	live      bool
}

type unixSocketSource struct {
	dataDir string
	mu      sync.Mutex
	checks  map[string]socketCheck
}

const discoveryProbeInterval = 2 * time.Second
const discoveryProbeTimeout = 250 * time.Millisecond

func newUnixSocketSource(dataDir string) *unixSocketSource {
	return &unixSocketSource{dataDir: dataDir, checks: map[string]socketCheck{}}
}

func (*unixSocketSource) Name() string { return "unix-socket" }

func (s *unixSocketSource) Lookup(name string) (Route, bool) {
	route, ok := socketRoute(s.dataDir, name)
	if !ok || !s.socketLive(route) {
		return Route{}, false
	}
	return route, true
}

func (s *unixSocketSource) List() []Route {
	routes := socketRoutes(s.dataDir)
	live := routes[:0]
	for _, route := range routes {
		if s.socketLive(route) {
			live = append(live, route)
		}
	}
	return live
}

func (s *unixSocketSource) socketLive(route Route) bool {
	now := time.Now()
	s.mu.Lock()
	if check, ok := s.checks[route.Upstream]; ok && now.Sub(check.checkedAt) < discoveryProbeInterval {
		s.mu.Unlock()
		return check.live
	}
	s.mu.Unlock()
	target, err := validateUpstream(route.Upstream)
	live := err == nil && target.Scheme == "http+unix" && route.SocketUID != nil && probeSocket(target.Path, *route.SocketUID)
	s.mu.Lock()
	s.checks[route.Upstream] = socketCheck{checkedAt: now, live: live}
	s.mu.Unlock()
	return live
}

func probeSocket(path string, expectedUID uint32) bool {
	connection, err := net.DialTimeout("unix", path, discoveryProbeTimeout)
	if err != nil {
		return false
	}
	verified := verifyConnectedSocketOwner(connection, expectedUID) == nil
	_ = connection.Close()
	return verified
}

type leasedTCPSource struct{ manager *Manager }

func (leasedTCPSource) Name() string                       { return "leased-tcp" }
func (s leasedTCPSource) Lookup(name string) (Route, bool) { return s.manager.serviceRoute(name) }
func (s leasedTCPSource) List() []Route                    { return s.manager.serviceRoutes() }

package main

import "sort"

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
			if !known[route.Name] {
				routes = append(routes, route)
				known[route.Name] = true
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

type unixSocketSource struct{ dataDir string }

func (unixSocketSource) Name() string { return "unix-socket" }

func (s unixSocketSource) Lookup(name string) (Route, bool) { return socketRoute(s.dataDir, name) }
func (s unixSocketSource) List() []Route                    { return socketRoutes(s.dataDir) }

type leasedTCPSource struct{ manager *Manager }

func (leasedTCPSource) Name() string                       { return "leased-tcp" }
func (s leasedTCPSource) Lookup(name string) (Route, bool) { return s.manager.serviceRoute(name) }
func (s leasedTCPSource) List() []Route                    { return s.manager.serviceRoutes() }

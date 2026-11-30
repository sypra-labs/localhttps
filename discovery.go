package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	defaultServiceLease = 30 * time.Second
	maxServiceLease     = 5 * time.Minute
)

type discoveredService struct {
	Name      string    `json:"name"`
	Upstream  string    `json:"upstream"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (m *Manager) announceService(name, upstream string, lease time.Duration) (discoveredService, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !validName(name) {
		return discoveredService{}, errors.New("name must be a lowercase DNS label; 'localhttps' is reserved")
	}
	target, err := validateUpstream(upstream)
	if err != nil {
		return discoveredService{}, err
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return discoveredService{}, errors.New("TCP service discovery requires an http:// or https:// loopback upstream")
	}
	if lease == 0 {
		lease = defaultServiceLease
	}
	if lease < time.Second || lease > maxServiceLease {
		return discoveredService{}, fmt.Errorf("lease must be between 1s and %s", maxServiceLease)
	}
	service := discoveredService{Name: name, Upstream: upstream, ExpiresAt: time.Now().Add(lease).UTC()}
	m.mu.Lock()
	m.services[name] = service
	m.mu.Unlock()
	return service, nil
}

func (m *Manager) removeService(name string) {
	m.mu.Lock()
	delete(m.services, strings.ToLower(strings.TrimSpace(name)))
	m.mu.Unlock()
}

func (m *Manager) serviceRoute(name string) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	service, ok := m.services[name]
	if !ok {
		return Route{}, false
	}
	if time.Now().After(service.ExpiresAt) {
		delete(m.services, name)
		return Route{}, false
	}
	return Route{Name: service.Name, Upstream: service.Upstream, Discovered: true}, true
}

func (m *Manager) serviceRoutes() []Route {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	routes := make([]Route, 0, len(m.services))
	for name, service := range m.services {
		if now.After(service.ExpiresAt) {
			delete(m.services, name)
			continue
		}
		routes = append(routes, Route{Name: service.Name, Upstream: service.Upstream, Discovered: true})
	}
	return routes
}

func (m *Manager) pruneExpiredServices() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for name, service := range m.services {
		if now.After(service.ExpiresAt) {
			delete(m.services, name)
		}
	}
}

func (m *Manager) watchServiceLeases(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pruneExpiredServices()
		}
	}
}

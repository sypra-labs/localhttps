package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	defaultServiceLease  = 30 * time.Second
	maxServiceLease      = 5 * time.Minute
	serviceProbeInterval = 2 * time.Second
	serviceProbeTimeout  = 250 * time.Millisecond
)

type discoveredService struct {
	Name      string    `json:"name"`
	Upstream  string    `json:"upstream"`
	ExpiresAt time.Time `json:"expiresAt"`
	RenewedAt time.Time `json:"renewedAt"`
	CheckedAt time.Time `json:"checkedAt,omitempty"`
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
	now := time.Now().UTC()
	service := discoveredService{Name: name, Upstream: upstream, RenewedAt: now, ExpiresAt: now.Add(lease)}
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
	service, ok := m.validServiceLocked(name, time.Now())
	if !ok {
		return Route{}, false
	}
	return Route{Name: service.Name, Upstream: service.Upstream, Discovered: true}, true
}

func (m *Manager) serviceRoutes() []Route {
	m.mu.RLock()
	names := make([]string, 0, len(m.services))
	for name := range m.services {
		names = append(names, name)
	}
	m.mu.RUnlock()
	routes := make([]Route, 0, len(names))
	for _, name := range names {
		if route, ok := m.serviceRoute(name); ok {
			routes = append(routes, route)
		}
	}
	return routes
}

func (m *Manager) pruneExpiredServices() {
	_ = m.serviceRoutes()
}

func (m *Manager) validServiceLocked(name string, now time.Time) (discoveredService, bool) {
	service, ok := m.services[name]
	if !ok {
		return discoveredService{}, false
	}
	if !now.Before(service.ExpiresAt) {
		delete(m.services, name)
		return discoveredService{}, false
	}
	if !service.CheckedAt.IsZero() && now.Sub(service.CheckedAt) < serviceProbeInterval {
		return service, true
	}
	target, err := validateUpstream(service.Upstream)
	if err != nil || !probeTCP(target) {
		// A lease is a claim that the process is available. Once its loopback
		// endpoint disappears, withdraw it immediately rather than leaving a
		// route that consistently returns 502 until the lease expires.
		delete(m.services, name)
		return discoveredService{}, false
	}
	service.CheckedAt = now.UTC()
	m.services[name] = service
	return service, true
}

func probeTCP(target *url.URL) bool {
	if target == nil || (target.Scheme != "http" && target.Scheme != "https") {
		return false
	}
	port := target.Port()
	if port == "" {
		if target.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	probeContext, cancel := context.WithTimeout(context.Background(), serviceProbeTimeout)
	defer cancel()
	connection, err := dialLoopbackTCP(probeContext, "tcp", net.JoinHostPort(target.Hostname(), port))
	if err != nil {
		return false
	}
	_ = connection.Close()
	return true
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

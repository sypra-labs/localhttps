package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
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
	target, err := validateUpstream(route.Upstream)
	if err != nil {
		http.Error(w, "Invalid configured upstream", http.StatusBadGateway)
		return
	}
	transport := http.DefaultTransport
	if target.Scheme == "http+unix" {
		socketPath := target.Path
		target = &url.URL{Scheme: "http", Host: "localhost"}
		unixTransport := http.DefaultTransport.(*http.Transport).Clone()
		unixTransport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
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
	proxy.ServeHTTP(w, r)
}

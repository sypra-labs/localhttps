package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestValidateUpstream(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8081",
		"https://localhost:3000/base",
		"http://[::1]:9000",
	}
	for _, raw := range valid {
		if _, err := validateUpstream(raw); err != nil {
			t.Fatalf("expected %q to be valid: %v", raw, err)
		}
	}
	invalid := []string{
		"http://192.168.1.10:8080",
		"https://example.com",
		"ftp://127.0.0.1:21",
		"http://user:password@127.0.0.1:8080",
	}
	for _, raw := range invalid {
		if _, err := validateUpstream(raw); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, name := range []string{"test", "api-2", "a"} {
		if !validName(name) {
			t.Fatalf("expected %q to be valid", name)
		}
	}
	for _, name := range []string{"", "-test", "test-", "test.app", "Test", "localhttps"} {
		if validName(name) {
			t.Fatalf("expected %q to be invalid", name)
		}
	}
}

func TestGatewayServesTLSAndProxiesRoute(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadOrCreateCA(manager.dataDir)
	if err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("X-Forwarded-Proto = %q, want https", r.Header.Get("X-Forwarded-Proto"))
		}
		_, _ = io.WriteString(w, "proxied")
	}))
	defer upstream.Close()
	if _, err := manager.add("test", upstream.URL); err != nil {
		t.Fatal(err)
	}

	certConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return ca.certificateFor(info.ServerName)
		},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: &gateway{manager: manager, ca: ca, csrf: "test", dashboardEnabled: true}, TLSConfig: certConfig}
	go func() { _ = server.Serve(tls.NewListener(listener, certConfig)) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
		},
	}}
	response, err := client.Get("https://test.localhost/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if string(body) != "proxied" {
		t.Fatalf("response = %q, want proxied", body)
	}

	health, err := client.Get("https://localhttps.localhost/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", health.StatusCode)
	}
}

func TestCLIModeDoesNotServeDashboard(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadOrCreateCA(manager.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://localhttps.localhost/", nil)
	request.Host = dashboardHost
	response := httptest.NewRecorder()
	(&gateway{manager: manager, ca: ca, csrf: "test", dashboardEnabled: false}).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("dashboard status = %d, want 404 in CLI mode", response.Code)
	}
}

func TestHTTPRedirectsToHTTPS(t *testing.T) {
	handler := httpsRedirectHandler(443)
	request := httptest.NewRequest(http.MethodGet, "http://app.localhost/projects?sort=name", nil)
	request.Host = "app.localhost"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", response.Code)
	}
	if got, want := response.Header().Get("Location"), "https://app.localhost/projects?sort=name"; got != want {
		t.Fatalf("redirect = %q, want %q", got, want)
	}
}

func TestHTTPRedirectIncludesCustomHTTPSPort(t *testing.T) {
	handler := httpsRedirectHandler(8443)
	request := httptest.NewRequest(http.MethodGet, "http://app.localhost/", nil)
	request.Host = "app.localhost"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got, want := response.Header().Get("Location"), "https://app.localhost:8443/"; got != want {
		t.Fatalf("redirect = %q, want %q", got, want)
	}
}

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testControlToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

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
	if runtime.GOOS == "windows" {
		if _, err := validateUpstream("http+unix:///tmp/localhttps.sock"); err == nil {
			t.Fatal("expected a Unix-socket upstream to be rejected on Windows")
		}
	} else if _, err := validateUpstream("http+unix:///tmp/localhttps.sock"); err != nil {
		t.Fatalf("expected an absolute Unix-socket upstream to be valid: %v", err)
	}
}

func TestUpstreamResolutionRejectsMixedAndReboundAddresses(t *testing.T) {
	loopback := net.ParseIP("127.0.0.1")
	public := net.ParseIP("203.0.113.9")
	if _, err := resolveLoopbackHostWithLookup(context.Background(), "localhost", func(context.Context, string) ([]net.IP, error) {
		return []net.IP{loopback, public}, nil
	}); err == nil {
		t.Fatal("mixed loopback and public resolution was accepted")
	}

	calls := 0
	rebindingLookup := func(context.Context, string) ([]net.IP, error) {
		calls++
		if calls == 1 {
			return []net.IP{loopback}, nil
		}
		return []net.IP{public}, nil
	}
	if _, err := validateUpstreamWithLookup("http://localhost:3000", rebindingLookup); err != nil {
		t.Fatalf("initial loopback resolution was rejected: %v", err)
	}
	if _, err := dialLoopbackTCPWithLookup(context.Background(), "tcp", "localhost:3000", rebindingLookup); err == nil {
		t.Fatal("rebound public address was dialed")
	}
	if calls != 2 {
		t.Fatalf("resolver calls = %d, want route admission and connection-time resolution", calls)
	}
}

func TestValidateListenerConfiguration(t *testing.T) {
	if err := validateListenerConfiguration(443, 80, 49543, false); err != nil {
		t.Fatalf("valid listener configuration: %v", err)
	}
	for _, configuration := range [][4]int{
		{0, 80, 49543, 0},
		{443, -1, 49543, 0},
		{443, 80, 0, 0},
		{443, 443, 49543, 0},
		{443, 80, 443, 0},
		{443, 80, 80, 0},
	} {
		if err := validateListenerConfiguration(configuration[0], configuration[1], configuration[2], configuration[3] != 0); err == nil {
			t.Fatalf("invalid listener configuration was accepted: %v", configuration)
		}
	}
}

func TestLifecycleEndpoints(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	handler := controlHandler(manager, testControlToken, false, lifecycleControl{mode: "ui", stop: func() { close(stopped) }})
	status := httptest.NewRecorder()
	statusRequest := httptest.NewRequest(http.MethodGet, "/v1/lifecycle/status", nil)
	statusRequest.Header.Set("Authorization", "Bearer "+testControlToken)
	handler.ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK {
		t.Fatalf("status code = %d, want %d", status.Code, http.StatusOK)
	}
	stop := httptest.NewRecorder()
	stopRequest := httptest.NewRequest(http.MethodPost, "/v1/lifecycle/stop", nil)
	stopRequest.Header.Set("Authorization", "Bearer "+testControlToken)
	handler.ServeHTTP(stop, stopRequest)
	if stop.Code != http.StatusAccepted {
		t.Fatalf("stop code = %d, want %d", stop.Code, http.StatusAccepted)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("lifecycle stop was not called")
	}
}

func TestControlErrorsDoNotDiscloseValidationDetails(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := controlHandler(manager, testControlToken, true, lifecycleControl{})
	request := httptest.NewRequest(http.MethodPost, "/v1/routes", strings.NewReader(`{"name":"api","upstream":"https://example.com"}`))
	request.Header.Set("Authorization", "Bearer "+testControlToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if got, want := response.Body.String(), "request could not be completed\n"; got != want {
		t.Fatalf("response = %q, want generic error", got)
	}
}

func TestControlAPIRejectsUnknownAndTrailingJSON(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := controlHandler(manager, testControlToken, true, lifecycleControl{})
	for name, body := range map[string]string{
		"unknown field":  `{"name":"api","upstream":"http://127.0.0.1:3000","unexpected":true}`,
		"trailing value": `{"name":"api","upstream":"http://127.0.0.1:3000"} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/routes", strings.NewReader(body))
			request.Header.Set("Authorization", "Bearer "+testControlToken)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
			}
			if got, want := response.Body.String(), "request could not be completed\n"; got != want {
				t.Fatalf("response = %q, want generic error", got)
			}
		})
	}
	if _, ok := manager.route("api"); ok {
		t.Fatal("invalid control requests created a route")
	}
}

func TestControlTokenValidationRejectsMalformedAndDuplicateCredentials(t *testing.T) {
	for _, token := range []string{"", "short", testControlToken + "=", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"} {
		if _, err := validateControlToken(token); err == nil {
			t.Fatalf("invalid control token %q was accepted", token)
		}
	}
	if got, err := validateControlToken(testControlToken + "\n"); err != nil || got != testControlToken {
		t.Fatalf("valid control token = %q, %v", got, err)
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	handler := controlHandler(manager, testControlToken, false, lifecycleControl{})
	request := httptest.NewRequest(http.MethodGet, "/v1/lifecycle/status", nil)
	request.Header.Add("Authorization", "Bearer "+testControlToken)
	request.Header.Add("Authorization", "Bearer "+testControlToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate authorization status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestSystemControlRejectsSpoofedIdentityAndMalformedRequests(t *testing.T) {
	registry := newSystemServiceRegistry()
	handler := systemControlHandler(registry)
	spoofed := httptest.NewRequest(http.MethodGet, "/v1/system/services", nil)
	spoofed.Header.Set("X-LocalHTTPS-UID", "0")
	spoofedResponse := httptest.NewRecorder()
	handler.ServeHTTP(spoofedResponse, spoofed)
	if spoofedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed identity status = %d, want %d", spoofedResponse.Code, http.StatusUnauthorized)
	}

	malformed := httptest.NewRequest(http.MethodPost, "/v1/system/services", strings.NewReader(`{"name":"api","socketPath":"/tmp/api.sock","extra":true}`))
	malformed = malformed.WithContext(context.WithValue(malformed.Context(), peerContextKey{}, uint32(1000)))
	malformedResponse := httptest.NewRecorder()
	handler.ServeHTTP(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusBadRequest || malformedResponse.Body.String() != "request could not be completed\n" {
		t.Fatalf("malformed system request = %d %q", malformedResponse.Code, malformedResponse.Body.String())
	}
}

func TestTokenAndCAKeyRequirePrivatePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACL inspection is not exposed by the portable Go API")
	}
	directory := t.TempDir()
	if _, err := ensureToken(directory); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(directory, "control.token")
	if err := os.Chmod(tokenPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureToken(directory); err == nil {
		t.Fatal("group-readable control token was accepted")
	}

	caDirectory := t.TempDir()
	if _, err := loadOrCreateCA(caDirectory); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(rootCADirectory(caDirectory), "root-ca.key")
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateCA(caDirectory); err == nil {
		t.Fatal("group-readable CA key was accepted")
	}

	issuerDirectory := t.TempDir()
	if _, err := loadOrCreateCA(issuerDirectory); err != nil {
		t.Fatal(err)
	}
	issuerKeyPath := filepath.Join(issuerDirectory, "pki", "issuer-ca.key")
	if err := os.Chmod(issuerKeyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateCA(issuerDirectory); err == nil {
		t.Fatal("group-readable intermediate CA key was accepted")
	}
}

func TestTokenFileRejectsSymlinkReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink ownership semantics are platform-specific")
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte("not-a-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "control.token")); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureToken(directory); err == nil {
		t.Fatal("control token symlink was accepted")
	}
}

func TestProxyErrorsDoNotDiscloseUpstreamDetails(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := "http://" + listener.Addr().String()
	_ = listener.Close()
	if _, err := manager.add("api", upstream); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://api.localhost/", nil)
	request.Host = "api.localhost"
	response := httptest.NewRecorder()
	(&gateway{manager: manager}).ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadGateway)
	}
	if got, want := response.Body.String(), "upstream unavailable\n"; got != want {
		t.Fatalf("response = %q, want generic error", got)
	}
}

func TestUnixControlSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix control socket is unavailable on Windows")
	}
	dataDir := t.TempDir()
	manager, err := newManager(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	listener, cleanup, supported, err := openUnixControlSocket(dataDir)
	if err != nil || !supported {
		t.Fatalf("open control socket: supported=%t err=%v", supported, err)
	}
	t.Cleanup(cleanup)
	server := &http.Server{Handler: controlHandler(manager, testControlToken, false, lifecycleControl{mode: "ui", namespace: "default", stop: func() {}})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	client, ok := unixControlClient(dataDir)
	if !ok {
		t.Fatal("Unix control client was not available")
	}
	request, err := http.NewRequest(http.MethodGet, "http://localhttps/v1/lifecycle/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+testControlToken)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("Unix control status = %d, want %d", response.StatusCode, http.StatusOK)
	}
}

func TestSocketDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix-domain sockets are not used for discovery on Windows")
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(socketDirectory(manager.dataDir), "api.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	route, ok := manager.route("api")
	if !ok || !route.Discovered {
		t.Fatalf("route = %#v, found = %t", route, ok)
	}
	if want := "http+unix://" + socketPath; route.Upstream != want {
		t.Fatalf("upstream = %q, want %q", route.Upstream, want)
	}
}

func TestSocketDirectorySecurity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket directory checks are platform-specific")
	}
	directory := filepath.Join(t.TempDir(), "sockets")
	if err := ensureSocketDirectory(directory); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("socket directory permissions = %o, want owner-only", info.Mode().Perm())
	}
}

func TestGatewayProxiesDiscoveredSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix-domain sockets are not used for discovery on Windows")
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadOrCreateCA(manager.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(socketDirectory(manager.dataDir), "api.sock")
	upstreamListener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	upstream := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "socket proxied")
	})}
	go func() { _ = upstream.Serve(upstreamListener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = upstream.Shutdown(ctx)
	})

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return ca.certificateFor(info.ServerName)
	}}
	tlsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer := &http.Server{Handler: &gateway{manager: manager, ca: ca, csrf: "test", dashboardEnabled: true}, TLSConfig: tlsConfig}
	go func() { _ = gatewayServer.Serve(tls.NewListener(tlsListener, tlsConfig)) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = gatewayServer.Shutdown(ctx)
	})

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, tlsListener.Addr().String())
	}}}
	response, err := client.Get("https://api.localhost/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if got, want := string(body), "socket proxied"; got != want {
		t.Fatalf("response = %q, want %q", got, want)
	}
}

func TestPersonalRouterSocketUsesPersonalResolver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("personal router sockets are unavailable on Windows")
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "personal router")
	}))
	defer upstream.Close()
	if _, err := manager.add("api", upstream.URL); err != nil {
		t.Fatal(err)
	}
	listener, cleanup, supported, err := openUnixRouterSocket(manager.dataDir)
	if err != nil || !supported {
		t.Fatalf("open router socket: supported=%t err=%v", supported, err)
	}
	defer cleanup()
	server := &http.Server{Handler: &gateway{manager: manager}}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", routerSocketPath(manager.dataDir))
	}}
	client := &http.Client{Transport: transport}
	request, err := http.NewRequest(http.MethodGet, "http://api.localhost/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "api.localhost"
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != "personal router" {
		t.Fatalf("router response = %d %q", response.StatusCode, body)
	}
}

func TestTCPServiceDiscoveryLeaseAndManualPrecedence(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	upstream := "http://" + listener.Addr().String()
	if _, err := manager.announceService("api", upstream, time.Minute); err != nil {
		t.Fatal(err)
	}
	route, ok := manager.route("api")
	if !ok || !route.Discovered || route.Upstream != upstream {
		t.Fatalf("discovered route = %#v, found = %t", route, ok)
	}
	if _, err := manager.add("api", "http://127.0.0.1:3001"); err != nil {
		t.Fatal(err)
	}
	route, ok = manager.route("api")
	if !ok || route.Discovered || route.Upstream != "http://127.0.0.1:3001" {
		t.Fatalf("manual route did not take precedence: %#v", route)
	}
	if err := manager.remove("api"); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	service := manager.services["api"]
	service.ExpiresAt = time.Now().Add(-time.Second)
	manager.services["api"] = service
	manager.mu.Unlock()
	if _, ok := manager.route("api"); ok {
		t.Fatal("expired service should not remain discoverable")
	}
}

func TestTCPServiceAnnouncementEndpoint(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	handler := controlHandler(manager, testControlToken, false, lifecycleControl{mode: "ui", namespace: "default", stop: func() {}})
	request := httptest.NewRequest(http.MethodPost, "/v1/services", strings.NewReader(`{"name":"api","upstream":"http://`+listener.Addr().String()+`","leaseSeconds":30}`))
	request.Header.Set("Authorization", "Bearer "+testControlToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("announce status = %d, want %d: %s", response.Code, http.StatusCreated, response.Body.String())
	}
	if route, ok := manager.route("api"); !ok || !route.Discovered {
		t.Fatalf("announced route = %#v, found = %t", route, ok)
	}
}

func TestTCPDiscoveryWithdrawsStaleService(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.announceService("api", "http://"+listener.Addr().String(), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.route("api"); !ok {
		t.Fatal("healthy service was not discoverable")
	}
	_ = listener.Close()
	manager.mu.Lock()
	service := manager.services["api"]
	service.CheckedAt = time.Now().Add(-serviceProbeInterval)
	manager.services["api"] = service
	manager.mu.Unlock()
	if _, ok := manager.route("api"); ok {
		t.Fatal("stale TCP service remained discoverable")
	}
}

func TestUnixSocketDiscoveryDoesNotCacheRoute(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket discovery is unavailable on Windows")
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(socketDirectory(manager.dataDir), "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := manager.route("api"); !ok {
		t.Fatal("healthy socket was not discoverable")
	}
	_ = listener.Close()
	_ = os.Remove(filepath.Join(socketDirectory(manager.dataDir), "api.sock"))
	if _, ok := manager.route("api"); ok {
		t.Fatal("removed Unix socket remained discoverable")
	}
}

func TestProxyRejectsSocketPathReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix sockets are unavailable on Windows")
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(socketDirectory(manager.dataDir), "api.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	route, ok := socketRoute(manager.dataDir, "api")
	if !ok {
		t.Fatal("socket route was not discovered")
	}
	proxy, err := newProxyManager().proxyFor(route)
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://api.localhost/", nil)
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadGateway)
	}
	if got, want := response.Body.String(), "upstream unavailable\n"; got != want {
		t.Fatalf("response = %q, want generic error", got)
	}
}

func TestNamespaceDirectoriesAreIsolated(t *testing.T) {
	base := t.TempDir()
	if got, want := dataDirectoryFor(base, "default"), filepath.Join(base, "localhttps"); got != want {
		t.Fatalf("default directory = %q, want %q", got, want)
	}
	if got, want := dataDirectoryFor(base, "team-a"), filepath.Join(base, "localhttps", "namespaces", "team-a"); got != want {
		t.Fatalf("named directory = %q, want %q", got, want)
	}
}

func TestRuntimeStateStoresControlPort(t *testing.T) {
	dataDir := t.TempDir()
	if err := saveRuntimeState(dataDir, runtimeState{ControlPort: 49544, PID: 7, Mode: "personal"}); err != nil {
		t.Fatal(err)
	}
	if got, want := controlPortForData(dataDir), 49544; got != want {
		t.Fatalf("control port = %d, want %d", got, want)
	}
	if err := removeRuntimeState(dataDir); err != nil {
		t.Fatal(err)
	}
	if got, want := controlPortForData(dataDir), controlPort; got != want {
		t.Fatalf("fallback control port = %d, want %d", got, want)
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

func TestServiceRegistryUsesSourcePriority(t *testing.T) {
	first := testServiceSource{name: "first", routes: map[string]Route{"api": {Name: "api", Upstream: "http://127.0.0.1:3000"}}}
	second := testServiceSource{name: "second", routes: map[string]Route{"api": {Name: "api", Upstream: "http://127.0.0.1:3001"}, "web": {Name: "web", Upstream: "http://127.0.0.1:3002"}}}
	registry := newServiceRegistry(first, second)
	route, ok := registry.Lookup("api")
	if !ok || route.Upstream != "http://127.0.0.1:3000" {
		t.Fatalf("priority route = %#v, found = %t", route, ok)
	}
	routes := registry.List()
	if len(routes) != 2 {
		t.Fatalf("route count = %d, want 2", len(routes))
	}
	if routes := newServiceRegistry(inconsistentServiceSource{}).List(); len(routes) != 0 {
		t.Fatalf("registry listed stale route: %#v", routes)
	}
}

type testServiceSource struct {
	name   string
	routes map[string]Route
}

func (s testServiceSource) Name() string { return s.name }
func (s testServiceSource) Lookup(name string) (Route, bool) {
	route, ok := s.routes[name]
	return route, ok
}
func (s testServiceSource) List() []Route {
	routes := make([]Route, 0, len(s.routes))
	for _, route := range s.routes {
		routes = append(routes, route)
	}
	return routes
}

type inconsistentServiceSource struct{}

func (inconsistentServiceSource) Name() string { return "inconsistent" }
func (inconsistentServiceSource) Lookup(string) (Route, bool) {
	return Route{}, false
}
func (inconsistentServiceSource) List() []Route {
	return []Route{{Name: "stale", Upstream: "http://127.0.0.1:3000"}}
}

func TestSystemRouteName(t *testing.T) {
	got, err := systemRouteNameForUsername("alice", "api")
	if want := "api.alice"; err != nil || got != want {
		t.Fatalf("system route name = %q, %v; want %q, nil", got, err, want)
	}
	if _, err := systemRouteNameForUsername("alice", "Invalid"); err == nil {
		t.Fatal("invalid system service name must be rejected")
	}
}

func TestProxyManagerReusesProxy(t *testing.T) {
	manager := newProxyManager()
	route := Route{Name: "api", Upstream: "http://127.0.0.1:3000"}
	first, err := manager.proxyFor(route)
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.proxyFor(route)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("proxy manager did not reuse the upstream proxy")
	}
}

func TestProxyManagerConfiguresTimeoutsAndCleansIdleEntries(t *testing.T) {
	manager := newProxyManager()
	route := Route{Name: "api", Upstream: "http://127.0.0.1:3000"}
	if _, err := manager.proxyFor(route); err != nil {
		t.Fatal(err)
	}
	if len(manager.proxies) != 1 {
		t.Fatal("proxy cache entry was not created")
	}
	var entry proxyEntry
	for _, cached := range manager.proxies {
		entry = cached
	}
	transport, ok := entry.transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", entry.transport)
	}
	if transport.ResponseHeaderTimeout != proxyResponseHeaderTimeout || transport.TLSHandshakeTimeout != proxyTLSHandshakeTimeout {
		t.Fatalf("unexpected proxy timeouts: header=%s TLS=%s", transport.ResponseHeaderTimeout, transport.TLSHandshakeTimeout)
	}
	if transport.MaxConnsPerHost != proxyMaxConnsPerHost || transport.MaxResponseHeaderBytes != proxyMaxResponseHeaderBytes {
		t.Fatalf("unexpected proxy limits: connections=%d responseHeaders=%d", transport.MaxConnsPerHost, transport.MaxResponseHeaderBytes)
	}
	manager.cleanup(entry.lastUsed.Add(proxyCacheIdleTTL + time.Second))
	if len(manager.proxies) != 0 {
		t.Fatal("idle proxy cache entry was not removed")
	}
}

func TestProxyRejectsOversizedAndConcurrentRequests(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.add("api", "http://127.0.0.1:3000"); err != nil {
		t.Fatal(err)
	}
	gateway := &gateway{manager: manager}
	overLimit := httptest.NewRequest(http.MethodPost, "https://api.localhost/", nil)
	overLimit.Host = "api.localhost"
	overLimit.ContentLength = proxyMaxRequestBody + 1
	overLimitResponse := httptest.NewRecorder()
	gateway.ServeHTTP(overLimitResponse, overLimit)
	if overLimitResponse.Code != http.StatusRequestEntityTooLarge || overLimitResponse.Body.String() != "request too large\n" {
		t.Fatalf("oversized response = %d %q", overLimitResponse.Code, overLimitResponse.Body.String())
	}

	gateway.proxyRequests = make(chan struct{}, 1)
	gateway.proxyRequests <- struct{}{}
	busy := httptest.NewRequest(http.MethodGet, "https://api.localhost/", nil)
	busy.Host = "api.localhost"
	busyResponse := httptest.NewRecorder()
	gateway.ServeHTTP(busyResponse, busy)
	if busyResponse.Code != http.StatusServiceUnavailable || busyResponse.Body.String() != "service unavailable\n" {
		t.Fatalf("busy response = %d %q", busyResponse.Code, busyResponse.Body.String())
	}
}

func TestRouteConfigurationRecoversFromBackup(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "routes.json"), []byte("not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	backup := []byte(`{"routes":{"api":{"name":"api","upstream":"http://127.0.0.1:3000"}}}`)
	if err := os.WriteFile(filepath.Join(directory, "routes.json.bak"), backup, 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := newManager(directory)
	if err != nil {
		t.Fatal(err)
	}
	route, ok := manager.route("api")
	if !ok || route.Upstream != "http://127.0.0.1:3000" {
		t.Fatalf("recovered route = %#v, found = %t", route, ok)
	}
	matches, err := filepath.Glob(filepath.Join(directory, "routes.json.corrupt-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("corrupt route configuration was not retained: %v", matches)
	}
}

func TestConcurrentRouteChangesPersist(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const count = 24
	var additions sync.WaitGroup
	errors := make(chan error, count)
	for i := 0; i < count; i++ {
		additions.Add(1)
		go func(i int) {
			defer additions.Done()
			_, err := manager.add(fmt.Sprintf("app-%d", i), "http://127.0.0.1:3000")
			errors <- err
		}(i)
	}
	additions.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := len(manager.routes()); got != count {
		t.Fatalf("route count = %d, want %d", got, count)
	}

	var removals sync.WaitGroup
	for i := 0; i < count; i++ {
		removals.Add(1)
		go func(i int) {
			defer removals.Done()
			if err := manager.remove(fmt.Sprintf("app-%d", i)); err != nil {
				t.Errorf("remove app-%d: %v", i, err)
			}
		}(i)
	}
	removals.Wait()
	if got := len(manager.routes()); got != 0 {
		t.Fatalf("route count after removal = %d, want 0", got)
	}
	reloaded, err := newManager(manager.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(reloaded.routes()); got != 0 {
		t.Fatalf("persisted route count = %d, want 0", got)
	}
}

func TestRuntimeStateRecoversTemporaryWrite(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(runtimeStatePath(directory)+".tmp", []byte(`{"controlPort":49544,"pid":7,"mode":"personal"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := controlPortForData(directory); got != 49544 {
		t.Fatalf("recovered control port = %d, want 49544", got)
	}
	if _, err := os.Stat(runtimeStatePath(directory)); err != nil {
		t.Fatalf("runtime state was not restored: %v", err)
	}
}

func TestLifecycleRecoveryRemovesUnreachableRuntimeState(t *testing.T) {
	directory := t.TempDir()
	if err := saveRuntimeState(directory, runtimeState{ControlPort: 65534, PID: 42, Mode: "personal"}); err != nil {
		t.Fatal(err)
	}
	if err := recoverLifecycleState(directory); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(runtimeStatePath(directory)); !os.IsNotExist(err) {
		t.Fatalf("stale runtime state still exists: %v", err)
	}
}

func TestHealthReadinessDuringStartup(t *testing.T) {
	health := newDaemonHealth()
	gateway := &gateway{health: health, dashboardEnabled: false}
	request := httptest.NewRequest(http.MethodGet, "https://localhttps.localhost/readyz", nil)
	request.Host = dashboardHost
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unready status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	health.ready.Store(true)
	response = httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("ready status = %d, want %d", response.Code, http.StatusOK)
	}
}

func TestGracefulShutdownWaitsForInflightRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "complete")
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	responseDone := make(chan error, 1)
	go func() {
		response, err := http.Get("http://" + listener.Addr().String())
		if err == nil {
			_, _ = io.ReadAll(response.Body)
			_ = response.Body.Close()
		}
		responseDone <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request did not reach server")
	}
	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		shutdownDone <- shutdownServers(ctx, []*http.Server{server}, nil)
	}()
	select {
	case err := <-shutdownDone:
		t.Fatalf("shutdown returned before in-flight request finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-responseDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight request did not complete")
	}
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("graceful shutdown did not complete")
	}
}

func TestDaemonLockIsExclusive(t *testing.T) {
	directory := t.TempDir()
	first, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer first.release()
	if _, err := acquireDaemonLock(directory); err == nil {
		t.Fatal("second daemon lock must be rejected")
	}
	first.release()
	second, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	second.release()
}

func TestCAMintsDistinctCertificatesForEachHost(t *testing.T) {
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, err := ca.certificateFor("first.localhost")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ca.certificateFor("second.localhost")
	if err != nil {
		t.Fatal(err)
	}
	firstCert, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	secondCert, err := x509.ParseCertificate(second.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, want := firstCert.DNSNames, []string{"first.localhost"}; !slices.Equal(got, want) {
		t.Fatalf("first certificate names = %v, want %v", got, want)
	}
	if got, want := secondCert.DNSNames, []string{"second.localhost"}; !slices.Equal(got, want) {
		t.Fatalf("second certificate names = %v, want %v", got, want)
	}
	if firstCert.SerialNumber.Cmp(secondCert.SerialNumber) == 0 {
		t.Fatal("different hosts received the same leaf certificate")
	}
	if err := firstCert.CheckSignatureFrom(ca.issuerCert); err != nil {
		t.Fatalf("leaf is not signed by the namespace issuer: %v", err)
	}
	if err := ca.issuerCert.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatalf("issuer is not signed by the root: %v", err)
	}
	if got, want := ca.issuerCert.PermittedDNSDomains, []string{".localhost"}; !slices.Equal(got, want) {
		t.Fatalf("issuer permitted DNS names = %v, want %v", got, want)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(ca.issuerCert)
	if _, err := firstCert.Verify(x509.VerifyOptions{DNSName: "first.localhost", Roots: roots, Intermediates: intermediates}); err != nil {
		t.Fatalf("constrained chain did not verify: %v", err)
	}
}

func TestCAMintsCertificateForUsernameDelegatedHost(t *testing.T) {
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := ca.certificateFor("api.alice.localhost")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("api.alice.localhost"); err != nil {
		t.Fatalf("delegated hostname was not included in leaf certificate: %v", err)
	}
}

func TestCertificateDiagnosticsValidateHealthyChain(t *testing.T) {
	directory := t.TempDir()
	ca, err := loadOrCreateCA(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.certificateFor("api.localhost"); err != nil {
		t.Fatal(err)
	}
	diagnostics, err := diagnoseCA(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostics.healthy() {
		t.Fatalf("healthy CA reported issues:\n%s", formatCADiagnostics(diagnostics))
	}
}

func TestExplicitIssuerRenewalReplacesIssuer(t *testing.T) {
	directory := t.TempDir()
	ca, err := loadOrCreateCA(directory)
	if err != nil {
		t.Fatal(err)
	}
	previous := ca.issuerCert.SerialNumber.String()
	if err := ca.renewIssuer(); err != nil {
		t.Fatal(err)
	}
	if ca.issuerCert.SerialNumber.String() == previous {
		t.Fatal("issuer renewal kept the previous certificate")
	}
	if err := ca.issuerCert.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatalf("renewed issuer is not signed by root: %v", err)
	}
}

func TestExplicitRootRotationPreservesPriorRoot(t *testing.T) {
	directory := t.TempDir()
	ca, err := loadOrCreateCA(directory)
	if err != nil {
		t.Fatal(err)
	}
	previous := ca.cert.SerialNumber.String()
	if _, err := ca.certificateFor("api.localhost"); err != nil {
		t.Fatal(err)
	}
	replacement, err := rotateRootCA(directory)
	if err != nil {
		t.Fatal(err)
	}
	if replacement.cert.SerialNumber.String() == previous {
		t.Fatal("root rotation kept the previous root")
	}
	replaced, err := filepath.Glob(filepath.Join(rootCADirectory(directory), "root-ca.crt.replaced-*"))
	if err != nil || len(replaced) != 1 {
		t.Fatalf("replaced root files = %v, err = %v", replaced, err)
	}
	diagnostics, err := diagnoseCA(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostics.healthy() {
		t.Fatalf("rotated CA diagnostics:\n%s", formatCADiagnostics(diagnostics))
	}
}

func TestExplicitCAInitializationAndRemoval(t *testing.T) {
	directory := t.TempDir()
	if _, err := initializeCA(directory); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeCA(directory); err == nil {
		t.Fatal("initialization must not replace an existing root")
	}
	if err := removeCA(directory); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(rootCADirectory(directory), "root-ca.crt")); !os.IsNotExist(err) {
		t.Fatalf("root certificate still exists after removal: %v", err)
	}
	if _, err := initializeCA(directory); err != nil {
		t.Fatal(err)
	}
}

func TestCertificateWritesLeaveNoTemporaryFiles(t *testing.T) {
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.certificateFor("api.localhost"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(ca.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary certificate file remains: %s", entry.Name())
		}
	}
}

func TestSystemRegistryExcludesPersonalSources(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.add("personal", "http://127.0.0.1:3000"); err != nil {
		t.Fatal(err)
	}
	manager.enableSystemRegistry()
	if _, ok := manager.route("personal"); ok {
		t.Fatal("system registry must not expose personal manual routes")
	}
}

func TestSystemNamespaceRouteRewritesHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix sockets are unavailable on Windows")
	}
	socketPath := filepath.Join(t.TempDir(), "router.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, ok := socketOwnerUID(info)
	if !ok {
		t.Fatal("could not determine socket owner")
	}
	registry := newSystemServiceRegistry()
	registry.namespaces["alice"] = systemNamespace{UID: uid, Username: "alice", SocketPath: socketPath}
	route, ok := registry.Lookup("api.alice")
	if !ok {
		t.Fatal("delegated namespace route was not found")
	}
	if route.HostRewrite != "api.localhost" {
		t.Fatalf("host rewrite = %q, want api.localhost", route.HostRewrite)
	}
}

func TestProxyAppliesHostRewrite(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "api.localhost" {
			t.Errorf("upstream Host = %q, want api.localhost", r.Host)
		}
		_, _ = io.WriteString(w, "rewritten")
	}))
	defer upstream.Close()
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	manager.state.Routes["alice--api"] = Route{Name: "alice--api", Upstream: upstream.URL, HostRewrite: "api.localhost"}
	manager.mu.Unlock()
	request := httptest.NewRequest(http.MethodGet, "https://alice--api.localhost/", nil)
	request.Host = "alice--api.localhost"
	response := httptest.NewRecorder()
	(&gateway{manager: manager}).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "rewritten" {
		t.Fatalf("rewritten proxy response = %d %q", response.Code, response.Body.String())
	}
}

func TestProxyCleanURLRewritesHostWithoutAffectingOtherRoutes(t *testing.T) {
	hosts := make(chan string, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts <- r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.add("preserve", upstream.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.addWithOptions("clean", upstream.URL, true); err != nil {
		t.Fatal(err)
	}
	gateway := &gateway{manager: manager}
	for _, test := range []struct {
		host string
		want string
	}{
		{host: "preserve.localhost", want: "preserve.localhost"},
		{host: "clean.localhost", want: target.Host},
	} {
		request := httptest.NewRequest(http.MethodGet, "https://"+test.host+"/", nil)
		request.Host = test.host
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want %d", test.host, response.Code, http.StatusOK)
		}
		select {
		case got := <-hosts:
			if got != test.want {
				t.Errorf("%s upstream Host = %q, want %q", test.host, got, test.want)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s did not reach upstream", test.host)
		}
	}
}

func TestDashboardRendersOperationalControls(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadOrCreateCA(manager.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	gateway := &gateway{manager: manager, ca: ca, csrf: "csrf", dashboardEnabled: true}
	request := httptest.NewRequest(http.MethodGet, "https://localhttps.localhost/", nil)
	request.Host = dashboardHost
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", response.Code)
	}
	body := response.Body.String()
	for _, action := range []string{"/routes", "clean-url", "/services", "/delegates", "/ca/renew-issuer", "/ca/rotate-root", "/ca/remove", "/lifecycle/stop"} {
		if !strings.Contains(body, action) {
			t.Fatalf("dashboard is missing %s", action)
		}
	}
	if strings.Contains(body, "%!s") {
		t.Fatalf("dashboard format failure: %s", body)
	}
	for key, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
	} {
		if got := response.Header().Get(key); got != want {
			t.Errorf("dashboard %s = %q, want %q", key, got, want)
		}
	}
}

func TestDashboardPostRequiresSameOriginAndBoundedBody(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gateway := &gateway{manager: manager, csrf: "csrf", dashboardEnabled: true}
	for name, body := range map[string]struct {
		origin string
		body   string
	}{
		"cross origin": {origin: "https://attacker.invalid", body: "csrf=csrf&name=api&upstream=http%3A%2F%2F127.0.0.1%3A3000"},
		"oversized":    {origin: "https://localhttps.localhost", body: "csrf=csrf&" + strings.Repeat("x", dashboardMaxRequestBody+1)},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://localhttps.localhost/routes", strings.NewReader(body.body))
			request.Host = dashboardHost
			request.Header.Set("Origin", body.origin)
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, request)
			want := http.StatusForbidden
			if name == "oversized" {
				want = http.StatusBadRequest
			}
			if response.Code != want {
				t.Fatalf("status = %d, want %d", response.Code, want)
			}
		})
	}
	valid := httptest.NewRequest(http.MethodPost, "https://localhttps.localhost/routes", strings.NewReader("csrf=csrf&name=api&upstream=http%3A%2F%2F127.0.0.1%3A3000"))
	valid.Host = dashboardHost
	valid.Header.Set("Origin", "https://localhttps.localhost")
	valid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	validResponse := httptest.NewRecorder()
	gateway.ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusSeeOther {
		t.Fatalf("same-origin dashboard post status = %d", validResponse.Code)
	}
	if _, ok := manager.route("api"); !ok {
		t.Fatal("same-origin dashboard post did not create route")
	}
}

func TestCrossPlatformLoopbackGatewayIntegration(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "api.localhost" {
			t.Errorf("upstream Host = %q, want api.localhost", r.Host)
		}
		_, _ = io.WriteString(w, "integrated")
	}))
	defer upstream.Close()
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.add("api", upstream.URL); err != nil {
		t.Fatal(err)
	}
	proxyResponse := httptest.NewRecorder()
	proxyRequest := httptest.NewRequest(http.MethodGet, "https://api.localhost/status", nil)
	proxyRequest.Host = "api.localhost"
	(&gateway{manager: manager}).ServeHTTP(proxyResponse, proxyRequest)
	if proxyResponse.Code != http.StatusOK || proxyResponse.Body.String() != "integrated" {
		t.Fatalf("gateway response = %d %q", proxyResponse.Code, proxyResponse.Body.String())
	}
	redirectResponse := httptest.NewRecorder()
	redirectRequest := httptest.NewRequest(http.MethodGet, "http://api.localhost/status?ready=1", nil)
	redirectRequest.Host = "api.localhost"
	httpsRedirectHandler(8443).ServeHTTP(redirectResponse, redirectRequest)
	if got, want := redirectResponse.Header().Get("Location"), "https://api.localhost:8443/status?ready=1"; got != want {
		t.Fatalf("redirect location = %q, want %q", got, want)
	}
}

func FuzzValidateUpstream(f *testing.F) {
	for _, seed := range []string{"http://127.0.0.1:3000", "https://localhost:8443", "http+unix:///tmp/api.sock", "https://example.com", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = validateUpstream(raw)
	})
}

func FuzzControlJSON(f *testing.F) {
	f.Add(`{"name":"api","upstream":"http://127.0.0.1:3000"}`)
	f.Add(`{"name":true}`)
	f.Add(`{}`)
	f.Fuzz(func(t *testing.T, body string) {
		request := httptest.NewRequest(http.MethodPost, "/v1/routes", strings.NewReader(body))
		response := httptest.NewRecorder()
		var destination struct {
			Name string `json:"name"`
		}
		_ = decodeControlJSON(response, request, &destination)
	})
}

func TestDelegateCanManageRoutesButNotLifecycle(t *testing.T) {
	manager, err := newManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, delegateToken, err := manager.createDelegate("teammate")
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	handler := controlHandler(manager, "owner-token", true, lifecycleControl{mode: "both", namespace: "default", stop: func() { close(stopped) }})
	add := httptest.NewRequest(http.MethodPost, "/v1/routes", strings.NewReader(`{"name":"api","upstream":"http://127.0.0.1:3000","cleanURL":true}`))
	add.Header.Set("Authorization", "Bearer "+delegateToken)
	addResponse := httptest.NewRecorder()
	handler.ServeHTTP(addResponse, add)
	if addResponse.Code != http.StatusCreated {
		t.Fatalf("delegate route add status = %d, want %d: %s", addResponse.Code, http.StatusCreated, addResponse.Body.String())
	}
	if route, ok := manager.route("api"); !ok || !route.CleanURL {
		t.Fatalf("control route cleanURL = %#v, found = %t", route, ok)
	}
	stop := httptest.NewRequest(http.MethodPost, "/v1/lifecycle/stop", nil)
	stop.Header.Set("Authorization", "Bearer "+delegateToken)
	stopResponse := httptest.NewRecorder()
	handler.ServeHTTP(stopResponse, stop)
	if stopResponse.Code != http.StatusForbidden {
		t.Fatalf("delegate stop status = %d, want %d", stopResponse.Code, http.StatusForbidden)
	}
	select {
	case <-stopped:
		t.Fatal("delegate should not stop the daemon")
	default:
	}
	if err := manager.removeDelegate("teammate"); err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRequest(http.MethodGet, "/v1/routes", nil)
	list.Header.Set("Authorization", "Bearer "+delegateToken)
	listResponse := httptest.NewRecorder()
	handler.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusUnauthorized {
		t.Fatalf("revoked delegate status = %d, want %d", listResponse.Code, http.StatusUnauthorized)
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

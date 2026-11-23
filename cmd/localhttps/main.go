package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	productName   = "LocalHTTPS"
	dashboardHost = "localhttps.localhost"
	defaultPort   = 443
	controlPort   = 49543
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
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &m.state); err != nil {
		return nil, fmt.Errorf("read routes: %w", err)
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

type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	dir  string
	mu   sync.Mutex
}

func pemEncode(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

func loadOrCreateCA(dataDir string) (*CA, error) {
	dir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	certPath, keyPath := filepath.Join(dir, "root-ca.crt"), filepath.Join(dir, "root-ca.key")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		block, _ := pem.Decode(certPEM)
		if block == nil {
			return nil, errors.New("invalid root certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		block, _ = pem.Decode(keyPEM)
		if block == nil {
			return nil, errors.New("invalid root key")
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := keyAny.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("root key is not ECDSA")
		}
		return &CA{cert: cert, key: key, dir: dir}, nil
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, errors.New("root CA certificate and key must both exist or both be absent")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: productName + " Local Root CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, pemEncode("CERTIFICATE", der), 0644); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, dir: dir}, nil
}

func safeCertificateName(host string) string { return strings.ReplaceAll(host, ".", "_") }

func (ca *CA) certificateFor(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host != dashboardHost && (!strings.HasSuffix(host, ".localhost") || !validName(strings.TrimSuffix(host, ".localhost"))) {
		return nil, errors.New("unrecognized local hostname")
	}
	certPath := filepath.Join(ca.dir, safeCertificateName(host)+".crt")
	keyPath := filepath.Join(ca.dir, safeCertificateName(host)+".key")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if len(cert.Certificate) > 0 {
			if parsed, parseErr := x509.ParseCertificate(cert.Certificate[0]); parseErr == nil && time.Until(parsed.NotAfter) > 24*time.Hour {
				return &cert, nil
			}
		}
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 30), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	chain := append(pemEncode("CERTIFICATE", der), pemEncode("CERTIFICATE", ca.cert.Raw)...)
	if err := os.WriteFile(certPath, chain, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	return &cert, err
}

func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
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
	name := strings.TrimSuffix(host, ".localhost")
	route, ok := g.manager.route(name)
	if !ok {
		http.Error(w, "No LocalHTTPS mapping for "+host, http.StatusNotFound)
		return
	}
	target, err := validateUpstream(route.Upstream)
	if err != nil {
		http.Error(w, "Invalid configured upstream", http.StatusBadGateway)
		return
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(target); pr.Out.Host = pr.In.Host; pr.SetXForwarded() },
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			http.Error(rw, "Upstream unavailable: "+err.Error(), http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}

func (g *gateway) dashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("csrf") != g.csrf {
			http.Error(w, "invalid form token", http.StatusForbidden)
			return
		}
		var err error
		switch r.URL.Path {
		case "/routes":
			_, err = g.manager.add(r.Form.Get("name"), r.Form.Get("upstream"))
		case "/routes/remove":
			err = g.manager.remove(r.Form.Get("name"))
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, dashboardHTML, g.csrf, routeRows(g.manager.routes(), g.csrf))
}

func routeRows(routes []Route, csrf string) string {
	if len(routes) == 0 {
		return `<tr><td colspan="3" class="muted">No routes yet.</td></tr>`
	}
	var b strings.Builder
	for _, r := range routes {
		fmt.Fprintf(&b, `<tr><td><a href="https://%s.localhost">%s.localhost</a></td><td>%s</td><td><form method="post" action="/routes/remove"><input type="hidden" name="csrf" value="%s"><input type="hidden" name="name" value="%s"><button>Remove</button></form></td></tr>`, htmlEscape(r.Name), htmlEscape(r.Name), htmlEscape(r.Upstream), htmlEscape(csrf), htmlEscape(r.Name))
	}
	return b.String()
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

const dashboardHTML = `<!doctype html><html><head><meta charset="utf-8"><title>LocalHTTPS</title><style>body{font:16px system-ui,sans-serif;max-width:900px;margin:3rem auto;padding:0 1rem;color:#182018}h1{margin-bottom:.25rem}.muted{color:#5d665d}form.inline{display:flex;gap:.75rem;align-items:end;padding:1rem;background:#eff6ef;border-radius:8px}label{display:grid;gap:.25rem;flex:1}input{padding:.55rem;border:1px solid #abb8ab;border-radius:4px}button{padding:.55rem .8rem;border:0;border-radius:4px;background:#166534;color:#fff;cursor:pointer}table{border-collapse:collapse;width:100%%;margin-top:2rem}td,th{text-align:left;padding:.7rem;border-bottom:1px solid #d7dfd7}td form{margin:0}a{color:#166534}.notice{background:#fff9db;padding:1rem;border-radius:8px;margin:1.5rem 0}</style></head><body><h1>LocalHTTPS</h1><p class="muted">Local HTTPS routes for services bound to localhost.</p><div class="notice">Routes are only reachable from this machine. Trust the LocalHTTPS root certificate before opening mapped URLs.</div><form class="inline" method="post" action="/routes"><input type="hidden" name="csrf" value="%s"><label>Name<input required name="name" pattern="[a-z0-9-]+" placeholder="test"></label><label>Local upstream<input required name="upstream" placeholder="http://127.0.0.1:8081"></label><button>Add route</button></form><table><thead><tr><th>HTTPS URL</th><th>Upstream</th><th></th></tr></thead><tbody>%s</tbody></table></body></html>`

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func ensureToken(dataDir string) (string, error) {
	p := filepath.Join(dataDir, "control.token")
	b, err := os.ReadFile(p)
	if err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	t, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(t+"\n"), 0600); err != nil {
		return "", err
	}
	return t, nil
}

func controlHandler(m *Manager, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/routes":
			_ = json.NewEncoder(w).Encode(m.routes())
		case r.Method == http.MethodPost && r.URL.Path == "/v1/routes":
			var request struct {
				Name     string `json:"name"`
				Upstream string `json:"upstream"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			route, err := m.add(request.Name, request.Upstream)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(route)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/routes/"):
			if err := m.remove(strings.TrimPrefix(r.URL.Path, "/v1/routes/")); err != nil {
				http.Error(w, err.Error(), 404)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}

func dataDirectory() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "localhttps"), nil
}

func normalizeMode(mode string) (string, error) {
	switch mode {
	case "":
		return "both", nil
	case "cli", "ui":
		return mode, nil
	default:
		return "", errors.New("mode must be cli or ui; omit --mode for both interfaces")
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", defaultPort, "local HTTPS port")
	apiPort := fs.Int("control-port", controlPort, "loopback control API port")
	mode := fs.String("mode", "", "explicit interface mode: cli or ui")
	if err := fs.Parse(args); err != nil {
		return err
	}
	runMode, err := normalizeMode(*mode)
	if err != nil {
		return err
	}
	dataDir, err := dataDirectory()
	if err != nil {
		return err
	}
	m, err := newManager(dataDir)
	if err != nil {
		return err
	}
	ca, err := loadOrCreateCA(dataDir)
	if err != nil {
		return err
	}
	token, err := ensureToken(dataDir)
	if err != nil {
		return err
	}
	csrf, err := randomToken()
	if err != nil {
		return err
	}
	g := &gateway{manager: m, ca: ca, csrf: csrf, dashboardEnabled: runMode != "cli"}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) { return ca.certificateFor(info.ServerName) }}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	servers := make([]*http.Server, 0, 3)
	start := func(network, address string, handler http.Handler, config *tls.Config) error {
		ln, err := net.Listen(network, address)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, TLSConfig: config}
		servers = append(servers, srv)
		go func() {
			if config != nil {
				_ = srv.Serve(tls.NewListener(ln, config))
			} else {
				_ = srv.Serve(ln)
			}
		}()
		return nil
	}
	if err := start("tcp4", fmt.Sprintf("127.0.0.1:%d", *port), g, tlsConfig); err != nil {
		return fmt.Errorf("listen on HTTPS port %d: %w", *port, err)
	}
	if err := start("tcp6", fmt.Sprintf("[::1]:%d", *port), g, tlsConfig); err != nil {
		fmt.Fprintf(os.Stderr, "warning: IPv6 listener unavailable: %v\n", err)
	}
	if runMode != "ui" {
		if err := start("tcp4", fmt.Sprintf("127.0.0.1:%d", *apiPort), controlHandler(m, token), nil); err != nil {
			return fmt.Errorf("listen on control port: %w", err)
		}
	}
	if runMode == "cli" {
		fmt.Printf("%s is running in CLI mode. Data: %s\n", productName, dataDir)
	} else {
		fmt.Printf("%s is running in %s mode. Dashboard: https://%s (data: %s)\n", productName, runMode, dashboardHost, dataDir)
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	return nil
}

func controlRequest(method, path string, body io.Reader) (*http.Response, error) {
	dataDir, err := dataDirectory()
	if err != nil {
		return nil, err
	}
	token, err := ensureToken(dataDir)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", controlPort, path), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return (&http.Client{Timeout: 5 * time.Second}).Do(req)
}

func cliExpose(args []string) error {
	fs := flag.NewFlagSet("expose", flag.ContinueOnError)
	upstream := fs.String("to", "", "local upstream URL")
	if len(args) == 0 {
		return errors.New("usage: localhttps expose <name> --to http://127.0.0.1:8081")
	}
	name := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *upstream == "" {
		return errors.New("usage: localhttps expose <name> --to http://127.0.0.1:8081")
	}
	b, _ := json.Marshal(map[string]string{"name": name, "upstream": *upstream})
	resp, err := controlRequest(http.MethodPost, "/v1/routes", strings.NewReader(string(b)))
	if err != nil {
		return fmt.Errorf("could not reach LocalHTTPS; start it with 'localhttps serve': %w", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		return errors.New(strings.TrimSpace(string(out)))
	}
	var route Route
	_ = json.Unmarshal(out, &route)
	fmt.Printf("https://%s.localhost -> %s\n", route.Name, route.Upstream)
	return nil
}

func cliList() error {
	resp, err := controlRequest(http.MethodGet, "/v1/routes", nil)
	if err != nil {
		return fmt.Errorf("could not reach LocalHTTPS; start it with 'localhttps serve': %w", err)
	}
	defer resp.Body.Close()
	var routes []Route
	if err := json.NewDecoder(resp.Body).Decode(&routes); err != nil {
		return err
	}
	if len(routes) == 0 {
		fmt.Println("No routes.")
		return nil
	}
	for _, r := range routes {
		fmt.Printf("https://%-30s %s\n", r.Name+".localhost", r.Upstream)
	}
	return nil
}

func cliRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: localhttps remove <name>")
	}
	resp, err := controlRequest(http.MethodDelete, "/v1/routes/"+url.PathEscape(args[0]), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(b)))
	}
	fmt.Println("Removed", args[0])
	return nil
}

func printGuide() error {
	dir, err := dataDirectory()
	if err != nil {
		return err
	}
	fmt.Printf("Root certificate: %s\n\n", filepath.Join(dir, "pki", "root-ca.crt"))
	fmt.Println("Trust this certificate only on your own development machine.")
	fmt.Println("Windows: open the certificate, choose Install Certificate > Current User > Trusted Root Certification Authorities.")
	fmt.Println("macOS: import it into the login keychain in Keychain Access, then mark it Always Trust.")
	fmt.Println("Debian/Ubuntu: sudo install -Dm644 <certificate> /usr/local/share/ca-certificates/localhttps-root-ca.crt && sudo update-ca-certificates")
	fmt.Println("Fedora/RHEL: sudo install -Dm644 <certificate> /etc/pki/ca-trust/source/anchors/localhttps-root-ca.crt && sudo update-ca-trust")
	fmt.Println("Firefox may require a separate import: Settings > Privacy & Security > Certificates > View Certificates > Authorities.")
	return nil
}

func printUsage() {
	fmt.Print(`LocalHTTPS - local HTTPS routes for localhost services

Usage:
  localhttps serve [--port 443] [--mode cli|ui] [--control-port 49543]
  localhttps expose <name> --to http://127.0.0.1:8081
  localhttps list
  localhttps remove <name>
  localhttps trust-guide

The dashboard is available at https://localhttps.localhost in ui or both mode.
`)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "expose":
		err = cliExpose(os.Args[2:])
	case "list":
		err = cliList()
	case "remove":
		err = cliRemove(os.Args[2:])
	case "trust-guide":
		err = printGuide()
	case "help", "--help", "-h":
		printUsage()
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

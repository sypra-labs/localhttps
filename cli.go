package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func dataDirectory() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	namespace, err := namespaceName()
	if err != nil {
		return "", err
	}
	return dataDirectoryFor(dir, namespace), nil
}

func controlRequest(method, path string, body io.Reader) (*http.Response, error) {
	dataDir, err := dataDirectory()
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(os.Getenv("LOCALHTTPS_DELEGATION_TOKEN"))
	delegated := token != ""
	if !delegated {
		token, err = ensureToken(dataDir)
		if err != nil {
			return nil, err
		}
	}
	port := controlPortForData(dataDir)
	explicitTCPPort := false
	if configuredPort := strings.TrimSpace(os.Getenv("LOCALHTTPS_CONTROL_PORT")); configuredPort != "" {
		parsed, err := strconv.Atoi(configuredPort)
		if err != nil || parsed < 1 || parsed > 65535 {
			return nil, errors.New("LOCALHTTPS_CONTROL_PORT must be a valid port")
		}
		port = parsed
		explicitTCPPort = true
	}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
	client := &http.Client{Timeout: 5 * time.Second}
	if !delegated && !explicitTCPPort {
		if unixClient, ok := unixControlClient(dataDir); ok {
			client = unixClient
			endpoint = "http://localhttps" + path
		}
	}
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return client.Do(req)
}

func cliExpose(args []string) error {
	fs := flag.NewFlagSet("expose", flag.ContinueOnError)
	upstream := fs.String("to", "", "local upstream URL")
	cleanURL := fs.Bool("clean-url", false, "send the upstream its own Host header instead of <name>.localhost")
	if len(args) == 0 {
		return errors.New("usage: localhttps expose <name> --to http://127.0.0.1:8081 [--clean-url]")
	}
	name := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *upstream == "" {
		return errors.New("usage: localhttps expose <name> --to http://127.0.0.1:8081 [--clean-url]")
	}
	b, _ := json.Marshal(struct {
		Name     string `json:"name"`
		Upstream string `json:"upstream"`
		CleanURL bool   `json:"cleanURL"`
	}{Name: name, Upstream: *upstream, CleanURL: *cleanURL})
	resp, err := controlRequest(http.MethodPost, "/v1/routes", strings.NewReader(string(b)))
	if err != nil {
		return fmt.Errorf("could not reach LocalHTTPS; start it with 'localhttps start': %w", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		return errors.New(strings.TrimSpace(string(out)))
	}
	var route Route
	_ = json.Unmarshal(out, &route)
	hostMode := "preserving public Host"
	if route.CleanURL {
		hostMode = "rewriting Host to upstream"
	}
	fmt.Printf("https://%s.localhost -> %s (%s)\n", route.Name, route.Upstream, hostMode)
	return nil
}

func cliList() error {
	resp, err := controlRequest(http.MethodGet, "/v1/routes", nil)
	if err != nil {
		return fmt.Errorf("could not reach LocalHTTPS; start it with 'localhttps start': %w", err)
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
		hostMode := "public Host"
		if r.CleanURL {
			hostMode = "upstream Host"
		}
		fmt.Printf("https://%-30s %s (%s)\n", r.Name+".localhost", r.Upstream, hostMode)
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

func cliAnnounce(args []string) error {
	fs := flag.NewFlagSet("announce", flag.ContinueOnError)
	upstream := fs.String("to", "", "loopback TCP upstream URL")
	lease := fs.Duration("lease", defaultServiceLease, "service lease duration (1s to 5m)")
	keepalive := fs.Bool("keepalive", false, "renew the lease until interrupted")
	if len(args) == 0 {
		return errors.New("usage: localhttps announce <name> --to http://127.0.0.1:3000 [--lease 30s] [--keepalive]")
	}
	name := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *upstream == "" {
		return errors.New("usage: localhttps announce <name> --to http://127.0.0.1:3000 [--lease 30s] [--keepalive]")
	}
	announce := func() error {
		return announceService(name, *upstream, *lease)
	}
	if err := announce(); err != nil {
		return err
	}
	fmt.Printf("https://%s.localhost announced for %s\n", name, lease.String())
	if !*keepalive {
		return nil
	}
	interval := *lease / 2
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		if err := announce(); err != nil {
			return err
		}
	}
	return nil
}

func cliDelegate(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: localhttps delegate <create|list|revoke> [name]")
	}
	switch args[0] {
	case "create":
		if len(args) != 2 {
			return errors.New("usage: localhttps delegate create <name>")
		}
		body, _ := json.Marshal(map[string]string{"name": args[1]})
		resp, err := controlRequest(http.MethodPost, "/v1/delegates", strings.NewReader(string(body)))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			message, _ := io.ReadAll(resp.Body)
			return errors.New(strings.TrimSpace(string(message)))
		}
		var result struct {
			Name  string `json:"name"`
			Token string `json:"token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return err
		}
		fmt.Printf("Delegate %s created. Share this token once: %s\n", result.Name, result.Token)
		return nil
	case "list":
		if len(args) != 1 {
			return errors.New("usage: localhttps delegate list")
		}
		resp, err := controlRequest(http.MethodGet, "/v1/delegates", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			message, _ := io.ReadAll(resp.Body)
			return errors.New(strings.TrimSpace(string(message)))
		}
		var entries []delegate
		if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
			return err
		}
		for _, entry := range entries {
			fmt.Printf("%s\t%s\n", entry.Name, entry.CreatedAt.Format(time.RFC3339))
		}
		return nil
	case "revoke":
		if len(args) != 2 {
			return errors.New("usage: localhttps delegate revoke <name>")
		}
		resp, err := controlRequest(http.MethodDelete, "/v1/delegates/"+url.PathEscape(args[1]), nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			message, _ := io.ReadAll(resp.Body)
			return errors.New(strings.TrimSpace(string(message)))
		}
		return nil
	default:
		return errors.New("usage: localhttps delegate <create|list|revoke> [name]")
	}
}

func announceService(name, upstream string, lease time.Duration) error {
	body, err := json.Marshal(map[string]any{"name": name, "upstream": upstream, "leaseSeconds": int(lease.Seconds())})
	if err != nil {
		return err
	}
	resp, err := controlRequest(http.MethodPost, "/v1/services", strings.NewReader(string(body)))
	if err != nil {
		return fmt.Errorf("could not reach LocalHTTPS; start it with 'localhttps start': %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		message, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(message)))
	}
	return nil
}

func cliSocketDir(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: localhttps socket-dir")
	}
	if runtime.GOOS == "windows" {
		return errors.New("automatic Unix-socket discovery is unavailable on Windows; use a manual loopback TCP route")
	}
	dataDir, err := dataDirectory()
	if err != nil {
		return err
	}
	directory := socketDirectory(dataDir)
	if err := ensureSocketDirectory(directory); err != nil {
		return err
	}
	fmt.Println(directory)
	return nil
}

func cliRouterSocket(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: localhttps router-socket")
	}
	if runtime.GOOS == "windows" {
		return errors.New("personal router sockets are unavailable on Windows")
	}
	dataDir, err := dataDirectory()
	if err != nil {
		return err
	}
	fmt.Println(routerSocketPath(dataDir))
	return nil
}

func cliSystemRegister(args []string) error {
	fs := flag.NewFlagSet("system-register", flag.ContinueOnError)
	socketPath := fs.String("socket", "", "absolute Unix-domain socket path")
	if len(args) == 0 {
		return errors.New("usage: localhttps system-register <name> --socket /absolute/path.sock")
	}
	name := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *socketPath == "" {
		return errors.New("usage: localhttps system-register <name> --socket /absolute/path.sock")
	}
	client, ok := systemControlClient()
	if !ok {
		return errors.New("system control socket is unavailable; start a Linux system-mode daemon")
	}
	body, _ := json.Marshal(map[string]string{"name": name, "socketPath": *socketPath})
	req, err := http.NewRequest(http.MethodPost, "http://localhttps/v1/system/services", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		message, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(message)))
	}
	var result struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return err
	}
	fmt.Println("Registered https://" + result.Host)
	return nil
}

func cliSystemDelegate(args []string) error {
	fs := flag.NewFlagSet("system-delegate", flag.ContinueOnError)
	socketPath := fs.String("socket", "", "absolute Unix-domain socket path")
	personal := fs.Bool("personal", false, "delegate to this user's running LocalHTTPS router socket")
	remove := fs.Bool("remove", false, "revoke this user's delegated hostname namespace")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*remove && (*socketPath != "" || *personal)) || (!*remove && (*socketPath == "") == (*personal)) {
		return errors.New("usage: localhttps system-delegate --socket /absolute/path.sock | --personal | --remove")
	}
	if *personal {
		if runtime.GOOS == "windows" {
			return errors.New("personal router sockets are unavailable on Windows")
		}
		dataDir, err := dataDirectory()
		if err != nil {
			return err
		}
		*socketPath = routerSocketPath(dataDir)
	}
	client, ok := systemControlClient()
	if !ok {
		return errors.New("system control socket is unavailable; start a Linux system-mode daemon")
	}
	method := http.MethodPost
	var body io.Reader
	if *remove {
		method = http.MethodDelete
	} else {
		payload, _ := json.Marshal(map[string]string{"socketPath": *socketPath})
		body = strings.NewReader(string(payload))
	}
	req, err := http.NewRequest(method, "http://localhttps/v1/system/namespace", body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if *remove && resp.StatusCode == http.StatusNoContent {
		fmt.Println("System hostname namespace revoked.")
		return nil
	}
	if !*remove && resp.StatusCode == http.StatusCreated {
		var result struct {
			Pattern string `json:"pattern"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return err
		}
		fmt.Println("Delegated https://" + result.Pattern)
		return nil
	}
	message, _ := io.ReadAll(resp.Body)
	return errors.New(strings.TrimSpace(string(message)))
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

func cliTrust(args []string) error {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	system := fs.Bool("system", false, "trust the root certificate published by a Linux system-mode daemon")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: localhttps trust [--system]")
	}
	if *system {
		if err := trustSystemRoot(); err != nil {
			return err
		}
		fmt.Println("The system-mode LocalHTTPS root certificate is trusted by the operating system. Restart open browsers, then reload your .localhost URL.")
		return nil
	}
	if err := trustRoot(); err != nil {
		return err
	}
	fmt.Println("LocalHTTPS root certificate is trusted by the operating system. Restart open browsers, then reload your .localhost URL.")
	fmt.Println("Firefox may still need its own certificate import; run 'localhttps trust-guide' for details.")
	return nil
}

func cliCertificate(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: localhttps cert <init|install|diagnose|status|renew-issuer|rotate-root|remove> [options]")
	}
	action := args[0]
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	system := fs.Bool("system", false, "inspect the Linux system-mode CA")
	confirm := fs.Bool("confirm", false, "confirm an explicit root CA replacement")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: localhttps cert <init|install|diagnose|status|renew-issuer|rotate-root|remove> [options]")
	}
	dataDir, err := dataDirectory()
	if *system {
		dataDir, err = systemDataDirectory()
	}
	if err != nil {
		return err
	}
	switch action {
	case "diagnose", "status":
		diagnostics, err := diagnoseCA(dataDir)
		if err != nil {
			return err
		}
		fmt.Println(formatCADiagnostics(diagnostics))
		return certificateDiagnosticsError(diagnostics)
	case "init":
		if err := requireCADaemonStopped(dataDir); err != nil {
			return err
		}
		if _, err := initializeCA(dataDir); err != nil {
			return err
		}
		if *system {
			if err := publishSystemRootCertificate(dataDir); err != nil {
				return err
			}
		}
		fmt.Println("CA initialized. Start the daemon, then install trust with 'localhttps cert install'.")
		return nil
	case "install":
		if *system {
			if err := trustSystemRoot(); err != nil {
				return err
			}
		} else {
			certificate := filepath.Join(rootCADirectory(dataDir), "root-ca.crt")
			if _, err := os.Stat(certificate); err != nil {
				return fmt.Errorf("LocalHTTPS root certificate is unavailable; run 'localhttps cert init' first: %w", err)
			}
			if err := trustCertificate(certificate); err != nil {
				return err
			}
		}
		fmt.Println("LocalHTTPS root certificate is trusted by the operating system. Restart open browsers.")
		return nil
	case "renew-issuer":
		if err := requireCADaemonStopped(dataDir); err != nil {
			return err
		}
		ca, err := loadOrCreateCA(dataDir)
		if err != nil {
			return err
		}
		if err := ca.renewIssuer(); err != nil {
			return err
		}
		if *system {
			if err := publishSystemRootCertificate(dataDir); err != nil {
				return err
			}
		}
		fmt.Println("Namespace issuer renewed. Start the daemon; existing host certificates will be replaced when used.")
		return nil
	case "rotate-root":
		if !*confirm {
			return errors.New("root rotation replaces the trust anchor; rerun with --confirm, then trust the new root")
		}
		if err := requireCADaemonStopped(dataDir); err != nil {
			return err
		}
		if _, err := rotateRootCA(dataDir); err != nil {
			return err
		}
		if *system {
			if err := publishSystemRootCertificate(dataDir); err != nil {
				return err
			}
		}
		if *system {
			fmt.Println("Root CA rotated. Start the system daemon, then run 'localhttps trust --system' before using HTTPS routes.")
		} else {
			fmt.Println("Root CA rotated. Start the daemon, then run 'localhttps trust' before using HTTPS routes.")
		}
		return nil
	case "remove":
		if !*confirm {
			return errors.New("CA removal deletes LocalHTTPS root and derived certificates; rerun with --confirm")
		}
		if err := requireCADaemonStopped(dataDir); err != nil {
			return err
		}
		if err := removeCA(dataDir); err != nil {
			return err
		}
		if *system {
			if certificate, ok := systemRootCertificatePath(); ok {
				if err := os.Remove(certificate); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
		fmt.Println("LocalHTTPS CA files removed. Remove the old certificate from browser or OS trust stores manually if desired.")
		return nil
	default:
		return errors.New("usage: localhttps cert <init|install|diagnose|status|renew-issuer|rotate-root|remove> [options]")
	}
}

func printUsage() {
	fmt.Print(`LocalHTTPS - local HTTPS routes for localhost services

Usage:
  localhttps start [daemon options]
  localhttps daemon [--port 443] [--http-port 80] [--mode personal|system|cli|ui] [--control-port 49543]
  localhttps serve [daemon options]  (compatible alias for daemon)
  localhttps stop
  localhttps status
  localhttps expose <name> --to http://127.0.0.1:8081 [--clean-url]
  localhttps announce <name> --to http://127.0.0.1:3000 [--lease 30s] [--keepalive]
  localhttps delegate <create|list|revoke> [name]
  localhttps list
  localhttps remove <name>
  localhttps socket-dir
  localhttps router-socket
  localhttps system-register <name> --socket /absolute/path.sock
  localhttps system-delegate --socket /absolute/path.sock | --personal | --remove
  localhttps trust [--system]
  localhttps cert <init|install|diagnose|status|renew-issuer|rotate-root|remove> [--system] [--confirm]
  localhttps trust-guide

The dashboard is available at https://localhttps.localhost in ui or personal mode.
`)
}

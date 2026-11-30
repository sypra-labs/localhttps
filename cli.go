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
	"strings"
	"time"
)

func dataDirectory() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "localhttps"), nil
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

func cliTrust() error {
	if err := trustRoot(); err != nil {
		return err
	}
	fmt.Println("LocalHTTPS root certificate is trusted by the operating system. Restart open browsers, then reload your .localhost URL.")
	fmt.Println("Firefox may still need its own certificate import; run 'localhttps trust-guide' for details.")
	return nil
}

func printUsage() {
	fmt.Print(`LocalHTTPS - local HTTPS routes for localhost services

Usage:
  localhttps serve [--port 443] [--http-port 80] [--mode cli|ui] [--control-port 49543]
  localhttps expose <name> --to http://127.0.0.1:8081
  localhttps list
  localhttps remove <name>
  localhttps trust
  localhttps trust-guide

The dashboard is available at https://localhttps.localhost in ui or both mode.
`)
}

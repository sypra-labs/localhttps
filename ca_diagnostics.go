package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type certificateDiagnostic struct {
	Role      string
	Path      string
	Subject   string
	NotAfter  time.Time
	ExpiresIn time.Duration
	Issues    []string
}

func (d certificateDiagnostic) healthy() bool { return len(d.Issues) == 0 && d.ExpiresIn > 0 }

type caDiagnostics struct {
	Root   certificateDiagnostic
	Issuer certificateDiagnostic
	Leaves []certificateDiagnostic
}

func (d caDiagnostics) healthy() bool {
	if !d.Root.healthy() || !d.Issuer.healthy() {
		return false
	}
	for _, leaf := range d.Leaves {
		if !leaf.healthy() {
			return false
		}
	}
	return true
}

// diagnoseCA reads the on-disk PKI without creating or rotating anything, so
// it remains useful when a CA is damaged or expired.
func diagnoseCA(dataDir string) (caDiagnostics, error) {
	rootPath := filepath.Join(rootCADirectory(dataDir), "root-ca.crt")
	rootKeyPath := filepath.Join(rootCADirectory(dataDir), "root-ca.key")
	issuerPath := filepath.Join(dataDir, "pki", "issuer-ca.crt")
	issuerKeyPath := filepath.Join(dataDir, "pki", "issuer-ca.key")
	root, rootCert := inspectCertificate("root", rootPath)
	issuer, issuerCert := inspectCertificate("issuer", issuerPath)
	inspectCertificateKey(&root, rootCert, rootKeyPath)
	inspectCertificateKey(&issuer, issuerCert, issuerKeyPath)
	if rootCert != nil && (!rootCert.IsCA || rootCert.KeyUsage&x509.KeyUsageCertSign == 0) {
		root.Issues = append(root.Issues, "not a signing root CA")
	}
	if rootCert != nil && rootCert.CheckSignatureFrom(rootCert) != nil {
		root.Issues = append(root.Issues, "self-signature is invalid")
	}
	if rootCert != nil && issuerCert != nil && issuerCert.CheckSignatureFrom(rootCert) != nil {
		issuer.Issues = append(issuer.Issues, "not signed by the configured root")
	}
	if issuerCert != nil && (!issuerCert.IsCA || !issuerCert.MaxPathLenZero || issuerCert.MaxPathLen != 0) {
		issuer.Issues = append(issuer.Issues, "not a path-length-zero issuer CA")
	}
	if issuerCert != nil && (!issuerCert.PermittedDNSDomainsCritical || len(issuerCert.PermittedDNSDomains) != 1 || issuerCert.PermittedDNSDomains[0] != ".localhost") {
		issuer.Issues = append(issuer.Issues, "not constrained to .localhost")
	}

	paths, err := filepath.Glob(filepath.Join(dataDir, "pki", "*.crt"))
	if err != nil {
		return caDiagnostics{}, err
	}
	leaves := make([]certificateDiagnostic, 0)
	for _, path := range paths {
		if path == issuerPath || path == rootPath {
			continue
		}
		leaf, cert := inspectCertificate("leaf", path)
		if cert != nil && issuerCert != nil {
			if err := cert.CheckSignatureFrom(issuerCert); err != nil {
				leaf.Issues = append(leaf.Issues, "not signed by the current issuer")
			}
			if cert.IsCA || len(cert.DNSNames) != 1 {
				leaf.Issues = append(leaf.Issues, "not a single-host server leaf")
			}
		}
		leaves = append(leaves, leaf)
	}
	sort.Slice(leaves, func(i, j int) bool { return leaves[i].Path < leaves[j].Path })
	return caDiagnostics{Root: root, Issuer: issuer, Leaves: leaves}, nil
}

func inspectCertificate(role, path string) (certificateDiagnostic, *x509.Certificate) {
	diagnostic := certificateDiagnostic{Role: role, Path: path}
	content, err := os.ReadFile(path)
	if err != nil {
		diagnostic.Issues = append(diagnostic.Issues, err.Error())
		return diagnostic, nil
	}
	block, _ := pem.Decode(content)
	if block == nil || block.Type != "CERTIFICATE" {
		diagnostic.Issues = append(diagnostic.Issues, "invalid certificate PEM")
		return diagnostic, nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		diagnostic.Issues = append(diagnostic.Issues, err.Error())
		return diagnostic, nil
	}
	diagnostic.Subject = cert.Subject.String()
	diagnostic.NotAfter = cert.NotAfter.UTC()
	diagnostic.ExpiresIn = time.Until(cert.NotAfter)
	if diagnostic.ExpiresIn <= 0 {
		diagnostic.Issues = append(diagnostic.Issues, "expired")
	}
	return diagnostic, cert
}

func inspectCertificateKey(diagnostic *certificateDiagnostic, cert *x509.Certificate, keyPath string) {
	info, err := os.Stat(keyPath)
	if err != nil {
		diagnostic.Issues = append(diagnostic.Issues, "private key: "+err.Error())
		return
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		diagnostic.Issues = append(diagnostic.Issues, "private key is accessible by group or other users")
	}
	content, err := os.ReadFile(keyPath)
	if err != nil {
		diagnostic.Issues = append(diagnostic.Issues, "private key: "+err.Error())
		return
	}
	block, _ := pem.Decode(content)
	if block == nil {
		diagnostic.Issues = append(diagnostic.Issues, "invalid private-key PEM")
		return
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		diagnostic.Issues = append(diagnostic.Issues, "private key: "+err.Error())
		return
	}
	key, ok := keyAny.(*ecdsa.PrivateKey)
	if !ok || cert == nil || !publicKeysMatch(cert.PublicKey, &key.PublicKey) {
		diagnostic.Issues = append(diagnostic.Issues, "private key does not match certificate")
	}
}

func formatCADiagnostics(diagnostics caDiagnostics) string {
	var lines []string
	appendDiagnostic := func(d certificateDiagnostic) {
		expires := "unavailable"
		if !d.NotAfter.IsZero() {
			expires = fmt.Sprintf("%s (%s)", d.NotAfter.Format(time.RFC3339), d.ExpiresIn.Round(time.Hour))
		}
		lines = append(lines, fmt.Sprintf("%s: %s; expires %s", d.Role, d.Path, expires))
		if d.Subject != "" {
			lines = append(lines, "  subject: "+d.Subject)
		}
		for _, issue := range d.Issues {
			lines = append(lines, "  issue: "+issue)
		}
	}
	appendDiagnostic(diagnostics.Root)
	appendDiagnostic(diagnostics.Issuer)
	for _, leaf := range diagnostics.Leaves {
		appendDiagnostic(leaf)
	}
	return strings.Join(lines, "\n")
}

func certificateDiagnosticsError(diagnostics caDiagnostics) error {
	if diagnostics.healthy() {
		return nil
	}
	return errors.New("LocalHTTPS certificate diagnostics found issues")
}

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CA struct {
	cert       *x509.Certificate
	key        *ecdsa.PrivateKey
	issuerCert *x509.Certificate
	issuerKey  *ecdsa.PrivateKey
	dir        string
	mu         sync.Mutex
}

const issuerRenewalWindow = 30 * 24 * time.Hour
const leafRenewalWindow = 24 * time.Hour

func pemEncode(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

func loadOrCreateCA(dataDir string) (*CA, error) {
	issuerDir := filepath.Join(dataDir, "pki")
	if err := ensurePrivateDirectory(issuerDir); err != nil {
		return nil, err
	}
	rootDir := rootCADirectory(dataDir)
	if err := ensurePrivateDirectory(rootDir); err != nil {
		return nil, err
	}
	certPath, keyPath := filepath.Join(rootDir, "root-ca.crt"), filepath.Join(rootDir, "root-ca.key")
	certPEM, certErr := readOwnedFile(certPath, false)
	keyPEM, keyErr := readOwnedFile(keyPath, true)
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
		if err := validateRootCA(cert, key); err != nil {
			return nil, err
		}
		ca := &CA{cert: cert, key: key, dir: issuerDir}
		if err := ca.loadOrCreateIssuer(); err != nil {
			return nil, err
		}
		return ca, nil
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
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: productName + " Local Root CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{".localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if err := writeOwnedFile(certPath, pemEncode("CERTIFICATE", der), 0644, false); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeOwnedFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600, true); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca := &CA{cert: cert, key: key, dir: issuerDir}
	if err := ca.loadOrCreateIssuer(); err != nil {
		return nil, err
	}
	return ca, nil
}

func rootCADirectory(dataDir string) string {
	parent := filepath.Dir(dataDir)
	if filepath.Base(parent) == "namespaces" {
		return filepath.Join(filepath.Dir(parent), "pki")
	}
	return filepath.Join(dataDir, "pki")
}

func (ca *CA) loadOrCreateIssuer() error {
	certPath := filepath.Join(ca.dir, "issuer-ca.crt")
	keyPath := filepath.Join(ca.dir, "issuer-ca.key")
	certPEM, certErr := readOwnedFile(certPath, false)
	keyPEM, keyErr := readOwnedFile(keyPath, true)
	if certErr == nil && keyErr == nil {
		certBlock, _ := pem.Decode(certPEM)
		keyBlock, _ := pem.Decode(keyPEM)
		if certBlock == nil || keyBlock == nil {
			return errors.New("invalid namespace issuer certificate or key")
		}
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return err
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			return err
		}
		key, ok := keyAny.(*ecdsa.PrivateKey)
		if !ok {
			return errors.New("namespace issuer key is not ECDSA")
		}
		if err := validateIssuerCA(cert, key, ca.cert); err != nil {
			return err
		}
		if time.Until(cert.NotAfter) > issuerRenewalWindow {
			ca.issuerCert, ca.issuerKey = cert, key
			return nil
		}
		return ca.renewIssuer()
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return errors.New("namespace issuer certificate and key must both exist or both be absent")
	}
	return ca.renewIssuer()
}

// renewIssuer creates a fresh constrained intermediate under the existing
// root. Existing leaf certificates are lazily replaced on their next use.
func (ca *CA) renewIssuer() error {
	certPath := filepath.Join(ca.dir, "issuer-ca.crt")
	keyPath := filepath.Join(ca.dir, "issuer-ca.key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	expiresAt := now.AddDate(2, 0, 0)
	rootLimit := ca.cert.NotAfter.Add(-24 * time.Hour)
	if expiresAt.After(rootLimit) {
		expiresAt = rootLimit
	}
	if !expiresAt.After(now.Add(leafRenewalWindow)) {
		return errors.New("LocalHTTPS root CA expires too soon to renew its namespace issuer; replace and trust a new root explicitly")
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: productName + " Namespace CA"}, NotBefore: now.Add(-time.Hour), NotAfter: expiresAt, IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{".localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return err
	}
	if err := writeOwnedFile(certPath, pemEncode("CERTIFICATE", der), 0644, false); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeOwnedFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600, true); err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	ca.issuerCert, ca.issuerKey = cert, key
	return nil
}

func safeCertificateName(host string) string { return strings.ReplaceAll(host, ".", "_") }
func (ca *CA) certificateFor(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host != dashboardHost && (!strings.HasSuffix(host, ".localhost") || !validHostnamePrefix(strings.TrimSuffix(host, ".localhost"))) {
		return nil, errors.New("unrecognized local hostname")
	}
	certPath, keyPath := filepath.Join(ca.dir, safeCertificateName(host)+".crt"), filepath.Join(ca.dir, safeCertificateName(host)+".key")
	if err := verifyOwnedFile(certPath, false); err == nil {
		if err := verifyOwnedFile(keyPath, true); err != nil {
			return nil, err
		}
		if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && len(cert.Certificate) > 0 {
			if parsed, parseErr := x509.ParseCertificate(cert.Certificate[0]); parseErr == nil && parsed.CheckSignatureFrom(ca.issuerCert) == nil && parsed.VerifyHostname(host) == nil && time.Until(parsed.NotAfter) > leafRenewalWindow {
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
	expiresAt := now.AddDate(0, 0, 30)
	issuerLimit := ca.issuerCert.NotAfter.Add(-time.Hour)
	if expiresAt.After(issuerLimit) {
		expiresAt = issuerLimit
	}
	if !expiresAt.After(now.Add(time.Hour)) {
		return nil, errors.New("namespace issuer expires too soon to mint a leaf certificate")
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: expiresAt, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.issuerCert, &leafKey.PublicKey, ca.issuerKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	chain := append(pemEncode("CERTIFICATE", der), pemEncode("CERTIFICATE", ca.issuerCert.Raw)...)
	chain = append(chain, pemEncode("CERTIFICATE", ca.cert.Raw)...)
	if err := writeOwnedFile(certPath, chain, 0644, false); err != nil {
		return nil, err
	}
	if err := writeOwnedFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600, true); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	return &cert, err
}

func validateRootCA(cert *x509.Certificate, key *ecdsa.PrivateKey) error {
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("LocalHTTPS root certificate is not a signing CA")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return errors.New("LocalHTTPS root certificate self-signature is invalid")
	}
	if !publicKeysMatch(cert.PublicKey, &key.PublicKey) {
		return errors.New("LocalHTTPS root certificate does not match its private key")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) {
		return errors.New("LocalHTTPS root certificate is not valid yet")
	}
	if !now.Before(cert.NotAfter) {
		return errors.New("LocalHTTPS root certificate has expired; create and explicitly trust a replacement root")
	}
	return nil
}

func validateIssuerCA(cert *x509.Certificate, key *ecdsa.PrivateKey, root *x509.Certificate) error {
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return errors.New("namespace issuer is not a constrained signing CA")
	}
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != ".localhost" {
		return errors.New("namespace issuer is not constrained to .localhost")
	}
	if err := cert.CheckSignatureFrom(root); err != nil {
		return errors.New("namespace issuer is not signed by the LocalHTTPS root CA")
	}
	if !publicKeysMatch(cert.PublicKey, &key.PublicKey) {
		return errors.New("namespace issuer certificate does not match its private key")
	}
	if time.Now().Before(cert.NotBefore) {
		return errors.New("namespace issuer certificate is not valid yet")
	}
	return nil
}

func publicKeysMatch(first, second any) bool {
	firstDER, firstErr := x509.MarshalPKIXPublicKey(first)
	secondDER, secondErr := x509.MarshalPKIXPublicKey(second)
	return firstErr == nil && secondErr == nil && string(firstDER) == string(secondDER)
}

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

func pemEncode(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

func loadOrCreateCA(dataDir string) (*CA, error) {
	issuerDir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(issuerDir, 0700); err != nil {
		return nil, err
	}
	rootDir := rootCADirectory(dataDir)
	if err := os.MkdirAll(rootDir, 0700); err != nil {
		return nil, err
	}
	certPath, keyPath := filepath.Join(rootDir, "root-ca.crt"), filepath.Join(rootDir, "root-ca.key")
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
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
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
		if err := cert.CheckSignatureFrom(ca.cert); err != nil {
			return errors.New("namespace issuer is not signed by the LocalHTTPS root CA")
		}
		ca.issuerCert, ca.issuerKey = cert, key
		return nil
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return errors.New("namespace issuer certificate and key must both exist or both be absent")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: productName + " Namespace CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{".localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pemEncode("CERTIFICATE", der), 0644); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600); err != nil {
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
	if host != dashboardHost && (!strings.HasSuffix(host, ".localhost") || !validName(strings.TrimSuffix(host, ".localhost"))) {
		return nil, errors.New("unrecognized local hostname")
	}
	certPath, keyPath := filepath.Join(ca.dir, safeCertificateName(host)+".crt"), filepath.Join(ca.dir, safeCertificateName(host)+".key")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && len(cert.Certificate) > 0 {
		if parsed, parseErr := x509.ParseCertificate(cert.Certificate[0]); parseErr == nil && parsed.CheckSignatureFrom(ca.issuerCert) == nil && time.Until(parsed.NotAfter) > 24*time.Hour {
			return &cert, nil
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
	if err := os.WriteFile(certPath, chain, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pemEncode("PRIVATE KEY", keyDER), 0600); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	return &cert, err
}

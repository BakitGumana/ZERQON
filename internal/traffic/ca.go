package traffic

// Per-install certificate authority. The proxy mints a short-lived leaf for
// every host it intercepts so captured TLS is readable. The CA key never
// leaves the data directory and is written 0600 (plan: data/keys, 0600).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CA is the intercepting authority for one installation.
type CA struct {
	cert tls.Certificate
	x509 *x509.Certificate

	mu    sync.Mutex
	cache map[string]tls.Certificate
}

// LoadOrGenerate loads ca.crt/ca.key from dir, creating them (ECDSA P-256,
// ten years) on first run. The key file is created 0600; the cert 0644.
func LoadOrGenerate(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("traffic: ca mkdir: %w", err)
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
		if err := writeCA(certPath, keyPath); err != nil {
			return nil, err
		}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("traffic: load ca: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("traffic: parse ca: %w", err)
	}
	return &CA{cert: cert, x509: leaf, cache: map[string]tls.Certificate{}}, nil
}

func writeCA(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("traffic: ca keygen: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("traffic: ca serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ZERQON Intercepting CA", Organization: []string{"zerqon"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("traffic: ca create: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("traffic: ca key marshal: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// 0600 on the key: it signs every leaf the proxy mints.
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("traffic: ca key write: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("traffic: ca cert write: %w", err)
	}
	return nil
}

// CertPool returns the CA as a client-side RootCAs bundle, so operators can
// point tools at the proxy with trust established.
func (c *CA) CertPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	pool.AddCert(c.x509)
	return pool, nil
}

// LeafForHost mints (and caches) a leaf certificate for host. Hosts may be
// "example.com" or "example.com:8443"; the port is stripped for the cert.
func (c *CA) LeafForHost(host string) (tls.Certificate, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	c.mu.Lock()
	if leaf, ok := c.cache[host]; ok {
		c.mu.Unlock()
		return leaf, nil
	}
	c.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("traffic: leaf keygen: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("traffic: leaf serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"zerqon"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.x509, &key.PublicKey, c.cert.PrivateKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("traffic: leaf create: %w", err)
	}
	leaf := tls.Certificate{
		Certificate: [][]byte{der, c.cert.Certificate[0]},
		PrivateKey:  key,
	}
	c.mu.Lock()
	c.cache[host] = leaf
	c.mu.Unlock()
	return leaf, nil
}

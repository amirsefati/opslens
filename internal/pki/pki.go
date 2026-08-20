package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

type Authority struct {
	Certificate *x509.Certificate
	Key         *ecdsa.PrivateKey
	CertPEM     []byte
}

func Ensure(dataDir string) (*Authority, string, string, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, "", "", err
	}
	caCert := filepath.Join(dataDir, "ca.crt")
	caKey := filepath.Join(dataDir, "ca.key")
	serverCert := filepath.Join(dataDir, "server.crt")
	serverKey := filepath.Join(dataDir, "server.key")
	if _, err := os.Stat(caCert); errors.Is(err, os.ErrNotExist) {
		if err := createCA(caCert, caKey); err != nil {
			return nil, "", "", err
		}
	}
	a, err := Load(caCert, caKey)
	if err != nil {
		return nil, "", "", err
	}
	if _, err := os.Stat(serverCert); errors.Is(err, os.ErrNotExist) {
		if err := createServer(a, serverCert, serverKey); err != nil {
			return nil, "", "", err
		}
	}
	return a, serverCert, serverKey, nil
}

func Load(certPath, keyPath string) (*Authority, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cblock, _ := pem.Decode(cb)
	kblock, _ := pem.Decode(kb)
	if cblock == nil || kblock == nil {
		return nil, errors.New("invalid CA PEM")
	}
	cert, err := x509.ParseCertificate(cblock.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kblock.Bytes)
	if err != nil {
		return nil, err
	}
	return &Authority{Certificate: cert, Key: key, CertPEM: cb}, nil
}
func createCA(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "OpsLens Internal CA", Organization: []string{"OpsLens"}}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	return writePair(certPath, keyPath, der, key)
}
func createServer(a *Authority, certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	dnsNames := []string{"localhost", "opslens-server"}
	if host, hostErr := os.Hostname(); hostErr == nil && host != "" {
		dnsNames = append(dnsNames, host)
	}
	ipAddresses := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if addresses, addrErr := net.InterfaceAddrs(); addrErr == nil {
		for _, address := range addresses {
			if ip, _, parseErr := net.ParseCIDR(address.String()); parseErr == nil {
				ipAddresses = append(ipAddresses, ip)
			}
		}
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "opslens-server"}, DNSNames: dnsNames, IPAddresses: ipAddresses, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Certificate, &key.PublicKey, a.Key)
	if err != nil {
		return err
	}
	return writePair(certPath, keyPath, der, key)
}
func (a *Authority) SignAgentCSR(csrPEM []byte, hostID string) ([]byte, string, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", err
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	sn := serial()
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: hostID, Organization: []string{"OpsLens Agents"}}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Certificate, csr.PublicKey, a.Key)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), sn.Text(16), nil
}
func writePair(certPath, keyPath string, der []byte, key *ecdsa.PrivateKey) error {
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600)
}
func serial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}

package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/opslens/opslens/internal/securechain"
)

type identity struct {
	HostID         string `json:"host_id"`
	CertificatePEM string `json:"certificate_pem"`
	CAPEM          string `json:"ca_pem"`
}

func EnsureIdentity(cfg Config) (identity, ed25519.PrivateKey, error) {
	idPath := filepath.Join(cfg.StateDir, "identity.json")
	signPath := filepath.Join(cfg.StateDir, "signing.key")
	if b, err := os.ReadFile(idPath); err == nil {
		var id identity
		if json.Unmarshal(b, &id) == nil {
			keyRaw, err := os.ReadFile(signPath)
			if err == nil {
				key, err := base64.StdEncoding.DecodeString(string(keyRaw))
				if err == nil && len(key) == ed25519.PrivateKeySize {
					return id, ed25519.PrivateKey(key), nil
				}
			}
		}
	}
	if cfg.EnrollmentToken == "" {
		return identity{}, nil, errors.New("agent is not enrolled and enrollment_token is empty")
	}
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return identity{}, nil, err
	}
	signPub, signPriv, err := securechain.GenerateKey()
	if err != nil {
		return identity{}, nil, err
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return identity{}, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cfg.HostName}}, tlsKey)
	if err != nil {
		return identity{}, nil, err
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	reqBody, _ := json.Marshal(map[string]string{"token": cfg.EnrollmentToken, "host_name": cfg.HostName, "csr_pem": string(csr), "signing_public_key": base64.StdEncoding.EncodeToString(signPub)})
	pool, err := loadCAPool(cfg.CACert)
	if err != nil {
		return identity{}, nil, err
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}}
	resp, err := client.Post(cfg.ServerURL+"/api/v1/enroll", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		return identity{}, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		var p map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&p)
		return identity{}, nil, fmt.Errorf("enrollment failed: %s", p["message"])
	}
	var id identity
	if err = json.NewDecoder(resp.Body).Decode(&id); err != nil {
		return id, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(tlsKey)
	if err != nil {
		return id, nil, err
	}
	if err = os.WriteFile(filepath.Join(cfg.StateDir, "agent.crt"), []byte(id.CertificatePEM), 0644); err != nil {
		return id, nil, err
	}
	if err = os.WriteFile(filepath.Join(cfg.StateDir, "agent.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return id, nil, err
	}
	ib, _ := json.MarshalIndent(id, "", "  ")
	if err = os.WriteFile(idPath, ib, 0600); err != nil {
		return id, nil, err
	}
	if err = os.WriteFile(signPath, []byte(base64.StdEncoding.EncodeToString(signPriv)), 0600); err != nil {
		return id, nil, err
	}
	return id, signPriv, nil
}
func loadCAPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("invalid CA certificate")
	}
	return p, nil
}

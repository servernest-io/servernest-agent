// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package identity manages the agent's private key and certificate in StateDir.
//
// The private key is generated here and never leaves the server. Only the CSR
// is handed to the control plane (later: enrollment API; lab: dev-pki sign).
//
// Files in StateDir:
//
//	agent.key       private key, mode 0600, never overwritten
//	agent.csr       certificate request to be signed
//	agent.crt       signed client certificate (from enrollment)
//	gateway-ca.crt  optional CA to trust for the gateway (lab); otherwise system roots
package identity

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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	KeyFile = "agent.key"
	CSRFile = "agent.csr"
	CrtFile = "agent.crt"
	CAFile  = "gateway-ca.crt"
)

// URIPrefix must match the gateway's server identity SAN.
const URIPrefix = "spiffe://servernest.io/server/"

// Init creates the key (if missing) and writes a fresh CSR. It returns the CSR path.
func Init(stateDir string) (string, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", err
	}
	keyPath := filepath.Join(stateDir, KeyFile)
	key, err := loadKey(keyPath)
	if errors.Is(err, fs.ErrNotExist) {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", err
		}
		// O_EXCL: never replace an existing key.
		f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", err
		}
		if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
			f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}

	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "servernest-agent"}}, key)
	if err != nil {
		return "", err
	}
	csrPath := filepath.Join(stateDir, CSRFile)
	if err := os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	return csrPath, nil
}

func loadKey(path string) (*ecdsa.PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable by other users (mode %o); run: chmod 600 %s", path, st.Mode().Perm(), path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("agent.key is not a PKCS#8 PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("agent.key is not an ECDSA key")
	}
	return ec, nil
}

// Identity is a loaded client certificate.
type Identity struct {
	ServerID string
	Cert     tls.Certificate
	Leaf     *x509.Certificate
	RootCAs  *x509.CertPool // nil = system roots
}

// Load reads key + certificate and returns the server ID from the certificate.
func Load(stateDir string) (*Identity, error) {
	key, err := loadKey(filepath.Join(stateDir, KeyFile))
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	b, err := os.ReadFile(filepath.Join(stateDir, CrtFile))
	if err != nil {
		return nil, fmt.Errorf("load certificate: %w", err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("agent.crt has no certificate")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("agent.crt does not match agent.key")
	}
	id := ""
	for _, u := range leaf.URIs {
		if s := u.String(); strings.HasPrefix(s, URIPrefix) {
			id = strings.TrimPrefix(s, URIPrefix)
		}
	}
	if !strings.HasPrefix(id, "srv_") {
		return nil, errors.New("agent.crt has no server identity")
	}
	out := &Identity{ServerID: id, Leaf: leaf,
		Cert: tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}}

	if ca, err := os.ReadFile(filepath.Join(stateDir, CAFile)); err == nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("gateway-ca.crt has no certificates")
		}
		out.RootCAs = pool
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return out, nil
}

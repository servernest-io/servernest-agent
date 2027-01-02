// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"
)

// Certificates for a Wazuh server (servernest.io#266). They are made here, on the customer's
// server, and never leave it: one private CA, and one certificate each for the search database
// (indexer), its admin tool, the manager (and Filebeat) and the Wazuh dashboard. The names match
// the ones in Wazuh's own install guide, so the default indexer settings accept them.

// wazuhCert is one PEM certificate and its PKCS#8 private key (the indexer only reads PKCS#8).
type wazuhCert struct {
	Cert []byte
	Key  []byte
}

// wazuhCertSet is everything one Wazuh server needs.
type wazuhCertSet struct {
	CA        []byte // root-ca.pem
	Indexer   wazuhCert
	Admin     wazuhCert
	Server    wazuhCert // the manager and Filebeat
	Dashboard wazuhCert
	API       wazuhCert // the manager's own API on 127.0.0.1:55000
}

// wazuhSubject is the distinguished name the Wazuh guide uses: CN=<name>,OU=Wazuh,O=Wazuh,L=California,C=US.
func wazuhSubject(cn string) pkix.Name {
	return pkix.Name{Country: []string{"US"}, Locality: []string{"California"}, Organization: []string{"Wazuh"},
		OrganizationalUnit: []string{"Wazuh"}, CommonName: cn}
}

// wazuhNodeDN and wazuhAdminDN are written into the indexer's settings; they must match wazuhSubject.
const (
	wazuhNodeDN  = "CN=node-1,OU=Wazuh,O=Wazuh,L=California,C=US"
	wazuhAdminDN = "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
)

const wazuhCertYears = 10

func wazuhSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// wazuhNewCA creates the self-signed root CA certificate and private key for a Wazuh server.
func wazuhNewCA(now time.Time) ([]byte, *x509.Certificate, *rsa.PrivateKey, error) {
	caKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := wazuhSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: serial, Subject: wazuhSubject("root-ca"),
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(wazuhCertYears, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), ca, caKey, nil
}

// wazuhNewCerts makes a new CA and the four certificates. Every service talks to the others on
// 127.0.0.1, so that address and "localhost" are the only names in them.
func wazuhNewCerts(now time.Time) (*wazuhCertSet, error) {
	caPEM, ca, caKey, err := wazuhNewCA(now)
	if err != nil {
		return nil, err
	}
	leaf := func(cn string, server bool) (wazuhCert, error) {
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return wazuhCert{}, err
		}
		serial, err := wazuhSerial()
		if err != nil {
			return wazuhCert{}, err
		}
		t := &x509.Certificate{
			SerialNumber: serial, Subject: wazuhSubject(cn),
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(wazuhCertYears, 0, 0),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		if server {
			t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			t.DNSNames = []string{"localhost", cn}
			t.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, &key.PublicKey, caKey)
		if err != nil {
			return wazuhCert{}, err
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return wazuhCert{}, err
		}
		return wazuhCert{Cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})}, nil
	}
	set := &wazuhCertSet{CA: caPEM}
	if set.Indexer, err = leaf("node-1", true); err != nil {
		return nil, err
	}
	if set.Admin, err = leaf("admin", false); err != nil {
		return nil, err
	}
	if set.Server, err = leaf("wazuh-1", true); err != nil {
		return nil, err
	}
	if set.Dashboard, err = leaf("dashboard", true); err != nil {
		return nil, err
	}
	if set.API, err = leaf("wazuh-api", true); err != nil {
		return nil, err
	}
	return set, nil
}

// wazuhCheckCert confirms that a certificate was signed by the CA and is valid for 127.0.0.1.
func wazuhCheckCert(caPEM, certPEM []byte, now time.Time) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("the Wazuh CA certificate could not be read")
	}
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return errors.New("a Wazuh certificate could not be read")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return err
	}
	_, err = c.Verify(x509.VerifyOptions{Roots: pool, DNSName: "127.0.0.1", CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

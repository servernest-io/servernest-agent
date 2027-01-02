// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/identity"
)

const sid = "srv_01jc0000000000000000000001"
const tok = "snet_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"

// fakeWaiting makes fakeAPI answer that the server waits for approval; lastRequest is what it got.
var (
	fakeWaiting bool
	lastRequest map[string]string
)

func fakeAPI(t *testing.T, status int, serverID string) *httptest.Server {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)

	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw map[string]string
		json.NewDecoder(r.Body).Decode(&raw)
		lastRequest = raw
		in := struct{ Token, CSR string }{raw["token"], raw["csr"]}
		if r.URL.Path != "/api/v1/agent/enroll" || in.Token != tok || status != 201 {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"code":"INVALID_ENROLLMENT_TOKEN","message":"This install code is not valid."}}`))
			return
		}
		blk, _ := pem.Decode([]byte(in.CSR))
		csr, err := x509.ParseCertificateRequest(blk.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			w.WriteHeader(422)
			return
		}
		u, _ := url.Parse(identity.URIPrefix + serverID)
		der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "x"},
			URIs: []*url.URL{u}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, csr.PublicKey, caKey)
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{
			"waiting_for_approval": fakeWaiting,
			"server_id":            sid, "gateway_url": "wss://gw.test/v1/connect",
			"certificate":          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			"ca_certificate":       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
			"operation_public_key": testOpsKey,
		})
	}))
}

// 32 zero bytes, base64: a syntactically valid Ed25519 public key.
const testOpsKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestEnrollWritesCertificateAndKeepsKey(t *testing.T) {
	api := fakeAPI(t, 201, sid)
	defer api.Close()
	dir := t.TempDir()
	res, err := Run(context.Background(), api.Client(), api.URL, dir, tok, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.ServerID != sid || res.GatewayURL != "wss://gw.test/v1/connect" {
		t.Fatalf("%+v", res)
	}
	key1, _ := os.ReadFile(filepath.Join(dir, identity.KeyFile))
	if pub, err := os.ReadFile(filepath.Join(dir, "ops-signing.pub")); err != nil || strings.TrimSpace(string(pub)) != testOpsKey {
		t.Fatalf("operation key not saved: %q %v", pub, err)
	}
	if _, err := identity.Load(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), api.Client(), api.URL, dir, tok, false); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("second enroll: %v", err)
	}
	if _, err := Run(context.Background(), api.Client(), api.URL, dir, tok, true); err != nil {
		t.Fatal(err)
	}
	key2, _ := os.ReadFile(filepath.Join(dir, identity.KeyFile))
	if string(key1) != string(key2) {
		t.Fatal("private key was replaced")
	}
}

func TestEnrollShowsTheAPIMessage(t *testing.T) {
	api := fakeAPI(t, 401, sid)
	defer api.Close()
	_, err := Run(context.Background(), api.Client(), api.URL, t.TempDir(), tok, false)
	if err == nil || err.Error() != "This install code is not valid." {
		t.Fatalf("got %v", err)
	}
}

func TestEnrollRejectsCertificateForAnotherServer(t *testing.T) {
	api := fakeAPI(t, 201, "srv_01jc0000000000000000000999")
	defer api.Close()
	dir := t.TempDir()
	if _, err := Run(context.Background(), api.Client(), api.URL, dir, tok, false); err == nil {
		t.Fatal("accepted a certificate for another server")
	}
	if _, err := os.Stat(filepath.Join(dir, identity.CrtFile)); err == nil {
		t.Fatal("bad certificate was kept")
	}
}

func TestEnrollRefusesUntrustedTLS(t *testing.T) {
	api := fakeAPI(t, 201, sid)
	defer api.Close()
	if _, err := Run(context.Background(), http.DefaultClient, api.URL, t.TempDir(), tok, false); err == nil {
		t.Fatal("enrolled over an untrusted TLS connection")
	}
}

func TestReadToken(t *testing.T) {
	if got, err := ReadToken(strings.NewReader("  " + tok + "\nextra")); err != nil || got != tok {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"", "hello", "snet_short", "snet_" + strings.Repeat("a", 30) + "; rm -rf /"} {
		if _, err := ReadToken(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEnrollSendsNameAndHostnameAndReportsApproval(t *testing.T) {
	t.Cleanup(func() { fakeWaiting, lastRequest, hostname = false, nil, os.Hostname })
	hostname = func() (string, error) { return "node-7.example.com", nil }
	fakeWaiting = true
	api := fakeAPI(t, 201, sid)
	defer api.Close()
	res, err := RunWith(context.Background(), api.Client(), api.URL, t.TempDir(), tok, Options{Name: "web-7"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.WaitingForApproval {
		t.Error("RunWith().WaitingForApproval = false, want true")
	}
	if lastRequest["hostname"] != "node-7.example.com" || lastRequest["name"] != "web-7" {
		t.Errorf("request = %v, want hostname and name", lastRequest)
	}

	fakeWaiting = false
	res, err = Run(context.Background(), api.Client(), api.URL, t.TempDir(), tok, false)
	if err != nil || res.WaitingForApproval {
		t.Fatalf("Run() = %+v, %v; want not waiting", res, err)
	}
	if _, ok := lastRequest["name"]; ok {
		t.Errorf("request = %v, want no name", lastRequest)
	}
}

func TestEnrollRefusesABadName(t *testing.T) {
	for _, bad := range []string{"Web-1", "-web", "web-", "web_1", "a b", strings.Repeat("a", 64), "web\n1"} {
		if _, err := RunWith(context.Background(), http.DefaultClient, "https://127.0.0.1:1", t.TempDir(), tok, Options{Name: bad}); err == nil ||
			!strings.Contains(err.Error(), "server name") {
			t.Errorf("RunWith(name %q) = %v, want a name error", bad, err)
		}
	}
	for _, good := range []string{"a", "web-1", "0", strings.Repeat("a", 63)} {
		if !ValidName(good) {
			t.Errorf("ValidName(%q) = false, want true", good)
		}
	}
}

func FuzzValidName(f *testing.F) {
	for _, s := range []string{"web-1", "", "-", "Web", "a\n", strings.Repeat("z", 70)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidName(s) {
			return
		}
		if len(s) > 63 || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			t.Fatalf("ValidName(%q) = true", s)
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

// Lab-only proof for servernest.io#284: extra domains with the web check on a real
// Red Hat family or openSUSE system, with real certbot against Pebble (Let's
// Encrypt's test server). It installs packages and web servers, so it only builds
// with -tags labweb and only runs with SN_LAB_WEB=1, in a throwaway container
// (infrastructure/testlab/run-domains.sh sets up Pebble and the container):
//
//	go test -c -tags labweb -o webtry ./internal/helper
//	SN_LAB_WEB=1 ./webtry -test.run TestLabExtraDomains -test.v
//
// The handlers are limited as the helper does on this system at start-up
// (LimitToPreview on dnf, LimitToSUSE on zypper), so a refused action fails here.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

func TestLabExtraDomains(t *testing.T) {
	if os.Getenv("SN_LAB_WEB") != "1" {
		t.Skip("lab only")
	}
	if _, err := os.Stat(acmeConfFile); err != nil {
		t.Fatalf("%s must point at the lab's Pebble: %v", acmeConfFile, err)
	}
	h := map[string]ops.Handler{}
	switch {
	case HasAPT("/"):
	case HasZypper("/"):
		UseSUSELayout()
	default:
		UseRHELLayout()
	}
	ctx := context.Background()
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := SystemExecLarge(ctx, name, args...)
		if err != nil {
			t.Logf("$ %s %s -> %v\n%s", name, strings.Join(args, " "), err, labTail(out))
		}
		return out, err
	}
	env := &AppEnv{Run: run, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge, StateDir: "/var/lib/servernest-labdomains",
		Lookup: LookupUser, TLSProbe: TLSProbe}
	for k, v := range AppActions(env) {
		h[k] = v
	}
	for k, v := range SSLActions(env) {
		h[k] = v
	}
	switch {
	case HasAPT("/"):
	case HasDNF("/"):
		LimitToPreview(h)
	default:
		LimitToSUSE(h)
	}
	do := func(typ, payload string) (any, error) {
		start := time.Now()
		out, err := h[typ](ctx, phpOp(typ, payload))
		t.Logf("%s: %v (%s)", typ, err, time.Since(start).Round(time.Second))
		return out, err
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				t.Logf("system: %s", strings.Trim(l[12:], `"`))
			}
		}
	}

	if _, err := do("app.create", `{"name":"shop","domain":"shop.lab.test","runtime":"static"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := do("app.ssl.enable", `{"name":"shop","www":false,"redirect":true,"hsts":false}`); err != nil {
		t.Fatal(err)
	}

	// The DNS check is refused here before anything changes.
	if _, err := do("app.domain.add", `{"name":"shop","slot":1,"domain":"brand.lab.test","mode":"serve","www":false,"wildcard":false,"method":"dns","zone":"lab.test","sealed_secret":"x"}`); !errors.Is(err, errDNSCheckOS) && !HasAPT("/") {
		t.Errorf("DNS check: got %v, want the not-available refusal", err)
	}

	// Two extra domains with the web check: one shows the site, one sends visitors on.
	if _, err := do("app.domain.add", `{"name":"shop","slot":1,"domain":"brand.lab.test","mode":"serve","www":true,"wildcard":false,"method":"http"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := do("app.domain.add", `{"name":"shop","slot":2,"domain":"old-shop.lab.test","mode":"redirect","www":false,"wildcard":false,"method":"http"}`); err != nil {
		t.Fatal(err)
	}
	t.Logf("| Request | Answer | Certificate | Page |")
	t.Logf("|---|---|---|---|")
	check := func(name string, tlsOn bool, host, wantCert, want string) {
		addr := "127.0.0.1:80"
		if tlsOn {
			addr = "127.0.0.1:443"
		}
		res := labProbeAny(addr, tlsOn, host)
		t.Logf("| %s | %s | %s | %s |", name, res.answer, res.cert, labClip(res.page))
		if wantCert != "" && !strings.Contains(res.cert, wantCert) {
			t.Errorf("%s: certificate %q, want one for %s", name, res.cert, wantCert)
		}
		if !strings.Contains(res.page, want) {
			t.Errorf("%s: got %s / %s, want %q", name, res.answer, res.page, want)
		}
	}
	check("HTTPS shop.lab.test (main)", true, "shop.lab.test", "SAN=shop.lab.test", "shop.lab.test is ready")
	check("HTTPS brand.lab.test (shows the site)", true, "brand.lab.test", "SAN=brand.lab.test,www.brand.lab.test", "shop.lab.test is ready")
	check("HTTPS www.brand.lab.test", true, "www.brand.lab.test", "www.brand.lab.test", "shop.lab.test is ready")
	check("HTTP brand.lab.test", false, "brand.lab.test", "", "to https://brand.lab.test/?from=lab")
	check("HTTPS old-shop.lab.test (sends on)", true, "old-shop.lab.test", "SAN=old-shop.lab.test", "to https://shop.lab.test/?from=lab")
	check("HTTP old-shop.lab.test", false, "old-shop.lab.test", "", "to https://shop.lab.test/?from=lab")
	for _, id := range []string{"shop_d1", "shop_d2"} {
		if _, err := os.Stat(letsencrypt + "/renewal/" + certName(id) + ".conf"); err != nil {
			t.Errorf("no renewal file for %s: %v", id, err)
		}
	}
	timer := certbotTimer()
	en, _ := env.Run(ctx, "systemctl", "is-enabled", timer)
	t.Logf("renewal timer %s: %s", timer, strings.TrimSpace(en))
	if strings.TrimSpace(en) != "enabled" {
		t.Errorf("renewal timer %s is %q", timer, en)
	}
	if out, err := env.RunEnv(ctx, []string{"REQUESTS_CA_BUNDLE=" + labCABundle(t)}, "certbot", "renew", "--force-renewal", "--no-random-sleep-on-renew", "--cert-name", certName("shop_d1")); err != nil {
		t.Errorf("renewal (forced, against Pebble): %v %s", err, labTail(out))
	} else {
		t.Logf("renewal (forced, against Pebble) for %s: ok", certName("shop_d1"))
	}
	selinux, _ := env.Run(ctx, "getenforce")
	t.Logf("SELinux: %s", strings.TrimSpace(selinux))

	// Removing takes the domain out and deletes its certificate.
	if _, err := do("app.domain.remove", `{"name":"shop","slot":1,"domain":"brand.lab.test"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(letsencrypt + "/renewal/" + certName("shop_d1") + ".conf"); err == nil {
		t.Error("the removed domain's certificate is still there")
	}
	res := labProbeAny("127.0.0.1:443", true, "brand.lab.test")
	t.Logf("| HTTPS brand.lab.test after remove | %s | %s | %s |", res.answer, res.cert, labClip(res.page))
	if strings.Contains(res.body, "is ready") || strings.Contains(res.cert, "brand.lab.test") {
		t.Errorf("brand.lab.test still answers after remove: %s %s", res.answer, res.cert)
	}
	check("HTTPS old-shop.lab.test (still there)", true, "old-shop.lab.test", "SAN=old-shop.lab.test", "to https://shop.lab.test/?from=lab")
}

func labCABundle(t *testing.T) string {
	t.Helper()
	s, err := (&AppEnv{}).acmeSettings()
	if err != nil {
		t.Fatal(err)
	}
	return s.CABundle
}

// labProbeAny sends one raw request with the same name in SNI and Host, and
// reports the status, certificate and either the redirect target or the page.
func labProbeAny(addr string, useTLS bool, host string) labResult {
	var res labResult
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		res.answer = "no connection: " + err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	res.cert = "-"
	if useTLS {
		// #nosec G402 -- lab probe: it records which certificate answers, so it must accept any
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			res.answer = "TLS refused: " + labClip(err.Error())
			return res
		}
		if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
			res.cert = "SAN=" + strings.Join(pc[0].DNSNames, ",") + " issuer=" + labClip(pc[0].Issuer.CommonName)
		}
		conn = tc
	}
	if _, err := conn.Write([]byte("GET /?from=lab HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")); err != nil {
		res.answer = "write failed: " + labClip(err.Error())
		return res
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		res.answer = "closed, no answer (" + labClip(err.Error()) + ")"
		return res
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	res.body = string(b)
	res.answer = resp.Status
	if loc := resp.Header.Get("Location"); loc != "" {
		res.page = "to " + loc
	} else if i := strings.Index(res.body, " is ready"); i >= 0 {
		j := strings.LastIndexAny(res.body[:i], "> ") + 1
		res.page = res.body[j:i] + " is ready"
	} else {
		res.page = "other (" + labClip(strings.Join(strings.Fields(res.body), " ")) + ")"
	}
	return res
}

// TestLabPebbleTLS writes a CA and Pebble's HTTPS certificate to SN_LAB_PEBBLE_TLS
// (run on the lab host by run-domains.sh). Pebble's own test certificate has no
// Authority Key Identifier, which Python 3.13 (certbot on openSUSE Leap 16)
// refuses; Go adds one.
func TestLabPebbleTLS(t *testing.T) {
	dir := os.Getenv("SN_LAB_PEBBLE_TLS")
	if dir == "" {
		t.Skip("lab only")
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ServerNest lab Pebble CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(7 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4}}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pebble"}, DNSNames: []string{"pebble", "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, srv, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*pem.Block{"ca.pem": {Type: "CERTIFICATE", Bytes: caDER}, "cert.pem": {Type: "CERTIFICATE", Bytes: der},
		"key.pem": {Type: "EC PRIVATE KEY", Bytes: kb}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o644); err != nil { // #nosec G306 -- throwaway lab key, read by the Pebble container
			t.Fatal(err)
		}
	}
}

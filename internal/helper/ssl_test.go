// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sslSys fakes certbot: it writes a self-signed certificate for the -d names.
func sslSys(t *testing.T, certbotOut string, fail bool) (*fakeSys, *AppEnv) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "nginx" && len(args) == 1 && args[0] == "-v":
			return "nginx version: nginx/1.26.3", nil
		case name == "certbot" && args[0] == "certonly":
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			if fail {
				return certbotOut, errors.New("exit 1")
			}
			var names []string
			for i, a := range args {
				if a == "-d" {
					names = append(names, args[i+1])
				}
			}
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, Issuer: pkix.Name{CommonName: "Test CA"},
				DNSNames: names, NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
			der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
			live := filepath.Join(f.root, letsencrypt, "live", "servernest-shop")
			_ = os.MkdirAll(live, 0o755)
			_ = os.WriteFile(filepath.Join(live, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
			_ = os.MkdirAll(filepath.Join(f.root, letsencrypt, "renewal"), 0o755)
			_ = os.WriteFile(filepath.Join(f.root, letsencrypt, "renewal", "servernest-shop.conf"), nil, 0o644)
			return "Successfully received certificate.", nil
		}
		return inner(ctx, name, args...)
	}
	return f, env
}

func TestSSLEnableAndDisable(t *testing.T) {
	f, env := sslSys(t, "", false)
	h := SSLActions(env)
	if _, err := h["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":true,"redirect":false,"hsts":true}`)); err == nil {
		t.Fatal("HSTS without redirect accepted")
	}
	out, err := h["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":true,"redirect":true,"hsts":true}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["not_after"] == nil || len(m["domains"].([]string)) != 2 {
		t.Fatalf("result %v", m)
	}
	var cb string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "certbot certonly") {
			cb = c
		}
	}
	for _, want := range []string{"--webroot -w /var/lib/servernest-acme", "--cert-name servernest-shop", "-d shop.example.com -d www.shop.example.com", "--key-type ecdsa", "--non-interactive"} {
		if !strings.Contains(cb, want) {
			t.Errorf("certbot misses %q: %s", want, cb)
		}
	}
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	for _, want := range []string{"listen 443 ssl;", "http2 on;", "server_name shop.example.com www.shop.example.com;", "return 301 https://$host$request_uri;",
		"ssl_certificate /etc/letsencrypt/live/servernest-shop/fullchain.pem;", "Strict-Transport-Security", "ssl_protocols TLSv1.2 TLSv1.3;", "location ^~ /.well-known/acme-challenge/"} {
		if !strings.Contains(site, want) {
			t.Errorf("site misses %q", want)
		}
	}
	if strings.Count(site, "location ^~ /.well-known/acme-challenge/") != 2 {
		t.Error("certificate check location must be on both port 80 and 443")
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "systemctl enable --now certbot.timer") {
		t.Error("renewal timer not enabled")
	}

	// Other changes keep HTTPS.
	if _, err := PHPActions(env)["app.php.settings"](context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":{"memory_limit_mb":512,"upload_max_mb":64,"post_max_mb":64,"max_execution_time":60,"max_input_vars":1000,"display_errors":false,"timezone":"UTC","opcache":true}}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "listen 443 ssl;") {
		t.Fatal("PHP settings change dropped HTTPS")
	}

	if _, err := h["app.ssl.disable"](context.Background(), phpOp("app.ssl.disable", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	site = f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if strings.Contains(site, "443") || strings.Contains(site, "return 301") {
		t.Fatalf("HTTPS left after turning off:\n%s", site)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "certbot delete --non-interactive --cert-name servernest-shop") {
		t.Fatal("certificate not deleted")
	}
}

func TestSSLFailureKeepsSite(t *testing.T) {
	f, env := sslSys(t, "Certbot failed to authenticate some domains\n  Domain: shop.example.com\n  Type:   unauthorized\n  Detail: 1.2.3.4: Invalid response from http://shop.example.com/.well-known/acme-challenge/x: 404\n", true)
	before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	_, err := SSLActions(env)["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":false,"redirect":true,"hsts":false}`))
	if err == nil || !strings.Contains(err.Error(), "could not reach this server on port 80") || !strings.Contains(err.Error(), "Invalid response") {
		t.Fatalf("error: %v", err)
	}
	if f.read(t, filepath.Join(nginxAvail, siteFile("shop"))) != before {
		t.Fatal("site not restored")
	}
	rec, _ := env.readApp("shop")
	if rec.SSL != nil {
		t.Fatal("record changed")
	}
}

func TestSSLChecksDNSFirst(t *testing.T) {
	f, env := sslSys(t, "", false)
	env.Resolve = func(_ context.Context, h string) ([]string, error) {
		if strings.HasPrefix(h, "www.") {
			return nil, errors.New("no such host")
		}
		return []string{"192.0.2.1"}, nil
	}
	_, err := SSLActions(env)["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":true,"redirect":true,"hsts":false}`))
	if err == nil || !strings.Contains(err.Error(), "www.shop.example.com has no DNS record") {
		t.Fatalf("error: %v", err)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "certbot certonly") {
		t.Fatal("certbot ran without DNS")
	}
}

func TestNginxHTTP2Directive(t *testing.T) {
	for in, want := range map[string]bool{"nginx version: nginx/1.24.0 (Ubuntu)": false, "nginx/1.25.1": true, "nginx/1.26.3": true, "nginx/1.9.10": false, "": false, "nginx/2.0.0": true} {
		if got := nginxHTTP2Directive(in); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
	r := appRecord{Name: "a1x", Domain: "a.example.com", Runtime: "static", SSL: &appSSL{Redirect: true}}
	if !strings.Contains(siteConfig(r, true), "listen [::]:443 ssl http2;") {
		t.Error("old Nginx needs http2 on the listen line")
	}
}

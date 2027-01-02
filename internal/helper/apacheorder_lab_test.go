// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

// Lab-only proof for servernest.io#285: on real Apache (alone, and behind Nginx),
// an exact name of one site must never be caught by another site's wildcard,
// whatever the app names. And for #296: a deeper wildcard of one site
// (*.eu.example.org) wins over a shallower one of another (*.example.org). Builds only with -tags labweb, runs only with
// SN_LAB_WEB=1, in a throwaway container (infrastructure/testlab/run-webdefault.sh
// style; see infrastructure/testlab/run-apacheorder.sh):
//
//	go test -c -tags labweb -o webtry ./internal/helper
//	SN_LAB_WEB=1 SN_LAB_STACK=apache ./webtry -test.run TestLabApacheOrder -test.v
//
// "aaa" (sorts first) has example.org and *.example.org; "shop" has shop.lab.test,
// the extra domain shop.example.org (under aaa's wildcard) and the wildcard extra
// domain example.net, so it has a wildcard file too. Certificates are self-signed,
// written where certbot would put them.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLabApacheOrder(t *testing.T) {
	if os.Getenv("SN_LAB_WEB") != "1" {
		t.Skip("lab only")
	}
	ctx := context.Background()
	stack := os.Getenv("SN_LAB_STACK")
	if stack == "" {
		stack = stackApache
	}
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := SystemExecLarge(ctx, name, args...)
		if err != nil {
			t.Logf("$ %s %s -> %v\n%s", name, strings.Join(args, " "), err, labTail(out))
		}
		return out, err
	}
	env := &AppEnv{Run: run, RunLarge: SystemExecLarge, StateDir: "/var/lib/servernest-labapache", Lookup: LookupUser}
	if _, err := StackActions(env)["web.stack.set"](ctx, phpOp("web.stack.set", `{"stack":"`+stack+`"}`)); err != nil {
		t.Fatalf("web.stack.set %s: %v", stack, err)
	}
	for _, a := range []struct{ name, domain string }{{"aaa", "example.org"}, {"shop", "shop.lab.test"}} {
		if _, err := AppActions(env)["app.create"](ctx, phpOp("app.create", `{"name":"`+a.name+`","domain":"`+a.domain+`","runtime":"static"}`)); err != nil {
			t.Fatalf("app.create %s: %v", a.name, err)
		}
	}
	ver, _ := env.Run(ctx, "nginx", "-v")
	h2 := stackUsesNginx(stack) && nginxHTTP2Directive(ver)

	aaa, err := env.readApp("aaa")
	if err != nil {
		t.Fatal(err)
	}
	labCertNames(t, "aaa", "example.org", "*.example.org")
	aaa.SSL = &appSSL{Wildcard: true, Method: methodDNSCloudflare, HTTP2Directive: h2}
	labRewrite(ctx, t, env, aaa)
	if err := env.saveApp(aaa); err != nil {
		t.Fatal(err)
	}
	shop, err := env.readApp("shop")
	if err != nil {
		t.Fatal(err)
	}
	labCertNames(t, "shop", "shop.lab.test")
	labCertNames(t, "shop_d1", "shop.example.org")
	labCertNames(t, "shop_d2", "example.net", "*.example.net")
	labCertNames(t, "shop_d3", "eu.example.org", "*.eu.example.org")
	shop.SSL = &appSSL{HTTP2Directive: h2}
	shop.Domains = []appDomain{
		{Slot: 1, Domain: "shop.example.org", Mode: domainServe},
		{Slot: 2, Domain: "example.net", Mode: domainServe, Wildcard: true, Method: methodDNSCloudflare},
		// Under aaa's *.example.org, one level deeper (servernest.io#296).
		{Slot: 3, Domain: "eu.example.org", Mode: domainServe, Wildcard: true, Method: methodDNSCloudflare},
	}
	labRewrite(ctx, t, env, shop)
	if err := env.saveApp(shop); err != nil {
		t.Fatal(err)
	}
	if err := env.webReload(ctx, stack, "reload"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				t.Logf("system: %s, stack: %s", strings.Trim(l[12:], `"`), stack)
			}
		}
	}
	ents, _ := os.ReadDir(apacheEnable)
	var files []string
	for _, e := range ents {
		files = append(files, e.Name())
	}
	t.Logf("apache files: %s", strings.Join(files, " "))
	time.Sleep(2 * time.Second) // the reload's new workers

	cases := []struct{ host, want string }{
		{"shop.example.org", "shop.lab.test"}, // the bug: aaa's *.example.org caught it when shop's file was zz- too
		{"example.org", "example.org"},
		{"x.example.org", "example.org"},
		{"shop.lab.test", "shop.lab.test"},
		{"example.net", "shop.lab.test"},
		{"a.example.net", "shop.lab.test"},
		{"x.eu.example.org", "shop.lab.test"}, // #296: aaa's *.example.org loaded first when all wildcards shared one file per site
		{"eu.example.org", "shop.lab.test"},
	}
	t.Logf("| Request | Answer | Certificate | Page |")
	t.Logf("|---|---|---|---|")
	for _, tc := range cases {
		for _, tlsOn := range []bool{false, true} {
			addr, scheme := "127.0.0.1:80", "HTTP"
			if tlsOn {
				addr, scheme = "127.0.0.1:443", "HTTPS"
			}
			res := labProbe(addr, tlsOn, tc.host, tc.host, false)
			page := "other"
			for _, d := range []string{"shop.lab.test", "example.org"} {
				if strings.Contains(res.body, d+" is ready") {
					page = d
				}
			}
			t.Logf("| %s %s | %s | %s | %s |", scheme, tc.host, res.answer, res.cert, page)
			if page != tc.want {
				t.Errorf("%s %s: answered by %s, want %s", scheme, tc.host, page, tc.want)
			}
		}
	}
}

// labCertNames writes a self-signed certificate for names where certbot puts certName(id).
func labCertNames(t *testing.T, id string, names ...string) {
	t.Helper()
	dir := filepath.Join(letsencrypt, "live", certName(id))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
}

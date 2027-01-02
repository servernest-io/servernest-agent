// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

// Lab-only proof for servernest.io#274: extra domains on real Nginx and Apache with real
// certificates from an ACME server (Pebble, Let's Encrypt's test server) over the web check
// (HTTP-01). Builds only with -tags labweb, runs only with SN_LAB_WEB=1, in a throwaway
// container next to Pebble (infrastructure/testlab/run-domainstack.sh writes /etc/servernest/acme.json
// and the Pebble root to SN_LAB_ACME_ROOT):
//
//	go test -c -tags labweb -o webtry ./internal/helper
//	SN_LAB_WEB=1 SN_LAB_STACK=nginx SN_LAB_ACME_ROOT=/root/pebble-root.pem ./webtry -test.run TestLabDomainStacks -test.v
//
// One site "shop" (shop.lab.test) with HTTPS, then the extra domain extra.lab.test (serve) and
// old.lab.test (send visitors to the main domain). Every HTTPS answer must carry a certificate
// that chains to Pebble's root for exactly the name asked, so a self-signed or wrong certificate fails.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLabDomainStacks(t *testing.T) {
	if os.Getenv("SN_LAB_WEB") != "1" {
		t.Skip("lab only")
	}
	ctx := context.Background()
	stack := os.Getenv("SN_LAB_STACK")
	if stack == "" {
		stack = stackNginx
	}
	rootPEM, err := os.ReadFile(os.Getenv("SN_LAB_ACME_ROOT"))
	if err != nil {
		t.Fatalf("Pebble root (SN_LAB_ACME_ROOT): %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("Pebble root is not a certificate")
	}
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := SystemExecLarge(ctx, name, args...)
		if err != nil {
			t.Logf("$ %s %s -> %v\n%s", name, strings.Join(args, " "), err, labTail(out))
		}
		return out, err
	}
	// As the agent wires it (cmd/servernest-agent), but without Resolve: the lab names exist only in
	// Pebble's test DNS, so the helper's early DNS check would stop before certbot.
	env := &AppEnv{Run: run, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge, Stream: SystemStream,
		StateDir: "/var/lib/servernest-labdomains", Lookup: LookupUser}
	act := func(typ, payload string) (any, error) {
		if fn, ok := StackActions(env)[typ]; ok {
			return fn(ctx, phpOp(typ, payload))
		}
		if fn, ok := AppActions(env)[typ]; ok {
			return fn(ctx, phpOp(typ, payload))
		}
		return SSLActions(env)[typ](ctx, phpOp(typ, payload))
	}
	must := func(step, typ, payload string) {
		t.Helper()
		start := time.Now()
		if _, err := act(typ, payload); err != nil {
			t.Fatalf("%s (%s): %v", step, typ, err)
		}
		t.Logf("| %s | ok | %s |", step, time.Since(start).Round(100*time.Millisecond))
	}

	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				t.Logf("system: %s, stack: %s", strings.Trim(l[12:], `"`), stack)
			}
		}
	}
	t.Logf("| Step | Result | Time |")
	t.Logf("|---|---|---|")
	must("web server", "web.stack.set", `{"stack":"`+stack+`"}`)
	must("create site shop.lab.test", "app.create", `{"name":"shop","domain":"shop.lab.test","runtime":"static"}`)
	must("HTTPS for shop.lab.test (Pebble)", "app.ssl.enable", `{"name":"shop","www":false,"redirect":true,"hsts":false}`)
	must("add extra.lab.test (serve)", "app.domain.add", `{"name":"shop","slot":1,"domain":"extra.lab.test","mode":"serve","www":false,"wildcard":false,"method":"http","zone":"","sealed_secret":""}`)
	must("add old.lab.test (to main domain)", "app.domain.add", `{"name":"shop","slot":2,"domain":"old.lab.test","mode":"redirect","www":false,"wildcard":false,"method":"http","zone":"","sealed_secret":""}`)
	time.Sleep(2 * time.Second) // the reload's new workers

	check := func(when string, cases []domCase) {
		t.Helper()
		t.Logf("%s:", when)
		t.Logf("| Request | Answer | Certificate |")
		t.Logf("|---|---|---|")
		for _, c := range cases {
			got := domProbe(roots, c.url)
			t.Logf("| %s | %s | %s |", c.url, got.answer, got.cert)
			if !strings.HasPrefix(got.answer, c.want) {
				t.Errorf("%s: got %q, want %q", c.url, got.answer, c.want)
			}
		}
	}
	check("with both extra domains", []domCase{
		{"https://shop.lab.test/", "200 page of shop.lab.test"},
		{"https://extra.lab.test/", "200 page of shop.lab.test"},
		{"http://extra.lab.test/", "301 → https://extra.lab.test/"},
		{"https://old.lab.test/x?y=1", "301 → https://shop.lab.test/x?y=1"},
		{"http://old.lab.test/", "301 → https://"},
	})

	// Renewal the way the certbot timer does it, through the same ACME server.
	for _, cn := range []string{"servernest-shop_d1", "servernest-shop_d2"} {
		out, err := SystemExecEnv(ctx, []string{"REQUESTS_CA_BUNDLE=" + os.Getenv("REQUESTS_CA_BUNDLE")}, "certbot", "renew", "--force-renewal", "--no-random-sleep-on-renew", "--cert-name", cn)
		res := "ok"
		if err != nil {
			res = "FAILED"
			t.Errorf("renew %s: %v\n%s", cn, err, labTail(out))
		}
		t.Logf("renew %s: %s", cn, res)
	}

	// HTTPS can't be turned off while extra domains need it.
	if _, err := act("app.ssl.disable", `{"name":"shop"}`); err == nil {
		t.Error("HTTPS was turned off while the site had extra domains")
	} else {
		t.Logf("turn off HTTPS with extra domains: refused (%s)", labClip(err.Error()))
	}

	must("remove extra.lab.test", "app.domain.remove", `{"name":"shop","slot":1,"domain":"extra.lab.test"}`)
	time.Sleep(2 * time.Second)
	for _, p := range []string{"/etc/letsencrypt/live/servernest-shop_d1", "/etc/letsencrypt/renewal/servernest-shop_d1.conf"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s still there after removal", p)
		}
	}
	got := domProbe(roots, "https://extra.lab.test/")
	t.Logf("after removal: https://extra.lab.test/ -> %s | %s", got.answer, got.cert)
	if strings.Contains(got.answer, "page of shop.lab.test") {
		t.Error("extra.lab.test still shows the site after removal")
	}
	check("after removing extra.lab.test", []domCase{
		{"https://shop.lab.test/", "200 page of shop.lab.test"},
		{"https://old.lab.test/", "301 → https://shop.lab.test/"},
	})
	if ents, err := filepath.Glob("/etc/letsencrypt/live/servernest-*"); err == nil {
		t.Logf("certificates left: %s", strings.Join(ents, " "))
	}
}

type domCase struct{ url, want string }

type domResult struct{ answer, cert string }

// domProbe sends the request to this machine, checks the certificate against the Pebble root
// for the exact host, and never follows a redirect.
func domProbe(roots *x509.CertPool, url string) domResult {
	res := domResult{cert: "-"}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, "127.0.0.1:"+port)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	cl := &http.Client{Transport: tr, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(url)
	if err != nil {
		res.answer = "error: " + labClip(err.Error())
		return res
	}
	defer resp.Body.Close()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		c := resp.TLS.PeerCertificates[0]
		res.cert = "verified, " + strings.Join(c.DNSNames, ",") + ", from " + c.Issuer.CommonName
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		res.answer = resp.Status[:3] + " → " + resp.Header.Get("Location")
	case strings.Contains(string(b), "shop.lab.test is ready"):
		res.answer = resp.Status[:3] + " page of shop.lab.test"
	default:
		res.answer = resp.Status[:3] + " other (" + labClip(strings.Join(strings.Fields(string(b)), " ")) + ")"
	}
	return res
}

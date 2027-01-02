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
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// domainSys is a server with the shop app on HTTPS. Its fake certbot writes a
// certificate and renewal file under the --cert-name it is given, so the main
// and extra certificates stay apart. failCert makes certbot fail for a cert name.
func domainSys(t *testing.T, stack string) (*fakeSys, *AppEnv, *string) {
	t.Helper()
	f, env, _ := phpSys(t)
	failCert := new(string)
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "nginx" && len(args) == 1 && args[0] == "-v":
			return "nginx version: nginx/1.26.3", nil
		case name == "apt-get" && len(args) > 0 && args[0] == "install" && strings.Contains(strings.Join(args, " "), "apache2"):
			out, err := base(ctx, name, args...)
			for _, d := range []string{apacheAvail, apacheEnable, apacheConfAvail, apacheConfEnable, "/etc/apache2/mods-enabled"} {
				_ = os.MkdirAll(filepath.Join(f.root, d), 0o755)
			}
			_ = os.WriteFile(filepath.Join(f.root, apacheBin), nil, 0o755)
			return out, err
		case name == "certbot" && args[0] == "certonly":
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			var names []string
			cert, auth := "", "webroot"
			for i, a := range args {
				switch a {
				case "-d":
					names = append(names, args[i+1])
				case "--cert-name":
					cert = args[i+1]
				case "--authenticator":
					auth = args[i+1]
				}
			}
			if cert == *failCert {
				return "Challenge failed for domain " + names[0], errors.New("exit 1")
			}
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, Issuer: pkix.Name{CommonName: "Test CA"},
				DNSNames: names, NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
			der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
			live := filepath.Join(f.root, letsencrypt, "live", cert)
			_ = os.MkdirAll(live, 0o755)
			_ = os.WriteFile(filepath.Join(live, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
			_ = os.MkdirAll(filepath.Join(f.root, letsencrypt, "renewal"), 0o755)
			_ = os.WriteFile(filepath.Join(f.root, letsencrypt, "renewal", cert+".conf"), []byte("[renewalparams]\nauthenticator = "+auth+"\n"), 0o644)
			return "Successfully received certificate.", nil
		case name == "certbot" && args[0] == "delete":
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			cert := args[len(args)-1]
			_ = os.RemoveAll(filepath.Join(f.root, letsencrypt, "live", cert))
			_ = os.Remove(filepath.Join(f.root, letsencrypt, "renewal", cert+".conf"))
			return "", nil
		}
		return base(ctx, name, args...)
	}
	if stack != stackNginx {
		setStack(t, env, stack)
	}
	createShop(t, env)
	if _, err := SSLActions(env)["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":true,"redirect":true,"hsts":false}`)); err != nil {
		t.Fatal(err)
	}
	return f, env, failCert
}

func domainOp(t *testing.T, p domainAddPayload) string {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func addDomain(env *AppEnv, payload string) (any, error) {
	return SSLActions(env)["app.domain.add"](context.Background(), phpOp("app.domain.add", payload))
}

func removeDomain(env *AppEnv, payload string) (any, error) {
	return SSLActions(env)["app.domain.remove"](context.Background(), phpOp("app.domain.remove", payload))
}

// extraBlocks is the config after the first "# Extra domain" line.
func extraBlocks(site string) string {
	if i := strings.Index(site, "# Extra domain"); i >= 0 {
		return site[i:]
	}
	return ""
}

func TestDomainAddServeRedirectAndRemove(t *testing.T) {
	f, env, _ := domainSys(t, stackNginx)
	out, err := addDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":true,"wildcard":false,"method":"http"}`)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["slot"] != 1 || m["domain"] != "shop.example.net" || m["not_after"] == nil || len(m["domains"].([]string)) != 2 {
		t.Fatalf("result %v", m)
	}
	cb := lastCertbot(f)
	for _, want := range []string{"--webroot -w /var/lib/servernest-acme", "--cert-name servernest-shop_d1 ", "-d shop.example.net -d www.shop.example.net", "--key-type ecdsa"} {
		if !strings.Contains(cb, want) {
			t.Errorf("certbot misses %q: %s", want, cb)
		}
	}
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	x := extraBlocks(site)
	for _, want := range []string{"server_name shop.example.net www.shop.example.net;", "ssl_certificate /etc/letsencrypt/live/servernest-shop_d1/fullchain.pem;", "fastcgi_pass unix:"} {
		if !strings.Contains(x, want) {
			t.Errorf("extra domain block misses %q:\n%s", want, x)
		}
	}
	if !strings.Contains(site, "ssl_certificate /etc/letsencrypt/live/servernest-shop/fullchain.pem;") {
		t.Error("main domain lost its own certificate")
	}

	// A domain that sends visitors on uses the fixed main domain, never the Host header.
	if _, err := addDomain(env, `{"name":"shop","slot":2,"domain":"old-shop.example.org","mode":"redirect","www":false,"wildcard":false,"method":"http"}`); err != nil {
		t.Fatal(err)
	}
	site = f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	red := site[strings.Index(site, "# Extra domain old-shop.example.org"):]
	if strings.Count(red, "return 301 https://shop.example.com$request_uri;") != 2 {
		t.Fatalf("redirect domain must send both ports to the main domain:\n%s", red)
	}
	if strings.Contains(red, "$host") || strings.Contains(red, "$http_host") || strings.Contains(red, "fastcgi_pass") {
		t.Fatalf("redirect domain uses the Host header or serves the site:\n%s", red)
	}
	rec, _ := env.readApp("shop")
	if len(rec.Domains) != 2 || rec.Domains[1].Mode != domainRedirect {
		t.Fatalf("record %+v", rec.Domains)
	}

	st, err := SSLActions(env)["app.ssl.status"](context.Background(), phpOp("app.ssl.status", `{"name":"shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	extra := st.(map[string]any)["extra"].([]map[string]any)
	if len(extra) != 2 || extra[0]["slot"] != 1 || extra[0]["not_after"] == nil || extra[1]["domain"] != "old-shop.example.org" {
		t.Fatalf("status extra %v", extra)
	}

	// Turning HTTPS off is refused while extra domains exist.
	if _, err := SSLActions(env)["app.ssl.disable"](context.Background(), phpOp("app.ssl.disable", `{"name":"shop"}`)); err == nil || !strings.Contains(err.Error(), "extra domains") {
		t.Fatalf("HTTPS off with extra domains: %v", err)
	}

	// Remove: the config goes first, then the certificate.
	if _, err := removeDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.org"}`); err == nil {
		t.Fatal("remove with a domain that is not the slot's accepted")
	}
	f.calls = nil
	if _, err := removeDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net"}`); err != nil {
		t.Fatal(err)
	}
	reload := slices.IndexFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "systemctl reload nginx") })
	del := slices.Index(f.calls, "certbot delete --non-interactive --cert-name servernest-shop_d1")
	if reload < 0 || del < 0 || del < reload {
		t.Fatalf("config must be reloaded before the certificate goes: %v", f.calls)
	}
	if strings.Contains(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "shop.example.net") {
		t.Fatal("removed domain still in the config")
	}
	if f.exists(filepath.Join(letsencrypt, "renewal", "servernest-shop_d1.conf")) {
		t.Fatal("renewal left")
	}
	// Removing again (or a failed add) only cleans up.
	if _, err := removeDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net"}`); err != nil {
		t.Fatal(err)
	}

	// Deleting the app deletes the remaining domain's certificate.
	f.calls = nil
	if _, err := AppActions(env)["app.delete"](context.Background(), appOp(`{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if !contains(f.calls, "certbot delete --non-interactive --cert-name servernest-shop_d2") {
		t.Fatalf("app delete left the extra certificate: %v", f.calls)
	}
}

func TestDomainAddRefusals(t *testing.T) {
	f, env, _ := domainSys(t, stackNginx)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"blog","domain":"blog.example.org","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := addDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":false,"wildcard":false,"method":"http"}`); err != nil {
		t.Fatal(err)
	}
	before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	ok := domainAddPayload{Name: "shop", Slot: 2, Domain: "new.example.net", Mode: "serve", Method: "http"}
	cases := map[string]string{
		"unknown field": `{"name":"shop","slot":2,"domain":"new.example.net","mode":"serve","www":false,"wildcard":false,"method":"http","host":"x"}`,
	}
	bad := func(name string, mut func(p *domainAddPayload)) {
		p := ok
		mut(&p)
		cases[name] = domainOp(t, p)
	}
	bad("app name", func(p *domainAddPayload) { p.Name = "../shop" })
	bad("unknown app", func(p *domainAddPayload) { p.Name = "nope" })
	bad("slot 0", func(p *domainAddPayload) { p.Slot = 0 })
	bad("slot too big", func(p *domainAddPayload) { p.Slot = maxDomainSlot + 1 })
	bad("wildcard name", func(p *domainAddPayload) { p.Domain = "*.example.net" })
	bad("upper case", func(p *domainAddPayload) { p.Domain = "New.example.net" })
	bad("ip", func(p *domainAddPayload) { p.Domain = "192.0.2.1" })
	bad("config injection", func(p *domainAddPayload) { p.Domain = "a.example.net; return 301 https://evil" })
	bad("line break", func(p *domainAddPayload) { p.Domain = "a.example.net\nserver_name x" })
	bad("too long", func(p *domainAddPayload) {
		p.Domain = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + ".net"
	})
	bad("mode", func(p *domainAddPayload) { p.Mode = "proxy" })
	bad("method", func(p *domainAddPayload) { p.Method = "tls" })
	bad("wildcard on web check", func(p *domainAddPayload) { p.Wildcard = true })
	bad("token on web check", func(p *domainAddPayload) { p.Zone = "example.net" })
	bad("main domain", func(p *domainAddPayload) { p.Domain = "shop.example.com" })
	bad("main www", func(p *domainAddPayload) { p.Domain = "www.shop.example.com" })
	bad("other app", func(p *domainAddPayload) { p.Domain = "blog.example.org" })
	bad("other app www", func(p *domainAddPayload) { p.Domain = "www.blog.example.org" })
	bad("own extra domain", func(p *domainAddPayload) { p.Domain = "shop.example.net" })
	bad("slot of another domain", func(p *domainAddPayload) { p.Slot = 1 })
	for name, payload := range cases {
		if _, err := addDomain(env, payload); err == nil {
			t.Errorf("%s accepted: %s", name, payload)
		}
	}
	if after := f.read(t, filepath.Join(nginxAvail, siteFile("shop"))); after != before {
		t.Fatal("a refused request changed the config")
	}
	// HTTPS off: refused (blog has no HTTPS).
	if _, err := addDomain(env, `{"name":"blog","slot":1,"domain":"blog.example.net","mode":"serve","www":false,"wildcard":false,"method":"http"}`); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("extra domain without HTTPS: %v", err)
	}
	// Another site can't take this site's extra domain.
	if _, err := SSLActions(env)["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"blog","www":false,"redirect":true,"hsts":false}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := addDomain(env, `{"name":"blog","slot":1,"domain":"shop.example.net","mode":"serve","www":false,"wildcard":false,"method":"http"}`); err == nil || !strings.Contains(err.Error(), "another site") {
		t.Fatalf("another site's extra domain: %v", err)
	}
	// The helper's own ceiling.
	rec, _ := env.readApp("shop")
	for i := len(rec.Domains); i < maxAppDomains; i++ {
		rec.Domains = append(rec.Domains, appDomain{Slot: 100 + i, Domain: "d" + strings.Repeat("x", i+1) + ".example.net", Mode: domainServe})
	}
	if err := env.saveApp(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := addDomain(env, domainOp(t, ok)); err == nil || !strings.Contains(err.Error(), "extra domains") {
		t.Fatalf("over the ceiling: %v", err)
	}
}

func TestDomainRemovePayload(t *testing.T) {
	_, env, _ := domainSys(t, stackNginx)
	for _, p := range []string{`{"name":"shop","slot":1}`, `{"name":"shop","slot":0,"domain":"a.example.net"}`, `{"name":"shop","slot":1,"domain":"*.example.net"}`,
		`{"name":"../x","slot":1,"domain":"a.example.net"}`, `{"name":"shop","slot":1,"domain":"a.example.net","extra":1}`} {
		if _, err := removeDomain(env, p); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
}

func TestDomainAddFailureLeavesNothing(t *testing.T) {
	f, env, failCert := domainSys(t, stackNginx)
	before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	*failCert = "servernest-shop_d1"
	_, err := addDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":false,"wildcard":false,"method":"http"}`)
	if err == nil || !strings.Contains(err.Error(), "shop.example.net") {
		t.Fatalf("certbot failure: %v", err)
	}
	if after := f.read(t, filepath.Join(nginxAvail, siteFile("shop"))); after != before {
		t.Fatalf("config not put back after a failed certificate:\n%s", after)
	}
	if rec, _ := env.readApp("shop"); len(rec.Domains) != 0 {
		t.Fatal("record changed")
	}

	// The certificate works but HTTPS does not answer: put back, and the new certificate goes.
	*failCert = ""
	env.TLSProbe = func(_ context.Context, domain string) error {
		if domain == "shop.example.net" {
			return errors.New("handshake failure")
		}
		return nil
	}
	f.calls = nil
	if _, err := addDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":false,"wildcard":false,"method":"http"}`); err == nil {
		t.Fatal("failed HTTPS check accepted")
	}
	if after := f.read(t, filepath.Join(nginxAvail, siteFile("shop"))); after != before {
		t.Fatal("config not put back after a failed HTTPS check")
	}
	if !contains(f.calls, "certbot delete --non-interactive --cert-name servernest-shop_d1") {
		t.Fatalf("new certificate kept: %v", f.calls)
	}
	if slices.Contains(f.calls, "certbot delete --non-interactive --cert-name servernest-shop") {
		t.Fatal("the main certificate must never be touched")
	}
}

func TestDomainDNSWildcard(t *testing.T) {
	f, env, _ := domainSys(t, stackNginx)
	sealed := sealToken(t, env, testCFToken)
	p := domainAddPayload{Name: "shop", Slot: 1, Domain: "shop.example.net", Mode: "serve", Wildcard: true, WWW: true, Method: "dns", Zone: "example.org", Sealed: sealed}
	if _, err := addDomain(env, domainOp(t, p)); err == nil || !strings.Contains(err.Error(), "zone") {
		t.Fatalf("domain outside the zone: %v", err)
	}
	p.Zone = "example.net"
	out, err := addDomain(env, domainOp(t, p))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), testCFToken) {
		t.Fatal("token in the result")
	}
	cb := lastCertbot(f)
	for _, want := range []string{"--authenticator dns-cloudflare", "--dns-cloudflare-credentials " + cfIniFile("shop_d1"), "-d shop.example.net -d *.shop.example.net", "--cert-name servernest-shop_d1 "} {
		if !strings.Contains(cb, want) {
			t.Errorf("certbot misses %q: %s", want, cb)
		}
	}
	if strings.Contains(strings.Join(f.calls, "\n"), testCFToken) {
		t.Fatal("token on a command line")
	}
	fi, err := os.Stat(filepath.Join(f.root, cfIniFile("shop_d1")))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file %v %v", fi, err)
	}
	if !strings.Contains(f.read(t, cfIniFile("shop_d1")), "dns_cloudflare_api_token = "+testCFToken) {
		t.Fatal("token file content")
	}
	if f.exists(cfIniFile("shop")) {
		t.Fatal("the main certificate uses the web check: it must not get a token file")
	}
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(site, "server_name shop.example.net *.shop.example.net;") {
		t.Fatalf("wildcard names missing:\n%s", extraBlocks(site))
	}
	st, err := SSLActions(env)["app.ssl.status"](context.Background(), phpOp("app.ssl.status", `{"name":"shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	if x := st.(map[string]any)["extra"].([]map[string]any); len(x) != 1 || x[0]["dns_credentials_missing"] != false {
		t.Fatalf("status %v", x)
	}
	// Removing deletes the token file with the certificate.
	if _, err := removeDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net"}`); err != nil {
		t.Fatal(err)
	}
	if f.exists(cfIniFile("shop_d1")) {
		t.Fatal("token file left after removal")
	}
}

// TestDomainApacheOrder: Apache takes the first vhost that matches in file
// order. An extra exact domain comes before the main vhost (which may hold a
// wildcard), a wildcard extra domain after it, and a wildcard anywhere moves the
// app's file behind every exact one (#224).
func TestDomainApacheOrder(t *testing.T) {
	f, env, _ := domainSys(t, stackApache)
	if _, err := addDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.net","mode":"redirect","www":true,"wildcard":false,"method":"http"}`); err != nil {
		t.Fatal(err)
	}
	conf := f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
	ex, main := strings.Index(conf, "ServerName shop.example.net"), strings.Index(conf, "ServerName shop.example.com")
	if ex < 0 || main < 0 || ex > main {
		t.Fatalf("extra exact vhost must come before the main one:\n%s", conf)
	}
	x := conf[strings.Index(conf, "# Extra domain"):main]
	if strings.Count(x, "RewriteRule ^ https://shop.example.com%{REQUEST_URI} [END,NE,R=permanent]") != 2 || strings.Contains(x, "SERVER_NAME") || strings.Contains(x, "HTTP_HOST") {
		t.Fatalf("redirect must go to the fixed main domain:\n%s", x)
	}
	if !strings.Contains(x, "SSLCertificateFile /etc/letsencrypt/live/servernest-shop_d1/fullchain.pem") || !strings.Contains(x, "ServerAlias www.shop.example.net") {
		t.Fatalf("extra vhost:\n%s", x)
	}

	sealed := sealToken(t, env, testCFToken)
	p := domainAddPayload{Name: "shop", Slot: 2, Domain: "shop.example.org", Mode: "serve", Wildcard: true, Method: "dns", Zone: "example.org", Sealed: sealed}
	if _, err := addDomain(env, domainOp(t, p)); err != nil {
		t.Fatal(err)
	}
	wild := wildFile("shop", 2) // *.shop.example.org
	for _, d := range []string{apacheAvail, apacheEnable} {
		if !f.exists(filepath.Join(d, siteFile("shop"))) || !f.exists(filepath.Join(d, wild)) {
			t.Fatalf("%s: a wildcard extra domain adds the wildcard file next to the exact one", d)
		}
	}
	// The exact names stay in the first file, the wildcard alone goes to the zz- file (servernest.io#285).
	conf = f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
	if hasWildName(conf) || !strings.Contains(conf, "ServerName shop.example.org") || !strings.Contains(conf, "ServerName shop.example.com") {
		t.Fatalf("exact file:\n%s", conf)
	}
	conf = f.read(t, filepath.Join(apacheAvail, wild))
	if !strings.Contains(conf, "ServerAlias *.shop.example.org") || strings.Contains(conf, "ServerName shop.example.com") ||
		!strings.Contains(conf, "SSLCertificateFile /etc/letsencrypt/live/servernest-shop_d2/fullchain.pem") {
		t.Fatalf("wildcard file:\n%s", conf)
	}
	// Back to exact names only: the normal file name again.
	if _, err := removeDomain(env, `{"name":"shop","slot":2,"domain":"shop.example.org"}`); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{apacheAvail, apacheEnable} {
		if !f.exists(filepath.Join(d, siteFile("shop"))) || f.exists(filepath.Join(d, wild)) {
			t.Fatalf("%s should hold only %s", d, siteFile("shop"))
		}
	}
}

// TestDomainCombinedBackends: on the combined stack Nginx holds the
// certificates and Apache (127.0.0.1) only needs the names that show the site.
func TestDomainCombinedBackends(t *testing.T) {
	f, env, _ := domainSys(t, stackCombined)
	for _, op := range []string{
		`{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":true,"wildcard":false,"method":"http"}`,
		`{"name":"shop","slot":2,"domain":"old-shop.example.org","mode":"redirect","www":false,"wildcard":false,"method":"http"}`,
	} {
		if _, err := addDomain(env, op); err != nil {
			t.Fatal(err)
		}
	}
	ap := f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
	if !strings.Contains(ap, "ServerAlias shop.example.net\n    ServerAlias www.shop.example.net") || strings.Contains(ap, "old-shop") || strings.Contains(ap, "SSLEngine") {
		t.Fatalf("combined Apache vhost:\n%s", ap)
	}
	ng := extraBlocks(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))))
	if !strings.Contains(ng, "proxy_pass http://"+apacheBackend) || !strings.Contains(ng, "ssl_certificate /etc/letsencrypt/live/servernest-shop_d2/") {
		t.Fatalf("combined Nginx extra blocks:\n%s", ng)
	}
	// Varnish's Nginx back end answers the names that show the site, never another app's.
	r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4",
		Domains: []appDomain{{Slot: 1, Domain: "shop.example.net", WWW: true, Mode: domainServe}, {Slot: 2, Domain: "old.example.org", Mode: domainRedirect}}}
	if b := nginxBackend(r); !strings.Contains(b, "server_name shop.example.com www.shop.example.com shop.example.net www.shop.example.net;") || strings.Contains(b, "old.example.org") {
		t.Fatalf("back end names:\n%s", b)
	}
}

// TestDomainPendingAnswersOnlyChecks: while the first certificate is requested,
// port 80 answers the certificate check for the new domain and nothing else.
func TestDomainPendingAnswersOnlyChecks(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", SSL: &appSSL{Redirect: true},
		Domains: []appDomain{{Slot: 1, Domain: "shop.example.net", Mode: domainServe, pending: true}}}
	x := extraBlocks(siteConfig(r, false))
	if strings.Contains(x, "443") || strings.Contains(x, "fastcgi_pass") || !strings.Contains(x, "acme-challenge") || !strings.Contains(x, "return 404;") {
		t.Fatalf("pending nginx block:\n%s", x)
	}
	ap, _ := apacheVhost(stackApache, r, false)
	px := ap[strings.Index(ap, "# Extra domain"):strings.Index(ap, "ServerName shop.example.com")]
	if strings.Contains(px, "*:443") || strings.Contains(px, "DocumentRoot") || !strings.Contains(px, "R=404") {
		t.Fatalf("pending Apache vhost:\n%s", px)
	}
	if slices.Contains(serveNames(r), "shop.example.net") {
		t.Fatal("a pending domain must not reach the back ends")
	}
	// Records written by older agents have no domains: nothing changes for them.
	r.Domains = nil
	if extraBlocks(siteConfig(r, false)) != "" || strings.Contains(exactVhost(stackApache, r), "Extra domain") {
		t.Fatal("extra blocks without extra domains")
	}
}

func FuzzDomainPayload(f *testing.F) {
	for _, s := range []string{"shop.example.net", "*.example.net", "a.b", "xn--brnd-moa.al", "a..b.com", "a.example.net;", "A.example.net", "a.example.net\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, d string) {
		p := domainAddPayload{Name: "shop", Slot: 1, Domain: d, Mode: domainRedirect, Method: "http"}
		if checkDomainPayload(p) != nil {
			return
		}
		if strings.ContainsAny(d, " \t\r\n;{}$\"'*/\\%") || len(d) > 253 {
			t.Fatalf("accepted %q", d)
		}
		r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "static", SSL: &appSSL{Redirect: true},
			Domains: []appDomain{{Slot: 1, Domain: d, Mode: domainRedirect}}}
		x := extraBlocks(siteConfig(r, false))
		if strings.Count(x, "server {") != 2 || strings.Count(x, "return 301 https://shop.example.com$request_uri;") != 2 {
			t.Fatalf("config for %q:\n%s", d, x)
		}
	})
}

// Extra domains on the Red Hat family and openSUSE (servernest.io#284): both
// actions run there (they were refused as "not available"), the web check sets
// the SELinux labels and, on openSUSE, the renewal timer, as app.ssl.enable does,
// and the DNS check is refused before anything changes.
func TestDomainAddRedHatAndSUSE(t *testing.T) {
	for name, list := range map[string]map[string]bool{"dnf": previewActions, "openSUSE": suseActions} {
		for _, a := range []string{"app.domain.add", "app.domain.remove"} {
			if !list[a] {
				t.Errorf("%s: %s should be allowed", name, a)
			}
		}
	}
	for _, suse := range []bool{false, true} {
		t.Run(map[bool]string{false: "rocky", true: "opensuse"}[suse], func(t *testing.T) {
			f, env, _ := domainSys(t, stackNginx)
			h := SSLActions(env)
			if suse {
				LimitToSUSE(h)
			} else {
				LimitToPreview(h)
			}
			oldR, oldS := rhelLayout, suseLayout
			t.Cleanup(func() { rhelLayout, suseLayout = oldR, oldS })
			rhelLayout, suseLayout = true, suse
			add := func(p string) (any, error) {
				return h["app.domain.add"](context.Background(), phpOp("app.domain.add", p))
			}

			calls := len(f.calls)
			_, err := add(`{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":false,"wildcard":false,"method":"dns","zone":"example.net","sealed_secret":"x"}`)
			if !errors.Is(err, errDNSCheckOS) {
				t.Fatalf("DNS check: got %v", err)
			}
			if got := strings.Join(f.calls[calls:], "\n"); strings.Contains(got, "certbot") || strings.Contains(got, "install") {
				t.Fatalf("a refused DNS check ran:\n%s", got)
			}

			calls = len(f.calls)
			if _, err := add(`{"name":"shop","slot":1,"domain":"shop.example.net","mode":"serve","www":false,"wildcard":false,"method":"http"}`); err != nil {
				t.Fatal(err)
			}
			all := strings.Join(f.calls[calls:], "\n")
			for _, want := range []string{"semanage fcontext -a -e /usr/share/nginx/html " + acmeRoot, "restorecon -R " + acmeRoot,
				"certbot certonly --webroot", "systemctl enable --now " + certbotTimer()} {
				if !strings.Contains(all, want) {
					t.Errorf("missing %q in:\n%s", want, all)
				}
			}
			if _, err := os.Stat(filepath.Join(f.root, "etc/systemd/system", suseRenewTimer)); (err == nil) != suse {
				t.Errorf("openSUSE renewal timer written=%v, want %v", err == nil, suse)
			}
			if _, err := h["app.domain.remove"](context.Background(), phpOp("app.domain.remove", `{"name":"shop","slot":1,"domain":"shop.example.net"}`)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// exactVhost is the app's Apache file with its exact names.
func exactVhost(stack string, r appRecord) string {
	ex, _ := apacheVhost(stack, r, false)
	return ex
}

// apacheFirstVhost picks the vhost Apache would use for host on port, as Apache
// does it: the enabled files in name order, the vhosts in file order, the first
// whose ServerName or ServerAlias matches (a "*" matches any characters).
// It returns the file and that vhost's ServerName.
func apacheFirstVhost(t *testing.T, root, port, host string) (file, name string) {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(root, apacheEnable))
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range ents {
		b, err := os.ReadFile(filepath.Join(root, apacheAvail, en.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, vh := range strings.Split(string(b), "<VirtualHost ")[1:] {
			addr := "*:" + port
			if strings.Contains(port, ":") {
				addr = port // a full address, such as the combined stack's back end
			}
			if !strings.HasPrefix(vh, addr+">") {
				continue
			}
			var sn string
			for _, l := range strings.Split(vh[:strings.Index(vh, "</VirtualHost>")], "\n") {
				f := strings.Fields(l)
				if len(f) != 2 || (f[0] != "ServerName" && f[0] != "ServerAlias") {
					continue
				}
				if f[0] == "ServerName" {
					sn = f[1]
				}
				if ok, _ := filepath.Match(f[1], host); ok {
					return en.Name(), sn
				}
			}
		}
	}
	return "", ""
}

// TestApacheExactBeforeAnyWildcard (servernest.io#285): an app with any wildcard
// used to have one zz- file with its exact names too, so another app's earlier
// zz- file with *.example.org caught shop.example.org. Every exact name now
// loads before every wildcard, whatever the app names.
func TestApacheExactBeforeAnyWildcard(t *testing.T) {
	f, env, _ := domainSys(t, stackApache)
	// "aaa" sorts before "shop" and has *.example.org.
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"aaa","domain":"example.org","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	p := sslDNSPayload{Name: "aaa", Zone: "example.org", Wildcard: true, Redirect: true, Sealed: sealToken(t, env, testCFToken)}
	if _, err := SSLActions(env)["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
		t.Fatal(err)
	}
	// shop gets an exact name under that wildcard, and a wildcard of its own.
	if _, err := addDomain(env, `{"name":"shop","slot":1,"domain":"shop.example.org","mode":"serve","www":false,"wildcard":false,"method":"http"}`); err != nil {
		t.Fatal(err)
	}
	w := domainAddPayload{Name: "shop", Slot: 2, Domain: "example.net", Mode: "serve", Wildcard: true, Method: "dns", Zone: "example.net", Sealed: sealToken(t, env, testCFToken)}
	if _, err := addDomain(env, domainOp(t, w)); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ host, file, name string }{
		{"shop.example.org", siteFile("shop"), "shop.example.org"}, // the bug: was caught by aaa's *.example.org
		{"example.org", siteFile("aaa"), "example.org"},
		{"x.example.org", wildFile("aaa", 1), "example.org"},
		{"shop.example.com", siteFile("shop"), "shop.example.com"},
		{"www.shop.example.com", siteFile("shop"), "shop.example.com"},
		{"example.net", siteFile("shop"), "example.net"},
		{"a.example.net", wildFile("shop", 1), "example.net"},
	}
	for _, port := range []string{"80", "443"} {
		for _, tc := range cases {
			file, name := apacheFirstVhost(t, f.root, port, tc.host)
			if file != tc.file || name != tc.name {
				t.Errorf("port %s, %s: answered by %s (%s), want %s (%s)", port, tc.host, file, name, tc.file, tc.name)
			}
		}
	}
	for _, n := range []string{siteFile("aaa"), siteFile("shop")} {
		if hasWildName(f.read(t, filepath.Join(apacheAvail, n))) {
			t.Errorf("%s holds a wildcard", n)
		}
	}
	// Without its wildcard, shop is back to one file; aaa keeps both.
	if _, err := removeDomain(env, `{"name":"shop","slot":2,"domain":"example.net"}`); err != nil {
		t.Fatal(err)
	}
	if f.exists(filepath.Join(apacheEnable, wildFile("shop", 1))) || f.exists(filepath.Join(apacheAvail, wildFile("shop", 1))) {
		t.Fatal("shop's wildcard file stayed")
	}
	if file, _ := apacheFirstVhost(t, f.root, "443", "shop.example.org"); file != siteFile("shop") {
		t.Fatalf("shop.example.org answered by %s", file)
	}
}

// TestApacheNestedWildcardsLongestFirst: one app's wildcards of different depths
// go to different files, and the deeper one's file loads first, as Nginx would
// choose it (servernest.io#296).
func TestApacheNestedWildcardsLongestFirst(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "example.com", Runtime: "static", SSL: &appSSL{Wildcard: true, Redirect: true},
		Domains: []appDomain{{Slot: 1, Domain: "eu.example.com", Mode: domainRedirect, Wildcard: true, Method: methodDNSCloudflare}}}
	ex, wild := apacheVhost(stackApache, r, false)
	if hasWildName(ex) || !strings.Contains(ex, "ServerName eu.example.com") {
		t.Fatalf("exact file:\n%s", ex)
	}
	if len(wild) != 2 || !strings.Contains(wild[2], "ServerAlias *.eu.example.com") || strings.Contains(wild[2], "ServerAlias *.example.com") ||
		!strings.Contains(wild[1], "ServerAlias *.example.com") || strings.Contains(wild[1], "*.eu.example.com") {
		t.Fatalf("one file per depth expected: %v", wild)
	}
	for d, c := range wild {
		if !strings.HasPrefix(c, "# Managed by ServerNest.") {
			t.Errorf("depth %d file has no header:\n%s", d, c)
		}
	}
	if wildFile("shop", 2) >= wildFile("shop", 1) {
		t.Fatalf("%s must sort before %s", wildFile("shop", 2), wildFile("shop", 1))
	}
}

// TestApacheDeeperWildcardOfAnotherSite (servernest.io#296): "aaa" sorts first and
// has *.example.com, "shop" has *.shop.example.com. On Apache, x.shop.example.com
// must reach shop, as on Nginx, whatever the site names; on every stack with Apache.
func TestApacheDeeperWildcardOfAnotherSite(t *testing.T) {
	for _, stack := range []string{stackApache, stackCombined} {
		t.Run(stack, func(t *testing.T) {
			f, env, _ := domainSys(t, stack)
			if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"aaa","domain":"example.com","runtime":"php"}`)); err != nil {
				t.Fatal(err)
			}
			p := sslDNSPayload{Name: "aaa", Zone: "example.com", Wildcard: true, Redirect: true, Sealed: sealToken(t, env, testCFToken)}
			if _, err := SSLActions(env)["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
				t.Fatal(err)
			}
			// shop (main domain shop.example.com) gets *.eu.shop.example.com, under aaa's *.example.com.
			w := domainAddPayload{Name: "shop", Slot: 1, Domain: "eu.shop.example.com", Mode: "serve", Wildcard: true, Method: "dns", Zone: "example.com", Sealed: sealToken(t, env, testCFToken)}
			if _, err := addDomain(env, domainOp(t, w)); err != nil {
				t.Fatal(err)
			}
			ports := []string{"80", "443"}
			if stack == stackCombined {
				ports = []string{apacheBackend} // Apache only answers Nginx there, and picks the vhost the same way
			}
			cases := []struct{ host, file string }{
				{"x.eu.shop.example.com", wildFile("shop", 3)}, // the bug: aaa's *.example.com loaded first
				{"x.example.com", wildFile("aaa", 1)},
				{"eu.shop.example.com", siteFile("shop")},
				{"example.com", siteFile("aaa")},
			}
			for _, port := range ports {
				for _, tc := range cases {
					if file, _ := apacheFirstVhost(t, f.root, port, tc.host); file != tc.file {
						t.Errorf("port %s, %s: answered by %s, want %s", port, tc.host, file, tc.file)
					}
				}
			}
		})
	}
}

// TestRepairApacheSplit: an app written by an older agent has one zz- file with
// its exact names too; the helper's start-up repair splits it (servernest.io#285).
func TestRepairApacheSplit(t *testing.T) {
	f, env, _ := domainSys(t, stackApache)
	w := domainAddPayload{Name: "shop", Slot: 1, Domain: "example.net", Mode: "serve", Wildcard: true, Method: "dns", Zone: "example.net", Sealed: sealToken(t, env, testCFToken)}
	if _, err := addDomain(env, domainOp(t, w)); err != nil {
		t.Fatal(err)
	}
	// The old layout: everything in zz-servernest-shop.conf.
	exact, wild, legacy := siteFile("shop"), wildFile("shop", 1), legacyWildFile("shop")
	old := f.read(t, filepath.Join(apacheAvail, exact)) + f.read(t, filepath.Join(apacheAvail, wild))
	for _, n := range []string{exact, wild} {
		for _, d := range []string{apacheEnable, apacheAvail} {
			if err := os.Remove(filepath.Join(f.root, d, n)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(f.root, apacheAvail, legacy), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(apacheAvail, legacy), filepath.Join(f.root, apacheEnable, legacy)); err != nil {
		t.Fatal(err)
	}
	calls := len(f.calls)
	if err := env.RepairApacheSplit(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{apacheAvail, apacheEnable} {
		if !f.exists(filepath.Join(d, exact)) || !f.exists(filepath.Join(d, wild)) {
			t.Fatalf("%s: both files expected after the repair", d)
		}
		if f.exists(filepath.Join(d, legacy)) {
			t.Fatalf("%s: the old single wildcard file stayed", d)
		}
	}
	if c := f.read(t, filepath.Join(apacheAvail, wild)); strings.Contains(c, "ServerName shop.example.com") {
		t.Fatalf("exact names left in the wildcard file:\n%s", c)
	}
	all := strings.Join(f.calls[calls:], "\n")
	if !strings.Contains(all, "apache2ctl configtest") || !strings.Contains(all, "systemctl reload apache2") {
		t.Fatalf("the repair must test and reload:\n%s", all)
	}
	// Nothing to do the second time.
	calls = len(f.calls)
	if err := env.RepairApacheSplit(context.Background()); err != nil || len(f.calls) != calls {
		t.Fatalf("second repair: %v, calls %v", err, f.calls[calls:])
	}
}

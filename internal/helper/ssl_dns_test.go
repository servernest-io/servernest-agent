// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

const testCFToken = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-xy"

// dnsSys is sslSys plus a renewal file that names the check certbot used.
func dnsSys(t *testing.T, certbotOut string, fail bool) (*fakeSys, *AppEnv) {
	t.Helper()
	f, env := sslSys(t, certbotOut, fail)
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := inner(ctx, name, args...)
		if name == "certbot" && args[0] == "certonly" && err == nil {
			auth := "webroot"
			for i, a := range args {
				if a == "--authenticator" {
					auth = args[i+1]
				}
			}
			_ = os.WriteFile(filepath.Join(f.root, letsencrypt, "renewal", "servernest-shop.conf"), []byte("[renewalparams]\nauthenticator = "+auth+"\n"), 0o644)
		}
		return out, err
	}
	return f, env
}

// sealToken seals a token to the helper's key, as the API does with the key from app.ssl.key.
func sealToken(t *testing.T, env *AppEnv, token string) string {
	t.Helper()
	out, err := SSLActions(env)["app.ssl.key"](context.Background(), phpOp("app.ssl.key", `{"name":"shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
	if err != nil || len(raw) != 32 {
		t.Fatalf("public key %v %d", err, len(raw))
	}
	var pub [32]byte
	copy(pub[:], raw)
	sealed, err := box.SealAnonymous(nil, []byte(token), &pub, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sealed)
}

func dnsOp(t *testing.T, p sslDNSPayload) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lastCertbot(f *fakeSys) string {
	cb := ""
	for _, c := range f.calls {
		if strings.HasPrefix(c, "certbot certonly") {
			cb = c
		}
	}
	return cb
}

func TestSSLDNSWildcard(t *testing.T) {
	f, env := dnsSys(t, "", false)
	h := SSLActions(env)
	sealed := sealToken(t, env, testCFToken)
	out, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, sslDNSPayload{
		Name: "shop", Zone: "example.com", Wildcard: true, WWW: true, Redirect: true, HSTS: false, Sealed: sealed}))))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["method"] != methodDNSCloudflare || m["wildcard"] != true || len(m["domains"].([]string)) != 2 {
		t.Fatalf("result %v", m)
	}
	cb := lastCertbot(f)
	for _, want := range []string{"--authenticator dns-cloudflare", "--dns-cloudflare-credentials /var/lib/servernest-helper/dns/servernest-shop.ini",
		"--dns-cloudflare-propagation-seconds 30", "--cert-name servernest-shop", "-d shop.example.com -d *.shop.example.com", "--keep-until-expiring"} {
		if !strings.Contains(cb, want) {
			t.Errorf("certbot misses %q: %s", want, cb)
		}
	}
	if strings.Contains(cb, "www.shop") || strings.Contains(cb, "--webroot") {
		t.Errorf("wildcard certificate should not use the web check or list www: %s", cb)
	}
	// The token is never on a command line.
	for _, c := range f.calls {
		if strings.Contains(c, testCFToken) {
			t.Fatalf("token in a command: %s", c)
		}
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "apt-get install -y --no-install-recommends certbot python3-certbot-dns-cloudflare") {
		t.Error("Cloudflare plugin not installed")
	}
	// Token file: root only, 0600 in a 0700 folder.
	cred := filepath.Join(f.root, cfIniFile("shop"))
	st, err := os.Stat(cred)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v %v", st, err)
	}
	if dst, _ := os.Stat(filepath.Dir(cred)); dst.Mode().Perm() != 0o700 {
		t.Fatalf("token folder mode %v", dst.Mode())
	}
	if !strings.Contains(f.read(t, cfIniFile("shop")), "dns_cloudflare_api_token = "+testCFToken+"\n") {
		t.Fatal("token file content")
	}
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(site, "server_name shop.example.com *.shop.example.com;") || !strings.Contains(site, "listen 443 ssl;") {
		t.Fatalf("site:\n%s", site)
	}
	rec, _ := env.readApp("shop")
	if rec.SSL == nil || rec.SSL.Method != methodDNSCloudflare || !rec.SSL.Wildcard {
		t.Fatalf("record %+v", rec.SSL)
	}

	// Status reports the method.
	st2, err := h["app.ssl.status"](context.Background(), phpOp("app.ssl.status", `{"name":"shop"}`))
	if err != nil || st2.(map[string]any)["method"] != methodDNSCloudflare {
		t.Fatalf("status %v %v", st2, err)
	}

	// Turning HTTPS off deletes the token from the server.
	if _, err := h["app.ssl.disable"](context.Background(), phpOp("app.ssl.disable", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(cfIniFile("shop")) {
		t.Fatal("token file left after turning HTTPS off")
	}
}

func TestSSLDNSSwitchMethods(t *testing.T) {
	f, env := dnsSys(t, "", false)
	h := SSLActions(env)
	// Web check first.
	if _, err := h["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":false,"redirect":true,"hsts":false}`)); err != nil {
		t.Fatal(err)
	}
	// Same names through the DNS check: a new certificate, so renewals use DNS.
	p := sslDNSPayload{Name: "shop", Zone: "shop.example.com", Redirect: true, Sealed: sealToken(t, env, testCFToken)}
	if _, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
		t.Fatal(err)
	}
	if cb := lastCertbot(f); !strings.Contains(cb, "--force-renewal") || strings.Contains(cb, "--keep-until-expiring") {
		t.Fatalf("switch to DNS must renew: %s", cb)
	}
	// A replaced token: same method and names, the certificate is kept and only the file changes.
	other := strings.Repeat("Z", 40)
	p.Sealed = sealToken(t, env, other)
	if _, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
		t.Fatal(err)
	}
	if cb := lastCertbot(f); !strings.Contains(cb, "--keep-until-expiring") {
		t.Fatalf("replaced token should keep the certificate: %s", cb)
	}
	if !strings.Contains(f.read(t, cfIniFile("shop")), other) {
		t.Fatal("token file not replaced")
	}
	// Back to the web check: a new certificate, and the token leaves the server.
	if _, err := h["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":false,"redirect":true,"hsts":false}`)); err != nil {
		t.Fatal(err)
	}
	if cb := lastCertbot(f); !strings.Contains(cb, "--webroot") || !strings.Contains(cb, "--force-renewal") {
		t.Fatalf("switch back must renew with the web check: %s", cb)
	}
	if f.exists(cfIniFile("shop")) {
		t.Fatal("token file left after switching to the web check")
	}
	rec, _ := env.readApp("shop")
	if rec.SSL == nil || rec.SSL.Method != "" || rec.SSL.Wildcard {
		t.Fatalf("record %+v", rec.SSL)
	}
}

func TestSSLDNSRefusals(t *testing.T) {
	f, env := dnsSys(t, "", false)
	h := SSLActions(env)
	good := sealToken(t, env, testCFToken)
	otherPub, _, _ := box.GenerateKey(rand.Reader)
	foreign, _ := box.SealAnonymous(nil, []byte(testCFToken), otherPub, rand.Reader)
	badTok, _ := box.SealAnonymous(nil, []byte("short"), mustPub(t, env), rand.Reader)
	// 40 characters, like a real token, with a line break inside: refused for the line break, not the length.
	nl := testCFToken[:20] + "\n" + testCFToken[21:]
	if len(nl) != 40 {
		t.Fatalf("newline token is %d characters", len(nl))
	}
	newline, _ := box.SealAnonymous(nil, []byte(nl), mustPub(t, env), rand.Reader)
	cases := []struct {
		name string
		p    string
		want string
	}{
		{"wrong zone", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "example.org", Redirect: true, Sealed: good})), "not in the token's Cloudflare zone"},
		{"look-alike zone", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "op.example.com", Redirect: true, Sealed: good})), "not in the token's Cloudflare zone"},
		{"bad zone", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "../etc", Redirect: true, Sealed: good})), "not in the token's Cloudflare zone"},
		{"sealed to another server", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: base64.StdEncoding.EncodeToString(foreign)})), "could not be opened"},
		{"not base64", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: "%%%"})), "invalid sealed token"},
		{"short token", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: base64.StdEncoding.EncodeToString(badTok)})), "not valid"},
		{"token with a new line", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: base64.StdEncoding.EncodeToString(newline)})), "not valid"},
		{"hsts without redirect", string(dnsOp(t, sslDNSPayload{Name: "shop", Zone: "example.com", HSTS: true, Sealed: good})), "HSTS needs"},
		{"unknown app", string(dnsOp(t, sslDNSPayload{Name: "nope", Zone: "example.com", Redirect: true, Sealed: good})), "no app with this name"},
		{"bad app name", string(dnsOp(t, sslDNSPayload{Name: "../x", Zone: "example.com", Redirect: true, Sealed: good})), "unknown app"},
		{"unknown field", `{"name":"shop","zone":"example.com","sealed_secret":"","token":"x"}`, "invalid options"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", tc.p))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("app.ssl.dns(%s) = %v, want error with %q", tc.name, err, tc.want)
			}
		})
	}
	if lastCertbot(f) != "" || f.exists(cfIniFile("shop")) {
		t.Fatal("a refused request ran certbot or wrote a token")
	}
	if _, err := h["app.ssl.key"](context.Background(), phpOp("app.ssl.key", `{"name":"../x"}`)); err == nil {
		t.Fatal("bad name accepted by app.ssl.key")
	}
}

func mustPub(t *testing.T, env *AppEnv) *[32]byte {
	t.Helper()
	pub, _, err := env.boxKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestSSLDNSFailureKeepsSiteAndHidesToken(t *testing.T) {
	out := fmt.Sprintf("Encountered error adding TXT record: 10000 Authentication error (token %s)\n", testCFToken)
	f, env := dnsSys(t, out, true)
	before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	p := sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: sealToken(t, env, testCFToken)}
	_, err := SSLActions(env)["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p))))
	if err == nil || !strings.Contains(err.Error(), "Cloudflare refused the token") {
		t.Fatalf("error: %v", err)
	}
	if strings.Contains(err.Error(), testCFToken) {
		t.Fatal("token in the error")
	}
	if f.read(t, filepath.Join(nginxAvail, siteFile("shop"))) != before {
		t.Fatal("site changed")
	}
	if f.exists(cfIniFile("shop")) {
		t.Fatal("new token left on the server after a failure")
	}
	if rec, _ := env.readApp("shop"); rec.SSL != nil {
		t.Fatal("record changed")
	}
}

func TestSSLDNSWildcardRefusesPageCache(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", Varnish: &appVarnish{MemoryMB: 128, TTLSeconds: 120},
		SSL: &appSSL{Wildcard: true, Redirect: true}}
	if _, err := varnishVCL(r, stackNginx); err == nil || !strings.Contains(err.Error(), "all subdomains") {
		t.Fatalf("varnishVCL with a wildcard certificate = %v, want a refusal", err)
	}
	r.SSL.Wildcard = false
	if _, err := varnishVCL(r, stackNginx); err != nil {
		t.Fatalf("varnishVCL without wildcard = %v", err)
	}
}

func TestSSLExtraNames(t *testing.T) {
	cases := []struct {
		ssl  *appSSL
		want string
	}{
		{nil, ""},
		{&appSSL{}, ""},
		{&appSSL{WWW: true}, "www.a.example.com"},
		{&appSSL{WWW: true, Wildcard: true}, "*.a.example.com"},
	}
	for _, tc := range cases {
		if got := strings.Join(tc.ssl.extraNames("a.example.com"), " "); got != tc.want {
			t.Errorf("extraNames(%+v) = %q, want %q", tc.ssl, got, tc.want)
		}
	}
	r := appRecord{Name: "a1x", Domain: "a.example.com", Runtime: "static", SSL: &appSSL{Wildcard: true, Redirect: true}}
	// The exact name and the wildcard go to separate files (servernest.io#285).
	// *.a.example.com has depth 2 (servernest.io#296).
	if ex, wild := apacheVhost(stackApache, r, false); hasWildName(ex) || len(wild) != 1 || !strings.Contains(wild[2], "ServerAlias *.a.example.com") ||
		strings.Contains(ex+wild[2], "ServerAlias www.") || !strings.Contains(ex, "ServerName a.example.com") {
		t.Errorf("apache names:\n%s\n---\n%v", ex, wild)
	}
}

func TestCloudflareHint(t *testing.T) {
	cases := map[string]string{
		"Error determining zone_id: 6003 Invalid request headers": "refused the token",
		"Unable to determine zone_id for shop.example.com":        "did not find this domain",
		"Encountered error adding TXT record: 1003":               "could not be added",
		"Incorrect TXT record \"x\" found at _acme-challenge":     "did not see the DNS record",
		"Some other failure": "",
	}
	for in, want := range cases {
		got := cloudflareHint(in)
		if (want == "" && got != "") || !strings.Contains(got, want) {
			t.Errorf("cloudflareHint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInZone(t *testing.T) {
	cases := []struct {
		domain, zone string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"shop.example.com", "example.com", true},
		{"shopexample.com", "example.com", false},
		{"example.com", "shop.example.com", false},
		{"example.com", "", false},
		{"example.com", "com", false},
		{"a.example.com", ".example.com", false},
	}
	for _, tc := range cases {
		if got := inZone(tc.domain, tc.zone); got != tc.want {
			t.Errorf("inZone(%q, %q) = %v, want %v", tc.domain, tc.zone, got, tc.want)
		}
	}
}

func FuzzCloudflareToken(f *testing.F) {
	seed(f, testCFToken, strings.Repeat("a", 32), strings.Repeat("a", 201))
	f.Fuzz(func(t *testing.T, s string) {
		if !cfTokenRe.MatchString(s) {
			return
		}
		// Anything accepted goes on one ini line: no line breaks, spaces, "=", "#" or ";".
		if strings.ContainsAny(s, "\r\n\x00 =#;\t") || len(s) < 32 || len(s) > 200 {
			t.Fatalf("accepted %q", s)
		}
	})
}

// The Cloudflare plugin path and package are the Debian/Ubuntu ones, so the DNS check
// stays off on dnf and openSUSE servers until it is built and tested there.
func TestSSLDNSOnlyOnAPTSystems(t *testing.T) {
	for _, a := range []string{"app.ssl.key", "app.ssl.dns"} {
		if previewActions[a] || suseActions[a] {
			t.Errorf("%s should not be allowed on dnf or openSUSE yet", a)
		}
	}
}

// TestSSLDNSWildcardApacheOrder: Apache takes the first vhost that matches, in
// file order, so a wildcard site's file must sort after every exact one, or
// *.shop.example.com would catch zeta.shop.example.com of another app (#224).
// Nginx always prefers an exact server_name over a wildcard, so its names stay.
func TestSSLDNSWildcardApacheOrder(t *testing.T) {
	probeSettle = 0
	f, env := dnsSys(t, "", false)
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := base(ctx, name, args...)
		if name == "apt-get" && len(args) > 0 && args[0] == "install" && strings.Contains(strings.Join(args, " "), "apache2") {
			for _, d := range []string{apacheAvail, apacheEnable, apacheConfAvail, apacheConfEnable, "/etc/apache2/mods-enabled"} {
				_ = os.MkdirAll(filepath.Join(f.root, d), 0o755)
			}
			_ = os.WriteFile(filepath.Join(f.root, apacheBin), nil, 0o755)
		}
		return out, err
	}
	setStack(t, env, stackApache)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"zeta","domain":"zeta.shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	h := SSLActions(env)
	p := sslDNSPayload{Name: "shop", Zone: "example.com", Wildcard: true, Redirect: true, Sealed: sealToken(t, env, testCFToken)}
	if _, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
		t.Fatal(err)
	}
	wild := wildFile("shop", 2) // *.shop.example.com
	if !strings.Contains(f.read(t, filepath.Join(apacheAvail, wild)), "ServerAlias *.shop.example.com") {
		t.Fatal("wildcard vhost missing its alias")
	}
	if l, err := os.Readlink(filepath.Join(f.root, apacheEnable, wild)); err != nil || l != filepath.Join(apacheAvail, wild) {
		t.Fatalf("wildcard vhost not enabled: %q %v", l, err)
	}
	// The exact name stays in servernest-shop.conf; only the wildcard is in the zz- file (servernest.io#285).
	for _, d := range []string{apacheAvail, apacheEnable} {
		if !f.exists(filepath.Join(d, siteFile("shop"))) {
			t.Fatalf("exact vhost file missing in %s", d)
		}
	}
	if c := f.read(t, filepath.Join(apacheAvail, siteFile("shop"))); hasWildName(c) {
		t.Fatalf("a wildcard in the exact file:\n%s", c)
	}
	// Apache reads sites-enabled in name order: zeta's exact vhost must come first.
	ents, err := os.ReadDir(filepath.Join(f.root, apacheEnable))
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "-zeta.conf") || strings.HasSuffix(e.Name(), "-shop.conf") {
			order = append(order, e.Name())
		}
	}
	if strings.Join(order, ",") != siteFile("shop")+","+siteFile("zeta")+","+wild {
		t.Fatalf("sites-enabled order %v: the exact vhost must load before the wildcard", order)
	}

	// Back to the web check (no wildcard): the file takes its normal name again.
	if _, err := h["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":false,"redirect":true,"hsts":false}`)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{apacheAvail, apacheEnable} {
		if !f.exists(filepath.Join(d, siteFile("shop"))) || f.exists(filepath.Join(d, wild)) {
			t.Fatalf("after turning the wildcard off, %s should hold only %s", d, siteFile("shop"))
		}
	}

	// Removing the app removes the wildcard file too.
	if _, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
		t.Fatal(err)
	}
	if _, err := AppActions(env)["app.delete"](context.Background(), appOp(`{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(filepath.Join(apacheAvail, wild)) || f.exists(filepath.Join(apacheEnable, wild)) {
		t.Fatal("wildcard vhost left after the app was removed")
	}
}

// TestSSLDNSMovesOldTokenFile: earlier builds kept the token in /etc/servernest,
// which the installer removes on a reinstall. It moves to the helper's state
// folder, and certbot's renewal file follows. A missing file is reported.
func TestSSLDNSMovesOldTokenFile(t *testing.T) {
	f, env := dnsSys(t, "", false)
	h := SSLActions(env)
	p := sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: sealToken(t, env, testCFToken)}
	if _, err := h["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err != nil {
		t.Fatal(err)
	}
	// Put things back as an earlier build left them.
	content := f.read(t, cfIniFile("shop"))
	_ = os.Remove(filepath.Join(f.root, cfIniFile("shop")))
	_ = os.MkdirAll(filepath.Join(f.root, cfOldIniDir), 0o700)
	if err := os.WriteFile(filepath.Join(f.root, cfOldIniFile("shop")), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	renewal := filepath.Join(letsencrypt, "renewal", certName("shop")+".conf")
	_ = os.WriteFile(filepath.Join(f.root, renewal), []byte("[renewalparams]\nauthenticator = dns-cloudflare\ndns_cloudflare_credentials = "+cfOldIniFile("shop")+"\n"), 0o644)

	st, err := h["app.ssl.status"](context.Background(), phpOp("app.ssl.status", `{"name":"shop"}`))
	if err != nil || st.(map[string]any)["dns_credentials_missing"] != false {
		t.Fatalf("status %v %v", st, err)
	}
	if f.exists(cfOldIniFile("shop")) || f.read(t, cfIniFile("shop")) != content {
		t.Fatal("token file not moved to the helper's state folder")
	}
	if fi, err := os.Stat(filepath.Join(f.root, cfIniFile("shop"))); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("moved token file mode %v %v", fi, err)
	}
	if r := f.read(t, renewal); !strings.Contains(r, "dns_cloudflare_credentials = "+cfIniFile("shop")+"\n") || strings.Contains(r, cfOldIniDir) {
		t.Fatalf("renewal file still points at the old place:\n%s", r)
	}

	// The file is gone: status says renewals will fail.
	_ = os.Remove(filepath.Join(f.root, cfIniFile("shop")))
	st, err = h["app.ssl.status"](context.Background(), phpOp("app.ssl.status", `{"name":"shop"}`))
	if err != nil || st.(map[string]any)["dns_credentials_missing"] != true {
		t.Fatalf("status with the token file gone %v %v", st, err)
	}
}

// TestSSLDNSHidesPiecesOfTheToken: a tool may print part of the token (cut,
// wrapped or quoted). No piece of 16 or more characters reaches the error, and
// for Cloudflare's errors only the plain hint is kept.
func TestSSLDNSHidesPiecesOfTheToken(t *testing.T) {
	for _, out := range []string{
		"Error: 10000 Authentication error for token " + testCFToken[:30] + "...\n",
		"Error determining zone_id: 9109 Invalid access token " + testCFToken[5:25] + " | " + testCFToken[22:] + "\n",
		"Detail: something with " + testCFToken[10:] + "\n",
	} {
		_, env := dnsSys(t, out, true)
		p := sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: sealToken(t, env, testCFToken)}
		_, err := SSLActions(env)["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p))))
		if err == nil {
			t.Fatal("certbot failed but the action did not")
		}
		for i := 0; i+minTokenPiece <= len(testCFToken); i++ {
			if strings.Contains(err.Error(), testCFToken[i:i+minTokenPiece]) {
				t.Fatalf("a piece of the token is in the error: %v", err)
			}
		}
	}
	// Cloudflare's errors: the hint only, not certbot's text.
	if got := dnsCertbotError("Error determining zone_id: 9109 Invalid access token. Detail: x y z\n", testCFToken); strings.Contains(got, "zone_id") || strings.Contains(got, "x y z") {
		t.Fatalf("certbot's own text kept for a Cloudflare error: %q", got)
	}
	// Short pieces (an ordinary word that happens to be in the token) stay.
	if got := scrubToken("see AbCdEf here", testCFToken); got != "see AbCdEf here" {
		t.Fatalf("scrubToken changed ordinary text: %q", got)
	}
	if got := scrubToken("x"+testCFToken+"y", testCFToken); got != "x[token]y" {
		t.Fatalf("scrubToken(whole token) = %q", got)
	}
}

// TestSSLDNSFirstEnableServeFailureRemovesCert: the certificate was made but
// HTTPS could not be served (a first enable): no certificate, renewal or token
// file stays behind.
func TestSSLDNSFirstEnableServeFailureRemovesCert(t *testing.T) {
	probeSettle = 0
	f, env := dnsSys(t, "", false)
	env.TLSProbe = func(context.Context, string) error { return errors.New("wrong certificate") }
	p := sslDNSPayload{Name: "shop", Zone: "example.com", Redirect: true, Sealed: sealToken(t, env, testCFToken)}
	if _, err := SSLActions(env)["app.ssl.dns"](context.Background(), phpOp("app.ssl.dns", string(dnsOp(t, p)))); err == nil {
		t.Fatal("HTTPS could not be served but the action succeeded")
	}
	if !contains(f.calls, "certbot delete --non-interactive --cert-name servernest-shop") {
		t.Fatalf("certificate not removed: %v", f.calls)
	}
	if f.exists(cfIniFile("shop")) {
		t.Fatal("token file left after a failed first enable")
	}
	if rec, _ := env.readApp("shop"); rec.SSL != nil {
		t.Fatal("record changed")
	}
	// Turning HTTPS off when it is already off still cleans up.
	f.calls = nil
	_ = os.MkdirAll(filepath.Join(f.root, cfIniDir), 0o700)
	_ = os.WriteFile(filepath.Join(f.root, cfIniFile("shop")), []byte("x"), 0o600)
	if _, err := SSLActions(env)["app.ssl.disable"](context.Background(), phpOp("app.ssl.disable", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(cfIniFile("shop")) {
		t.Fatal("left-over token file not removed by app.ssl.disable")
	}
}

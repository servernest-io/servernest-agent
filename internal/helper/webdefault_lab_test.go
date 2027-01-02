// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

// Lab-only proof for servernest.io#280: a name no app has (unknown Host, unknown
// TLS SNI, the bare IP) must never get an app's page or certificate, and every app
// must still answer. It installs web servers and creates apps, so it only builds
// with -tags labweb and only runs with SN_LAB_WEB=1. Use a throwaway container,
// never a customer server (infrastructure/testlab/run-webdefault.sh does this):
//
//	go test -c -tags labweb -o webtry ./internal/helper
//	SN_LAB_WEB=1 SN_LAB_STACK=nginx ./webtry -test.run TestLabDefaultSite -test.v
//
// SN_LAB_STACK is nginx (default), apache or nginx-apache. The two apps get a
// self-signed certificate written where certbot would put one.
//
// Upgrade path: build the same test from origin/main (an agent without #280), run it
// first so the apps exist the old way, then run this build with SN_LAB_REPAIR=1. It
// only does what the new helper does when it starts (RepairDefaultSite) and probes.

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
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var labApps = []struct{ name, domain string }{{"alpha", "alpha.lab.test"}, {"beta", "beta.lab.test"}}

func TestLabDefaultSite(t *testing.T) {
	if os.Getenv("SN_LAB_WEB") != "1" {
		t.Skip("lab only")
	}
	if HasZypper("/") {
		UseSUSELayout()
	} else if !HasAPT("/") {
		UseRHELLayout()
	}
	ctx := context.Background()
	stack := os.Getenv("SN_LAB_STACK")
	if stack == "" {
		stack = stackNginx
	}
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := SystemExecLarge(ctx, name, args...)
		if err != nil {
			t.Logf("$ %s %s -> %v\n%s", name, strings.Join(args, " "), err, labTail(out))
		}
		return out, err
	}
	env := &AppEnv{Run: run, RunLarge: SystemExecLarge, StateDir: "/var/lib/servernest-labweb", Lookup: LookupUser}
	repair := os.Getenv("SN_LAB_REPAIR") == "1"
	if repair {
		labRepair(ctx, t, env)
	}
	if !repair && stack != stackNginx {
		if _, err := StackActions(env)["web.stack.set"](ctx, phpOp("web.stack.set", `{"stack":"`+stack+`"}`)); err != nil {
			t.Fatalf("web.stack.set %s: %v", stack, err)
		}
	}
	for _, a := range labApps {
		if _, err := env.readApp(a.name); err == nil || repair {
			continue // a second run on the same container, or apps from the old agent
		}
		if _, err := AppActions(env)["app.create"](ctx, phpOp("app.create", `{"name":"`+a.name+`","domain":"`+a.domain+`","runtime":"static"}`)); err != nil {
			t.Fatalf("app.create %s: %v", a.name, err)
		}
	}
	// HTTPS for both apps, with a self-signed certificate in certbot's place.
	ver, _ := env.Run(ctx, "nginx", "-v")
	for _, a := range labApps {
		if repair {
			break
		}
		rec, err := env.readApp(a.name)
		if err != nil {
			t.Fatal(err)
		}
		labCert(t, filepath.Join(letsencrypt, "live", certName(a.name)), a.domain)
		rec.SSL = &appSSL{HTTP2Directive: stackUsesNginx(stack) && nginxHTTP2Directive(ver)}
		labRewrite(ctx, t, env, rec)
		if err := env.saveApp(rec); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				t.Logf("system: %s, stack: %s, %s", strings.Trim(l[12:], `"`), stack, strings.TrimSpace(ver))
			}
		}
	}

	// Two reloads within a second can leave Nginx on the older config (seen once on the
	// combined stack, before and after #280): one more reload, then wait until both apps answer.
	// Not on the upgrade path: there only the helper's own reload counts.
	if !repair {
		if err := env.webReload(ctx, stack, "reload"); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range labApps {
		for i := 0; i < 30 && !strings.Contains(labProbe("127.0.0.1:443", true, a.domain, a.domain, false).cert, a.domain); i++ {
			time.Sleep(500 * time.Millisecond)
		}
	}
	ip := labIP(t)
	unknown := "unknown.lab.test"
	if repair {
		// A reload returns before the new Nginx workers take over: wait for them (at most
		// 15 s), as a customer would see it a moment after the update. The probes below
		// still fail if the default site never takes effect.
		start := time.Now()
		for i := 0; i < 30 && strings.Contains(labProbe("127.0.0.1:443", true, unknown, unknown, false).cert, labApps[0].domain); i++ {
			time.Sleep(500 * time.Millisecond)
		}
		t.Logf("upgrade path: new config answering after %s", time.Since(start).Round(100*time.Millisecond))
	}
	type probe struct {
		name                 string
		tls                  bool
		addr, sni, host      string
		wantApp              string // "" means no app's page (nor, for an unknown SNI, its certificate) may come back
		http10NoHost, appSNI bool   // appSNI: the client named an app in SNI, so that app's certificate is expected
	}
	probes := []probe{
		{name: "HTTP, unknown Host", addr: "127.0.0.1:80", host: unknown},
		{name: "HTTP, bare IP", addr: ip + ":80", host: ip},
		{name: "HTTP/1.0, no Host", addr: ip + ":80", http10NoHost: true},
		{name: "HTTPS, unknown SNI and Host", tls: true, addr: "127.0.0.1:443", sni: unknown, host: unknown},
		{name: "HTTPS, bare IP (no SNI)", tls: true, addr: ip + ":443", host: ip},
		{name: "HTTPS, app SNI, unknown Host", tls: true, addr: "127.0.0.1:443", sni: labApps[0].domain, host: unknown, appSNI: true},
		{name: "HTTP [::1], unknown Host", addr: "[::1]:80", host: unknown},
		{name: "HTTPS [::1], unknown SNI and Host", tls: true, addr: "[::1]:443", sni: unknown, host: unknown},
	}
	for _, a := range labApps {
		probes = append(probes,
			probe{name: "HTTP " + a.domain, addr: "127.0.0.1:80", host: a.domain, wantApp: a.domain},
			probe{name: "HTTPS " + a.domain, tls: true, addr: "127.0.0.1:443", sni: a.domain, host: a.domain, wantApp: a.domain})
	}
	t.Logf("| Request | Answer | Certificate | Page |")
	t.Logf("|---|---|---|---|")
	for _, p := range probes {
		res := labProbe(p.addr, p.tls, p.sni, p.host, p.http10NoHost)
		t.Logf("| %s | %s | %s | %s |", p.name, res.answer, res.cert, res.page)
		if p.wantApp != "" {
			if !strings.Contains(res.body, p.wantApp+" is ready") {
				t.Errorf("%s: the app did not answer (%s)", p.name, res.answer)
			}
			continue
		}
		for _, a := range labApps {
			if strings.Contains(res.body, a.domain) || (!p.appSNI && strings.Contains(res.cert, a.domain)) {
				t.Errorf("%s: %s leaked (%s, cert %s)", p.name, a.domain, res.answer, res.cert)
			}
		}
	}
}

// labRewrite writes an app's web config from its record, as the SSL code does.
func labRewrite(ctx context.Context, t *testing.T, e *AppEnv, r appRecord) {
	t.Helper()
	w, err := e.openWeb(ctx, r.Name, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.write(r, false); err != nil {
		w.putBack()
		t.Fatal(err)
	}
	if err := w.test(ctx, "the lab site"); err != nil {
		w.putBack()
		t.Fatal(err)
	}
	if err := w.reload(ctx); err != nil {
		t.Fatal(err)
	}
}

type labResult struct{ answer, cert, page, body string }

// labProbe sends one raw request, so Host and SNI are exactly what the test says.
func labProbe(addr string, useTLS bool, sni, host string, http10 bool) labResult {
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
		tc := tls.Client(conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			res.answer = "TLS refused: " + labClip(err.Error())
			return res
		}
		if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
			res.cert = "CN=" + pc[0].Subject.CommonName + " SAN=" + strings.Join(pc[0].DNSNames, ",")
		}
		conn = tc
	}
	req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	if http10 {
		req = "GET / HTTP/1.0\r\n\r\n"
	}
	if _, err := conn.Write([]byte(req)); err != nil {
		res.answer = "write failed: " + labClip(err.Error())
		return res
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		res.answer = "closed, no answer (" + labClip(err.Error()) + ")"
		return res
	}
	defer resp.Body.Close()
	b := make([]byte, 4096)
	n, _ := resp.Body.Read(b)
	res.body = string(b[:n])
	res.answer = resp.Status
	switch {
	case strings.Contains(res.body, " is ready"):
		for _, a := range labApps {
			if strings.Contains(res.body, a.domain) {
				res.page = "app page of " + a.domain
			}
		}
	case n == 0:
		res.page = "empty"
	default:
		res.page = "other (" + labClip(strings.Join(strings.Fields(res.body), " ")) + ")"
	}
	return res
}

func labCert(t *testing.T, dir, domain string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: domain},
		DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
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

// labIP is the container's own address, so "bare IP" is not the loopback.
func labIP(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	t.Fatal("no address besides the loopback")
	return ""
}

func labClip(s string) string {
	if len(s) > 70 {
		return s[:70] + "..."
	}
	return s
}

func labTail(s string) string {
	if len(s) > 1500 {
		return "..." + s[len(s)-1500:]
	}
	return s
}

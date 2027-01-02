// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// HTTPS certificates per app, from Let's Encrypt, with certbot from the OS
// packages. certbot only gets a certificate (certonly --webroot, or the DNS
// check through Cloudflare in ssl_dns.go); ServerNest writes the Nginx config
// itself. The OS certbot timer renews certificates and a fixed hook reloads the
// web server that holds the certificates.

const (
	acmeRoot     = "/var/lib/servernest-acme"
	certbotBin   = "/usr/bin/certbot"
	letsencrypt  = "/etc/letsencrypt"
	acmeConfFile = "/etc/servernest/acme.json" // optional, root-owned: test CA for the lab
)

type appSSL struct {
	WWW            bool   `json:"www"`
	Redirect       bool   `json:"redirect"`
	HSTS           bool   `json:"hsts"`
	HTTP2Directive bool   `json:"http2_directive"` // Nginx 1.25.1+ uses "http2 on;"
	NotAfter       string `json:"not_after,omitempty"`
	Method         string `json:"method,omitempty"`   // "" (web check on port 80) or methodDNSCloudflare
	Wildcard       bool   `json:"wildcard,omitempty"` // also *.domain (DNS check only); the site answers for every subdomain
}

// serverNames are the names the web server answers for, besides the domain itself.
func (s *appSSL) extraNames(domain string) []string {
	switch {
	case s == nil:
		return nil
	case s.Wildcard:
		return []string{"*." + domain}
	case s.WWW:
		return []string{"www." + domain}
	}
	return nil
}

func certName(app string) string { return "servernest-" + app }

// SSLActions returns the HTTPS handlers.
func SSLActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.ssl.enable":  e.sslEnable,
		"app.ssl.disable": e.sslDisable,
		"app.ssl.status":  e.sslStatus,
		"app.ssl.key":     e.sslKey,
		"app.ssl.dns":     e.sslDNS,
		// Extra domains (domains.go): each needs HTTPS, so they live with it.
		"app.domain.add":    e.domainAdd,
		"app.domain.remove": e.domainRemove,
	}
}

// certbotTimer is the renewal timer's name on this system.
func certbotTimer() string {
	if suseLayout {
		return suseRenewTimer
	}
	if rhelLayout {
		return "certbot-renew.timer"
	}
	return "certbot.timer"
}

// acmeSettings reads the optional test CA settings. Only a root-owned file counts.
type acmeSettings struct {
	Server   string `json:"server"`
	CABundle string `json:"ca_bundle"`
}

func (e *AppEnv) acmeSettings() (acmeSettings, error) {
	var s acmeSettings
	p := e.path(acmeConfFile)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if e.Root == "" {
		if err := CheckRootOwned(p); err != nil {
			return s, fmt.Errorf("%s must be owned by root and not writable by others", acmeConfFile)
		}
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, fmt.Errorf("%s is not valid", acmeConfFile)
	}
	if s.Server != "" && !strings.HasPrefix(s.Server, "https://") {
		return s, errors.New("the ACME server must use https")
	}
	if s.CABundle != "" && !filepath.IsAbs(s.CABundle) {
		return s, errors.New("the ACME CA bundle must be an absolute path")
	}
	return s, nil
}

var nginxVerRe = regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)

// nginxHTTP2Directive is true for Nginx 1.25.1 and later ("http2 on;").
func nginxHTTP2Directive(out string) bool {
	m := nginxVerRe.FindStringSubmatch(out)
	if m == nil {
		return false
	}
	v := fmt.Sprintf("%03s.%03s.%03s", m[1], m[2], m[3])
	return v >= "001.025.001"
}

// certbotError turns certbot output into a short, plain message.
func certbotError(out string) string {
	var details []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "Detail:") {
			details = append(details, strings.TrimSpace(strings.TrimPrefix(l, "Detail:")))
		}
	}
	msg := strings.Join(details, " ")
	if msg == "" {
		msg = lastLine(out, errors.New("certbot failed"))
	}
	hint := ""
	switch {
	case strings.Contains(out, "rateLimited") || strings.Contains(out, "too many certificates"):
		hint = "Let's Encrypt limits how many certificates a domain can get per week. Try again later. "
	case cloudflareHint(out) != "":
		hint = cloudflareHint(out)
	case strings.Contains(out, "NXDOMAIN") || strings.Contains(out, "DNS problem"):
		hint = "The domain's DNS is not set up yet. Point it to this server and wait a few minutes. "
	case strings.Contains(out, "Timeout") || strings.Contains(out, "Connection refused") || strings.Contains(out, "unauthorized"):
		hint = "Let's Encrypt could not reach this server on port 80 for this domain. Check the domain points here and port 80 is open. "
	}
	return clip(hint+msg, 500)
}

// certInfo reads the certificate ServerNest got for the app (pure Go, no tools).
func (e *AppEnv) certInfo(app string) (notAfter time.Time, names []string, issuer string, err error) {
	b, err := os.ReadFile(e.path(filepath.Join(letsencrypt, "live", certName(app), "fullchain.pem")))
	if err != nil {
		return time.Time{}, nil, "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return time.Time{}, nil, "", errors.New("no certificate in the file")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return time.Time{}, nil, "", err
	}
	return c.NotAfter, c.DNSNames, c.Issuer.CommonName, nil
}

func (e *AppEnv) sslEnable(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string `json:"name"`
		WWW      bool   `json:"www"`
		Redirect bool   `json:"redirect"`
		HSTS     bool   `json:"hsts"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if p.HSTS && !p.Redirect {
		return nil, errors.New("HSTS needs the redirect to HTTPS")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if !domainRe.MatchString(rec.Domain) {
		return nil, errors.New("the app record on the server is damaged")
	}
	domains := []string{rec.Domain}
	if p.WWW {
		domains = append(domains, "www."+rec.Domain)
	}
	// Plain early check: every name must exist in DNS before asking Let's Encrypt.
	if e.Resolve != nil {
		for _, d := range domains {
			if addrs, err := e.Resolve(ctx, d); err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("%s has no DNS record yet. Point it to this server's IP address, wait a few minutes, then try again", d)
			}
		}
	}
	acme, err := e.acmeSettings()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(e.path(certbotBin)); err != nil {
		if err := aptInstall(ctx, e.Run, "certbot"); err != nil {
			return nil, err
		}
	}
	if err := e.ensureSUSERenewal(ctx); err != nil {
		return nil, err
	}
	if err := e.rhelLabelDirs(ctx, [2]string{acmeRoot, "/usr/share/nginx/html"}); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(e.path(filepath.Join(acmeRoot, ".well-known", "acme-challenge")), 0o755); err != nil {
		return nil, err
	}

	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, err
	}
	restore := func() { web.undo(ctx) }
	// 1. Make sure port 80 answers the certificate check (also for www.).
	step1, wwwFirst := rec, p.WWW
	if rec.SSL != nil {
		s := *rec.SSL
		s.WWW = s.WWW || p.WWW
		step1.SSL = &s
		wwwFirst = false
	}
	if err := web.write(step1, wwwFirst); err != nil {
		return nil, err
	}
	if err := web.test(ctx, "the change"); err != nil {
		restore()
		return nil, err
	}
	if err := web.reload(ctx); err != nil {
		restore()
		return nil, err
	}

	// 2. Get (or expand) the certificate. All values below are fixed or checked above.
	// Coming from the DNS check, a new certificate is needed so renewals use the web check from now on.
	keep := "--keep-until-expiring"
	if e.renewalAuthenticator(rec.Name) == "dns-cloudflare" {
		keep = "--force-renewal"
	}
	args := []string{"certonly", "--webroot", "-w", acmeRoot, "--cert-name", certName(rec.Name),
		"--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--key-type", "ecdsa",
		keep, "--expand", "--deploy-hook", certbotHook(web.stack)}
	for _, d := range domains {
		args = append(args, "-d", d)
	}
	if acme.Server != "" {
		args = append(args, "--server", acme.Server)
	}
	var out string
	if acme.CABundle != "" && e.RunEnv != nil {
		out, err = e.RunEnv(ctx, []string{"REQUESTS_CA_BUNDLE=" + acme.CABundle}, "certbot", args...)
	} else {
		out, err = e.Run(ctx, "certbot", args...)
	}
	if err != nil {
		restore()
		return nil, fmt.Errorf("no certificate: %s", certbotError(out))
	}

	// 3. Serve HTTPS.
	next := rec
	next.SSL = &appSSL{WWW: p.WWW, Redirect: p.Redirect, HSTS: p.HSTS}
	if err := e.serveHTTPS(ctx, web, next); err != nil {
		if rec.SSL == nil {
			e.removeCert(ctx, rec.Name) // HTTPS was not on before: no unused certificate or renewal stays
		}
		return nil, err
	}
	// The web check is used now: the Cloudflare token is no longer needed on this server.
	e.removeDNSCredentials(rec.Name)
	return e.sslResult(next), nil
}

// serveHTTPS writes the HTTPS config for next (a certificate exists), checks it
// answers, and saves the record. On failure the old config is put back.
func (e *AppEnv) serveHTTPS(ctx context.Context, web *appWeb, next appRecord) error {
	restore := func() { web.undo(ctx) }
	if stackUsesNginx(web.stack) {
		ver, _ := e.Run(ctx, "nginx", "-v")
		next.SSL.HTTP2Directive = nginxHTTP2Directive(ver)
	}
	if na, _, _, err := e.certInfo(next.Name); err == nil {
		next.SSL.NotAfter = na.UTC().Format(time.RFC3339)
	}
	if err := web.write(next, false); err != nil {
		restore()
		return err
	}
	if err := web.test(ctx, "the HTTPS config"); err != nil {
		restore()
		return err
	}
	if err := web.reload(ctx); err != nil {
		restore()
		return err
	}
	if e.TLSProbe != nil {
		var perr error
		for i := 0; i < probeRounds; i++ {
			time.Sleep(probeSettle)
			if perr = e.TLSProbe(ctx, next.Domain); perr != nil {
				break
			}
		}
		if perr != nil {
			restore()
			return fmt.Errorf("HTTPS did not answer after the change (%v), so the old settings were put back", perr)
		}
	}
	if err := e.saveApp(next); err != nil {
		return err
	}
	// Make sure renewals run.
	_, _ = e.Run(ctx, "systemctl", "enable", "--now", certbotTimer())
	return nil
}

func (e *AppEnv) sslResult(rec appRecord) map[string]any {
	out := map[string]any{"name": rec.Name, "enabled": rec.SSL != nil}
	if rec.SSL == nil {
		return out
	}
	out["www"], out["redirect"], out["hsts"] = rec.SSL.WWW, rec.SSL.Redirect, rec.SSL.HSTS
	out["wildcard"], out["method"] = rec.SSL.Wildcard, "http"
	if rec.SSL.Method != "" {
		out["method"] = rec.SSL.Method
	}
	if na, names, issuer, err := e.certInfo(rec.Name); err == nil {
		out["not_after"], out["domains"], out["issuer"] = na.UTC().Format(time.RFC3339), names, clip(issuer, 100)
	} else {
		out["error"] = "the certificate file could not be read"
	}
	return out
}

func (e *AppEnv) sslStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	out := e.sslResult(rec)
	if rec.SSL != nil {
		t, _ := e.Run(ctx, "systemctl", "is-active", certbotTimer())
		out["renewal_timer"] = strings.TrimSpace(t) == "active"
		// The DNS check's token file is gone (removed by hand, or by an older
		// installer): renewals will fail until the token is sent again.
		out["dns_credentials_missing"] = e.dnsCredentialsMissing(rec)
		out["extra"] = e.extraStatus(rec)
	}
	return out, nil
}

func (e *AppEnv) sslDisable(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if len(rec.Domains) > 0 {
		return nil, errors.New("remove the site's extra domains first: they need HTTPS")
	}
	if rec.SSL == nil {
		// Already off; a certificate or token file left by a failed first try still goes.
		e.removeCert(ctx, rec.Name)
		return map[string]any{"name": rec.Name, "enabled": false}, nil
	}
	web, err := e.openWeb(ctx, rec.Name, true)
	if err != nil {
		return nil, err
	}
	next := rec
	next.SSL = nil
	if err := web.write(next, false); err != nil {
		return nil, err
	}
	if err := web.test(ctx, "the change"); err != nil {
		web.putBack()
		return nil, err
	}
	if err := web.reload(ctx); err != nil {
		web.undo(ctx)
		return nil, err
	}
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	e.removeCert(ctx, rec.Name)
	return map[string]any{"name": rec.Name, "enabled": false}, nil
}

// removeCert deletes the app's certificate (and its renewal) with certbot, and
// the app's Cloudflare token if it had one.
func (e *AppEnv) removeCert(ctx context.Context, app string) {
	if _, err := os.Stat(e.path(filepath.Join(letsencrypt, "renewal", certName(app)+".conf"))); err == nil {
		_, _ = e.Run(ctx, "certbot", "delete", "--non-interactive", "--cert-name", certName(app))
	}
	e.removeDNSCredentials(app)
}

// TLSProbe connects to this server's own Nginx on port 443 with the domain's
// name and checks a certificate for that name comes back (not verified against
// a CA: test CAs on the lab are fine too).
func TLSProbe(ctx context.Context, domain string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- only checks the name
	d := tls.Dialer{Config: &tls.Config{ServerName: domain, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} // #nosec G402 -- only checks the name
	c, err := d.DialContext(ctx, "tcp", "127.0.0.1:443")
	if err != nil {
		return err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 || certs[0].VerifyHostname(domain) != nil {
		return errors.New("wrong certificate")
	}
	return nil
}

// LookupHost is the real DNS check for AppEnv.Resolve.
func LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

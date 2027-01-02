// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	"servernest.io/agent/internal/ops"
)

// Extra domains per site (servernest.io#274). A site keeps its main domain and
// can answer on more domains. Each extra domain either shows the site or sends
// visitors to the main domain (a fixed name from the record, never the
// visitor's Host header), and has its own certificate:
//
//	servernest-<app>_d<slot>   (app names never have "_", so no other app gets this name)
//
// so one domain whose DNS breaks never stops the main domain or the others from
// renewing. Extra domains always use HTTPS: they are refused while HTTPS is off,
// and HTTPS can't be turned off while they exist. Adding is all or nothing: if
// the certificate, the config test or the HTTPS check fails, the old config is
// put back and a new certificate is deleted again.

const (
	domainServe    = "serve"
	domainRedirect = "redirect"
	// maxAppDomains is the helper's own ceiling; the API has the same default.
	maxAppDomains = 20
	maxDomainSlot = 999999
)

// errDNSCheckOS is the refusal for the DNS check where it isn't built yet.
var errDNSCheckOS = errors.New("the DNS check through Cloudflare isn't available on this server's system yet (only Debian and Ubuntu for now). Use the web check")

type appDomain struct {
	Slot     int    `json:"slot"`
	Domain   string `json:"domain"`
	WWW      bool   `json:"www,omitempty"`
	Wildcard bool   `json:"wildcard,omitempty"` // also *.domain (DNS check only)
	Mode     string `json:"mode"`               // domainServe or domainRedirect
	Method   string `json:"method,omitempty"`   // "" (web check) or methodDNSCloudflare
	// pending is never saved: while the first certificate is requested, port 80
	// answers the certificate check for this domain and nothing else.
	pending bool
}

// names are the names the domain's server blocks answer for.
func (d appDomain) names() []string {
	switch {
	case d.Wildcard:
		return []string{d.Domain, "*." + d.Domain}
	case d.WWW:
		return []string{d.Domain, "www." + d.Domain}
	}
	return []string{d.Domain}
}

// certID names the domain's certificate and token file: certName(id), cfIniFile(id).
func (d appDomain) certID(app string) string { return app + "_d" + strconv.Itoa(d.Slot) }

type domainAddPayload struct {
	Name     string `json:"name"`
	Slot     int    `json:"slot"`
	Domain   string `json:"domain"`
	Mode     string `json:"mode"`
	WWW      bool   `json:"www"`
	Wildcard bool   `json:"wildcard"`
	Method   string `json:"method"`        // "http" or "dns"
	Zone     string `json:"zone"`          // DNS check: the Cloudflare zone the token is for
	Sealed   string `json:"sealed_secret"` // DNS check: the Cloudflare token, sealed to this helper
}

// checkDomainPayload refuses anything the API should never send.
func checkDomainPayload(p domainAddPayload) error {
	switch {
	case !appNameRe.MatchString(p.Name):
		return errors.New("unknown app")
	case p.Slot < 1 || p.Slot > maxDomainSlot:
		return errors.New("invalid domain number")
	case len(p.Domain) > 253 || !domainRe.MatchString(p.Domain):
		return errors.New("invalid domain")
	case p.Mode != domainServe && p.Mode != domainRedirect:
		return errors.New("invalid domain mode")
	case p.Method != "http" && p.Method != "dns":
		return errors.New("invalid check")
	case p.Wildcard && p.Method != "dns":
		return errors.New("a certificate for all subdomains needs the DNS check")
	case p.Method == "http" && (p.Zone != "" || p.Sealed != ""):
		return errors.New("invalid options for this action")
	}
	return nil
}

// takenNames are the names every app on the server answers for, except one
// extra domain slot of one app (the domain being added again).
func (e *AppEnv) takenNames(exceptApp string, exceptSlot int) map[string]string {
	out := map[string]string{}
	for _, a := range e.allApps() {
		out[a.Domain] = a.Name
		out["www."+a.Domain] = a.Name // the main domain keeps its www. form (HTTPS can add it later)
		for _, n := range a.SSL.extraNames(a.Domain) {
			out[n] = a.Name
		}
		for _, d := range a.Domains {
			if a.Name == exceptApp && d.Slot == exceptSlot {
				continue
			}
			for _, n := range d.names() {
				out[n] = a.Name
			}
		}
	}
	return out
}

// app.domain.add gets a certificate for one extra domain and serves it.
func (e *AppEnv) domainAdd(ctx context.Context, op *ops.Operation) (any, error) {
	var p domainAddPayload
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if err := checkDomainPayload(p); err != nil {
		return nil, err
	}
	// The Red Hat family and openSUSE have the web check (servernest.io#284). The DNS
	// check's certbot plugin isn't packaged there yet, as for the main domain (#224).
	if p.Method == "dns" && rhelLayout {
		return nil, errDNSCheckOS
	}
	if p.Wildcard {
		p.WWW = false // *.domain covers www. too
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if !domainRe.MatchString(rec.Domain) {
		return nil, errors.New("the app record on the server is damaged")
	}
	if rec.SSL == nil {
		return nil, errors.New("turn on HTTPS for the site first: extra domains always use HTTPS")
	}
	if p.Wildcard && rec.Varnish != nil {
		return nil, errors.New("the page cache can't be used while a certificate covers all subdomains. Turn the page cache off first")
	}
	d := appDomain{Slot: p.Slot, Domain: p.Domain, WWW: p.WWW, Wildcard: p.Wildcard, Mode: p.Mode}
	if p.Method == "dns" {
		d.Method = methodDNSCloudflare
	}
	// A second guard after the API's: one name, one site on this server.
	taken := e.takenNames(rec.Name, p.Slot)
	for _, n := range d.names() {
		if owner, ok := taken[n]; ok {
			if owner == rec.Name {
				return nil, fmt.Errorf("this site already answers for %s", n)
			}
			return nil, fmt.Errorf("another site on this server uses %s", n)
		}
	}
	at := slices.IndexFunc(rec.Domains, func(x appDomain) bool { return x.Slot == p.Slot })
	if at >= 0 && rec.Domains[at].Domain != p.Domain {
		return nil, errors.New("this domain number belongs to another domain of the site")
	}
	if at < 0 && len(rec.Domains) >= maxAppDomains {
		return nil, fmt.Errorf("a site can have %d extra domains", maxAppDomains)
	}

	id := d.certID(rec.Name)
	var token string
	if d.Method == methodDNSCloudflare {
		if !inZone(d.Domain, p.Zone) {
			return nil, errors.New("the domain is not in the token's Cloudflare zone")
		}
		if token, err = e.openToken(p.Sealed); err != nil {
			return nil, err
		}
	} else if e.Resolve != nil {
		// Plain early check: every name must exist in DNS before asking Let's Encrypt.
		for _, n := range d.names() {
			if addrs, err := e.Resolve(ctx, n); err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("%s has no DNS record yet. Point it to this server's IP address, wait a few minutes, then try again", n)
			}
		}
	}
	acme, err := e.acmeSettings()
	if err != nil {
		return nil, err
	}
	pkgs := []string{"certbot"}
	need := !e.exists(certbotBin)
	if d.Method == methodDNSCloudflare {
		pkgs = append(pkgs, cfPluginPkg)
		need = need || !e.exists(cfPluginDir)
	}
	if need {
		if err := aptInstall(ctx, e.Run, pkgs...); err != nil {
			return nil, err
		}
	}
	// As in app.ssl.enable: openSUSE's certbot has no renewal timer, and SELinux
	// must let the web server read the check folder (servernest.io#284).
	if err := e.ensureSUSERenewal(ctx); err != nil {
		return nil, err
	}
	if err := e.rhelLabelDirs(ctx, [2]string{acmeRoot, "/usr/share/nginx/html"}); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(e.path(acmeRoot+"/.well-known/acme-challenge"), 0o755); err != nil {
		return nil, err
	}
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, err
	}
	hadCert := e.exists(letsencrypt + "/renewal/" + certName(id) + ".conf")
	// Only a certificate made by this request goes again on failure.
	dropNew := func() {
		if !hadCert {
			e.removeCert(ctx, id)
		}
	}

	// 1. The web check needs port 80 to answer for the new names first; the DNS
	// check needs the token file (root only) for certbot and its renewals.
	authArgs := []string{"--webroot", "-w", acmeRoot}
	if d.Method == methodDNSCloudflare {
		if err := e.moveDNSCredentials(id); err != nil {
			return nil, err
		}
		if err := e.mkIniDir(); err != nil {
			return nil, err
		}
		content := "# Managed by ServerNest: the Cloudflare token for this domain's certificate. Keep this file private.\n" +
			"dns_cloudflare_api_token = " + token + "\n"
		if err := writeAtomic(e.path(cfIniFile(id)), content, 0o600); err != nil {
			return nil, err
		}
		authArgs = []string{"--authenticator", methodDNSCloudflare, "--dns-cloudflare-credentials", cfIniFile(id),
			"--dns-cloudflare-propagation-seconds", cfPropagationSecs}
	} else if at < 0 {
		step := rec
		pd := d
		pd.pending = true
		step.Domains = append(slices.Clone(rec.Domains), pd)
		if err := e.applyWeb(ctx, web, step, "the change"); err != nil {
			return nil, err
		}
	}

	// 2. The certificate. A switch between the checks needs a new one, so renewals use the new check.
	keep := "--keep-until-expiring"
	if a := e.renewalAuthenticator(id); a != "" && (a == methodDNSCloudflare) != (d.Method == methodDNSCloudflare) {
		keep = "--force-renewal"
	}
	args := append([]string{"certonly"}, authArgs...)
	args = append(args, "--cert-name", certName(id), "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
		"--key-type", "ecdsa", keep, "--expand", "--deploy-hook", certbotHook(web.stack))
	for _, n := range d.names() {
		args = append(args, "-d", n)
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
		web.undo(ctx)
		dropNew()
		if d.Method == methodDNSCloudflare {
			if hadCert {
				_ = os.Remove(e.path(cfIniFile(id))) // the old file was moved or replaced; renewals of an old web-check certificate don't need it
			}
			return nil, fmt.Errorf("no certificate for %s: %s", d.Domain, dnsCertbotError(out, token))
		}
		return nil, fmt.Errorf("no certificate for %s: %s", d.Domain, certbotError(out))
	}

	// 3. Serve the domain over HTTPS and check it answers with its certificate.
	next := rec
	next.Domains = slices.Clone(rec.Domains)
	if at >= 0 {
		next.Domains[at] = d
	} else {
		next.Domains = append(next.Domains, d)
	}
	if stackUsesNginx(web.stack) {
		ver, _ := e.Run(ctx, "nginx", "-v")
		next.SSL.HTTP2Directive = nginxHTTP2Directive(ver)
	}
	if err := e.applyWeb(ctx, web, next, "the HTTPS config"); err != nil {
		dropNew()
		return nil, err
	}
	if e.TLSProbe != nil {
		var perr error
		for i := 0; i < probeRounds; i++ {
			time.Sleep(probeSettle)
			if perr = e.TLSProbe(ctx, d.Domain); perr != nil {
				break
			}
		}
		if perr != nil {
			web.undo(ctx)
			dropNew()
			return nil, fmt.Errorf("HTTPS did not answer for %s after the change (%v), so the old settings were put back", d.Domain, perr)
		}
	}
	if err := e.saveApp(next); err != nil {
		web.undo(ctx)
		dropNew()
		return nil, err
	}
	if d.Method != methodDNSCloudflare {
		e.removeDNSCredentials(id) // the web check is used now: no token is kept for this domain
	}
	_, _ = e.Run(ctx, "systemctl", "enable", "--now", certbotTimer())
	return e.domainResult(rec.Name, d), nil
}

// applyWeb writes the app's config, tests it and reloads; on failure the old
// files are put back.
func (e *AppEnv) applyWeb(ctx context.Context, web *appWeb, r appRecord, what string) error {
	if err := web.write(r, false); err != nil {
		web.undo(ctx)
		return err
	}
	if err := web.test(ctx, what); err != nil {
		web.undo(ctx)
		return err
	}
	if err := web.reload(ctx); err != nil {
		web.undo(ctx)
		return err
	}
	return nil
}

func (e *AppEnv) exists(p string) bool {
	_, err := os.Stat(e.path(p))
	return err == nil
}

// domainResult is what the API stores for one extra domain.
func (e *AppEnv) domainResult(app string, d appDomain) map[string]any {
	out := map[string]any{"name": app, "slot": d.Slot, "domain": d.Domain, "mode": d.Mode}
	if na, names, issuer, err := e.certInfo(d.certID(app)); err == nil {
		out["not_after"], out["domains"], out["issuer"] = na.UTC().Format(time.RFC3339), names, clip(issuer, 100)
	}
	return out
}

// extraStatus reports every extra domain's certificate, for app.ssl.status.
func (e *AppEnv) extraStatus(rec appRecord) []map[string]any {
	out := make([]map[string]any, 0, len(rec.Domains))
	for _, d := range rec.Domains {
		x := e.domainResult(rec.Name, d)
		delete(x, "name")
		if d.Method == methodDNSCloudflare {
			_ = e.moveDNSCredentials(d.certID(rec.Name)) // best effort; the check below tells
			x["dns_credentials_missing"] = !e.exists(cfIniFile(d.certID(rec.Name)))
		}
		out = append(out, x)
	}
	return out
}

// app.domain.remove takes the domain out of the config first, then deletes its
// certificate, renewal and token file. A domain the record doesn't have (a
// failed add) only gets its left-overs removed.
func (e *AppEnv) domainRemove(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name   string `json:"name"`
		Slot   int    `json:"slot"`
		Domain string `json:"domain"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) || p.Slot < 1 || p.Slot > maxDomainSlot || len(p.Domain) > 253 || !domainRe.MatchString(p.Domain) {
		return nil, errors.New("invalid options for this action")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(rec.Domains, func(x appDomain) bool { return x.Slot == p.Slot })
	if at >= 0 {
		if rec.Domains[at].Domain != p.Domain {
			return nil, errors.New("this domain number belongs to another domain of the site")
		}
		web, err := e.openWeb(ctx, rec.Name, false)
		if err != nil {
			return nil, err
		}
		next := rec
		next.Domains = slices.Delete(slices.Clone(rec.Domains), at, at+1)
		if len(next.Domains) == 0 {
			next.Domains = nil
		}
		if err := e.applyWeb(ctx, web, next, "the change"); err != nil {
			return nil, err
		}
		if err := e.saveApp(next); err != nil {
			web.undo(ctx)
			return nil, err
		}
	}
	e.removeCert(ctx, appDomain{Slot: p.Slot}.certID(rec.Name))
	return map[string]any{"name": rec.Name, "slot": p.Slot, "domain": p.Domain, "removed": true}, nil
}

// removeDomainCerts deletes every extra domain's certificate and token file (app delete).
func (e *AppEnv) removeDomainCerts(ctx context.Context, rec appRecord) {
	for _, d := range rec.Domains {
		e.removeCert(ctx, d.certID(rec.Name))
	}
}

// domainCertIDs are the certificate IDs of the app's extra domains.
func domainCertIDs(rec appRecord) []string {
	ids := make([]string, 0, len(rec.Domains))
	for _, d := range rec.Domains {
		ids = append(ids, d.certID(rec.Name))
	}
	return ids
}

// serveNames are the extra names that show the site (for back ends behind Nginx or Varnish).
func serveNames(r appRecord) []string {
	var out []string
	for _, d := range r.Domains {
		if d.Mode == domainServe && !d.pending {
			out = append(out, d.names()...)
		}
	}
	return out
}

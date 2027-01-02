// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// HTTPS through a DNS check (servernest.io#224): Let's Encrypt checks a TXT
// record instead of port 80, which allows wildcard certificates and renewals
// with port 80 closed. The customer's Cloudflare token (DNS edit on one zone)
// comes sealed to this helper's key, is kept root-only for certbot's renewals,
// and is deleted when HTTPS is turned off, switched back to the web check, or
// the app is deleted. certbot's Cloudflare plugin adds the TXT record through
// api.cloudflare.com and removes it again after the check.

const (
	methodDNSCloudflare = "dns-cloudflare"
	// The token files live with the helper's state: the agent installer removes
	// /etc/servernest on a reinstall or uninstall, but keeps this folder, so
	// renewals keep working (#224).
	cfIniDir = "/var/lib/servernest-helper/dns"
	// cfOldIniDir is where earlier builds kept them; moved on the next use.
	cfOldIniDir = "/etc/servernest/dns"
	cfPluginPkg = "python3-certbot-dns-cloudflare"
	cfPluginDir = "/usr/lib/python3/dist-packages/certbot_dns_cloudflare"
	// Seconds certbot waits for the TXT record to reach Cloudflare's name servers.
	cfPropagationSecs = "30"
)

// cfTokenRe is a Cloudflare API token: letters, digits, "_", "-" and ".", no
// spaces or line breaks (it goes into an ini file). The API checks the same rule.
var cfTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]{32,200}$`)

func cfIniFile(app string) string { return filepath.Join(cfIniDir, "servernest-"+app+".ini") }

func cfOldIniFile(app string) string { return filepath.Join(cfOldIniDir, "servernest-"+app+".ini") }

// removeDNSCredentials deletes the app's Cloudflare token file, if there is one.
func (e *AppEnv) removeDNSCredentials(app string) {
	_ = os.Remove(e.path(cfIniFile(app)))    // missing is fine: nothing to remove
	_ = os.Remove(e.path(cfOldIniFile(app))) // and the copy an earlier build kept
}

// mkIniDir makes the token folder, root only.
func (e *AppEnv) mkIniDir() error {
	if err := os.MkdirAll(e.path(cfIniDir), 0o700); err != nil {
		return err
	}
	return os.Chmod(e.path(cfIniDir), 0o700)
}

// moveDNSCredentials moves a token file an earlier build kept in /etc/servernest
// to the helper's state folder, and points certbot's renewal file at it.
func (e *AppEnv) moveDNSCredentials(app string) error {
	old := e.path(cfOldIniFile(app))
	b, err := os.ReadFile(old)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := e.mkIniDir(); err != nil {
		return err
	}
	if _, err := os.Stat(e.path(cfIniFile(app))); errors.Is(err, os.ErrNotExist) {
		if err := writeAtomic(e.path(cfIniFile(app)), string(b), 0o600); err != nil {
			return err
		}
	}
	renewal := e.path(filepath.Join(letsencrypt, "renewal", certName(app)+".conf"))
	if conf, err := os.ReadFile(renewal); err == nil {
		fixed := strings.ReplaceAll(string(conf), cfOldIniFile(app), cfIniFile(app))
		if fixed != string(conf) {
			if err := writeAtomic(renewal, fixed, 0o644); err != nil {
				return err
			}
		}
	}
	return os.Remove(old)
}

// dnsCredentialsMissing reports a DNS-check certificate whose token file is
// gone, so its renewals would fail.
func (e *AppEnv) dnsCredentialsMissing(rec appRecord) bool {
	if rec.SSL == nil || rec.SSL.Method != methodDNSCloudflare {
		return false
	}
	_ = e.moveDNSCredentials(rec.Name) // best effort; the check below tells
	_, err := os.Stat(e.path(cfIniFile(rec.Name)))
	return err != nil
}

// renewalAuthenticator is the check certbot uses to renew the app's certificate
// ("webroot", "dns-cloudflare"), or "" without a certificate.
func (e *AppEnv) renewalAuthenticator(app string) string {
	b, err := os.ReadFile(e.path(filepath.Join(letsencrypt, "renewal", certName(app)+".conf")))
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.TrimSpace(k) == "authenticator" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// inZone reports whether domain is the zone itself or a name under it.
func inZone(domain, zone string) bool {
	return domainRe.MatchString(zone) && (domain == zone || strings.HasSuffix(domain, "."+zone))
}

// cloudflareHint explains the DNS check's errors (from certbot's Cloudflare
// plugin and from Let's Encrypt) in plain words, or "".
func cloudflareHint(out string) string {
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(out, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("Invalid request headers", "Authentication error", "Invalid API Token", "valid Cloudflare API credentials"):
		return "Cloudflare refused the token. Replace it in Settings, Organization, DNS access for certificates. "
	case has("zone_id", "zone identifier", "Unable to determine zone"):
		return "Cloudflare did not find this domain with the saved token. Check the token is for this domain's zone. "
	case has("adding TXT record", "Error communicating with the Cloudflare API"):
		return "The DNS record for the check could not be added through Cloudflare. Check the token can edit DNS for this domain. "
	case has("Incorrect TXT record", "No TXT record found"):
		return "Let's Encrypt did not see the DNS record for the check in time. Try again in a few minutes. "
	}
	return ""
}

// app.ssl.key returns the key the API seals the Cloudflare token to.
func (e *AppEnv) sslKey(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if _, err := e.readApp(p.Name); err != nil {
		return nil, err
	}
	pub, _, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	return map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub[:])}, nil
}

type sslDNSPayload struct {
	Name     string `json:"name"`
	Zone     string `json:"zone"` // the Cloudflare zone the token is for
	WWW      bool   `json:"www"`
	Wildcard bool   `json:"wildcard"`
	Redirect bool   `json:"redirect"`
	HSTS     bool   `json:"hsts"`
	Sealed   string `json:"sealed_secret"` // the Cloudflare token, sealed to this helper
}

// openToken opens and checks the sealed Cloudflare token.
func (e *AppEnv) openToken(sealedB64 string) (string, error) {
	sealed, err := base64.StdEncoding.DecodeString(sealedB64)
	if err != nil || len(sealed) == 0 || len(sealed) > 1024 {
		return "", errors.New("invalid sealed token")
	}
	pub, priv, err := e.boxKey()
	if err != nil {
		return "", err
	}
	tok, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return "", errors.New("the Cloudflare token could not be opened on this server")
	}
	if !cfTokenRe.Match(tok) {
		return "", errors.New("the Cloudflare token is not valid")
	}
	return string(tok), nil
}

// app.ssl.dns gets the certificate through the DNS check and turns HTTPS on.
func (e *AppEnv) sslDNS(ctx context.Context, op *ops.Operation) (any, error) {
	var p sslDNSPayload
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
	if !inZone(rec.Domain, p.Zone) {
		return nil, errors.New("the app's domain is not in the token's Cloudflare zone")
	}
	if p.Wildcard && rec.Varnish != nil {
		return nil, errors.New("the page cache can't be used while the certificate covers all subdomains. Turn the page cache off first")
	}
	token, err := e.openToken(p.Sealed)
	if err != nil {
		return nil, err
	}
	acme, err := e.acmeSettings()
	if err != nil {
		return nil, err
	}
	_, certbotErr := os.Stat(e.path(certbotBin))
	if _, err := os.Stat(e.path(cfPluginDir)); err != nil || certbotErr != nil {
		if err := aptInstall(ctx, e.Run, "certbot", cfPluginPkg); err != nil {
			return nil, err
		}
	}
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, err
	}

	// 1. The token file for certbot, root only. Keep the old one to put back on failure.
	if err := e.moveDNSCredentials(rec.Name); err != nil {
		return nil, err
	}
	cred := e.path(cfIniFile(rec.Name))
	old, oldErr := os.ReadFile(cred)
	if err := e.mkIniDir(); err != nil {
		return nil, err
	}
	content := "# Managed by ServerNest: the Cloudflare token for this app's certificate. Keep this file private.\n" +
		"dns_cloudflare_api_token = " + token + "\n"
	if err := writeAtomic(cred, content, 0o600); err != nil {
		return nil, err
	}
	putBackToken := func() {
		if oldErr == nil {
			_ = writeAtomic(cred, string(old), 0o600) // best effort: the earlier token stays usable
		} else {
			e.removeDNSCredentials(rec.Name)
		}
	}

	// 2. Get the certificate. A new one is needed when the check changes, so
	// renewals use the DNS check from now on; otherwise certbot keeps a valid one
	// and only the token file changed (a replaced token).
	domains := []string{rec.Domain}
	switch {
	case p.Wildcard:
		domains = append(domains, "*."+rec.Domain) // covers www. too
	case p.WWW:
		domains = append(domains, "www."+rec.Domain)
	}
	keep := "--keep-until-expiring"
	if a := e.renewalAuthenticator(rec.Name); a != "" && a != methodDNSCloudflare {
		keep = "--force-renewal"
	}
	args := []string{"certonly", "--authenticator", methodDNSCloudflare,
		"--dns-cloudflare-credentials", cfIniFile(rec.Name), "--dns-cloudflare-propagation-seconds", cfPropagationSecs,
		"--cert-name", certName(rec.Name), "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
		"--key-type", "ecdsa", keep, "--expand", "--deploy-hook", certbotHook(web.stack)}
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
		putBackToken()
		return nil, fmt.Errorf("no certificate: %s", dnsCertbotError(out, token))
	}

	// 3. Serve HTTPS.
	next := rec
	next.SSL = &appSSL{WWW: p.WWW && !p.Wildcard, Wildcard: p.Wildcard, Redirect: p.Redirect, HSTS: p.HSTS, Method: methodDNSCloudflare}
	if err := e.serveHTTPS(ctx, web, next); err != nil {
		if rec.SSL == nil {
			// HTTPS was not on before: the new certificate, its renewal and the token file go again.
			// (With HTTPS on, the certificate may be new and renew through DNS: the token file stays.)
			e.removeCert(ctx, rec.Name)
		}
		return nil, err
	}
	return e.sslResult(next), nil
}

// dnsCertbotError is certbot's error for the DNS check. The token never reaches
// it: not whole, and not in parts (a tool may print a piece of it). For
// Cloudflare's errors only the plain hint is kept, not certbot's own text.
func dnsCertbotError(out, token string) string {
	out = scrubToken(out, token)
	if h := cloudflareHint(out); h != "" {
		return clip(strings.TrimSpace(h), 500)
	}
	return certbotError(out)
}

// minTokenPiece is the shortest piece of a token that is hidden from output.
const minTokenPiece = 16

// scrubToken replaces every run of minTokenPiece or more characters that also
// appears in the token with "[token]".
func scrubToken(out, token string) string {
	if len(token) < minTokenPiece {
		return out
	}
	var b strings.Builder
	for i := 0; i < len(out); {
		best := 0
		for j := 0; j+minTokenPiece <= len(token); j++ {
			k := 0
			for i+k < len(out) && j+k < len(token) && out[i+k] == token[j+k] {
				k++
			}
			if k > best {
				best = k
			}
		}
		if best >= minTokenPiece {
			b.WriteString("[token]")
			i += best
			continue
		}
		b.WriteByte(out[i])
		i++
	}
	return b.String()
}

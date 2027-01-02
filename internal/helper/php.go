// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// PHP versions: several installed side by side, one FPM pool per app.
//
// Debian 13 ships only PHP 8.4 and Ubuntu 24.04 only 8.3. Other versions come
// from the Debian PHP maintainer's repositories: deb.sury.org for Debian
// (key 1505 8500 A023 5D97 F5D1 0063 B188 E2B6 95BD 4743) and the ondrej/php
// Launchpad PPA for Ubuntu (key B8DC 7E53 9466 56EF BCE4 C1DD 71DA EAAB 4AD4 CAB6).
// Both keys are built into the agent, so a server never trusts a key it downloaded.
//
// Switching an app: start the new pool next to the old one, point the site at
// it, check the site still answers, then stop the old pool. Any failure puts
// everything back.

//go:embed keys/sury-php.gpg
var suryKey []byte

//go:embed keys/ondrej-php.gpg
var ondrejKey []byte

const (
	suryKeyring   = "/usr/share/keyrings/servernest-php-sury.gpg"
	ondrejKeyring = "/usr/share/keyrings/servernest-php-ondrej.gpg"
	surySources   = "/etc/apt/sources.list.d/servernest-php.sources"
)

// SupportedPHP are the PHP branches ServerNest can install. 7.0 to 7.4 no longer
// get security fixes; they are kept for old apps, and the dashboard makes people
// confirm that before installing or switching to one.
// All of them are in both deb.sury.org (Debian 13) and the ondrej/php PPA (Ubuntu 24.04).
var SupportedPHP = []string{"7.0", "7.1", "7.2", "7.3", "7.4", "8.2", "8.3", "8.4", "8.5"}

// Same extension set for every version, so switching rarely misses one.
var phpExtensions = []string{"fpm", "cli", "mysql", "curl", "mbstring", "xml", "zip", "gd", "intl"}

// phpBasePackages are the packages for a version. Before PHP 8.0, JSON was its
// own package; from 8.0 on it is built in and that package does not exist.
func phpBasePackages(version string) []string {
	pkgs := make([]string, 0, len(phpExtensions)+1)
	for _, x := range phpExtensions {
		pkgs = append(pkgs, "php"+version+"-"+x)
	}
	if strings.HasPrefix(version, "7.") {
		pkgs = append(pkgs, "php"+version+"-json")
	}
	return pkgs
}

// Site checks after a switch: wait, then check, this many times.
var (
	probeSettle = 2 * time.Second
	probeRounds = 3
)

var cliAltRe = regexp.MustCompile(`^/usr/bin/php[0-9]\.[0-9]{1,2}$`)

// PHPActions returns the PHP version handlers.
func PHPActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"php.versions":     e.phpVersions,
		"php.install":      e.phpInstall,
		"app.php.check":    e.appPHPCheckOp,
		"app.php.set":      e.appPHPSet,
		"app.php.settings": e.appPHPSettings,
	}
}

// installedPHP lists versions with PHP-FPM installed, oldest first.
func (e *AppEnv) installedPHP() []string {
	if rhelLayout {
		var vs []string
		for _, v := range rhelPHPVersions {
			if _, err := os.Stat(e.path(phpFpmPath(v))); err == nil {
				vs = append(vs, v)
			}
		}
		return vs
	}
	dirs, _ := filepath.Glob(e.path("/etc/php/*/fpm/pool.d"))
	var vs []string
	for _, d := range dirs {
		v := filepath.Base(filepath.Dir(filepath.Dir(d)))
		if phpVerRe.MatchString(v) {
			vs = append(vs, v)
		}
	}
	slices.SortFunc(vs, func(a, b string) int {
		if versionLess(a, b) {
			return -1
		} else if a == b {
			return 0
		}
		return 1
	})
	return vs
}

func (e *AppEnv) phpVersions(_ context.Context, op *ops.Operation) (any, error) {
	var p struct{}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	return map[string]any{"installed": nonNil(e.installedPHP()), "supported": SupportedPHP}, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (e *AppEnv) phpInstall(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Version string `json:"version"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !slices.Contains(SupportedPHP, p.Version) {
		return nil, fmt.Errorf("PHP %q is not offered; choose one of %s", p.Version, strings.Join(SupportedPHP, ", "))
	}
	if slices.Contains(e.installedPHP(), p.Version) {
		return map[string]any{"version": p.Version, "installed": e.installedPHP(), "changed": false}, nil
	}
	if rhelLayout {
		if err := e.rhelInstallPHP(ctx, p.Version); err != nil {
			return nil, err
		}
		if !slices.Contains(e.installedPHP(), p.Version) {
			return nil, fmt.Errorf("PHP %s was installed but PHP-FPM is missing", p.Version)
		}
		return e.phpInstalled(ctx, p.Version), nil
	}
	fpm := phpFpmService(p.Version)
	if !e.aptHas(ctx, fpm) {
		if err := e.addSury(ctx); err != nil {
			return nil, err
		}
		if !e.aptHas(ctx, fpm) {
			return nil, fmt.Errorf("PHP %s could not be found in the package lists", p.Version)
		}
	}
	// Installing a new version can move the "php" command to it; keep it where it was.
	prevCLI, _ := os.Readlink(e.path("/etc/alternatives/php"))
	if err := aptInstall(ctx, e.Run, phpBasePackages(p.Version)...); err != nil {
		return nil, err
	}
	if cliAltRe.MatchString(prevCLI) {
		_, _ = e.Run(ctx, "update-alternatives", "--set", "php", prevCLI)
	}
	if !slices.Contains(e.installedPHP(), p.Version) {
		return nil, fmt.Errorf("PHP %s was installed but PHP-FPM is missing", p.Version)
	}
	return e.phpInstalled(ctx, p.Version), nil
}

// phpInstalled finishes an install: graceful reloads for the new version, then the result.
func (e *AppEnv) phpInstalled(ctx context.Context, v string) map[string]any {
	res := map[string]any{"version": v, "installed": e.installedPHP(), "changed": true}
	if err := e.fpmGraceful(ctx, v); err != nil {
		res["warning"] = "PHP " + v + " works, but its reload setting could not be set: " + err.Error()
	}
	return res
}

// aptHas reports whether apt can install a package (refreshing the lists once if not).
func (e *AppEnv) aptHas(ctx context.Context, pkg string) bool {
	if suseLayout {
		out, err := e.Run(ctx, "zypper", "--quiet", "--no-refresh", "info", strings.Fields(susePackageName(pkg))[0])
		return err == nil && strings.Contains(out, "Version")
	}
	if rhelLayout {
		name := rhelPackageName(pkg)
		if name == "" {
			return true
		}
		out, err := e.Run(ctx, "dnf", "-q", "repoquery", "--qf", "%{name}\\n", name)
		return err == nil && strings.Contains(out, name)
	}
	has := func() bool {
		out, err := e.Run(ctx, "apt-cache", "policy", pkg)
		return err == nil && strings.Contains(out, "Candidate:") && !strings.Contains(out, "Candidate: (none)")
	}
	if has() {
		return true
	}
	_, _ = e.Run(ctx, "apt-get", "update")
	return has()
}

func (e *AppEnv) osRelease() (id, codename string) {
	b, err := os.ReadFile(e.path("/etc/os-release"))
	if err != nil {
		return "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_CODENAME":
			codename = v
		}
	}
	return id, codename
}

// addSury adds the PHP repository for this system: deb.sury.org on Debian,
// the ondrej/php PPA (same maintainer, Launchpad) on Ubuntu 24.04.
func (e *AppEnv) addSury(ctx context.Context) error {
	id, code := e.osRelease()
	var key []byte
	var keyring, uri, who string
	switch {
	case id == "debian" && (code == "trixie" || code == "bookworm"):
		key, keyring, uri, who = suryKey, suryKeyring, "https://packages.sury.org/php/", "deb.sury.org"
	case id == "ubuntu" && (code == "noble" || code == "jammy"):
		key, keyring, uri, who = ondrejKey, ondrejKeyring, "https://ppa.launchpadcontent.net/ondrej/php/ubuntu/", "the ondrej/php PPA"
	default:
		return errors.New("extra PHP versions are not available for this system yet; the version that comes with the system still works")
	}
	if err := writeAtomic(e.path(keyring), string(key), 0o644); err != nil {
		return err
	}
	src := "# Managed by ServerNest: extra PHP versions from " + who + ". The signing key is pinned in the agent.\n" +
		"Types: deb\nURIs: " + uri + "\nSuites: " + code + "\nComponents: main\nSigned-By: " + keyring + "\n"
	if err := writeAtomic(e.path(surySources), src, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		_ = os.Remove(e.path(surySources)) // don't leave a broken source behind
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	return nil
}

// appPHPCheckOp tells the dashboard what a move to another version would need.
func (e *AppEnv) appPHPCheckOp(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if !slices.Contains(SupportedPHP, p.Version) {
		return nil, fmt.Errorf("PHP %q is not offered", p.Version)
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("this app does not use PHP")
	}
	if !slices.Contains(e.installedPHP(), p.Version) {
		return nil, fmt.Errorf("PHP %s is not installed on this server yet", p.Version)
	}
	return e.appPHPCheck(ctx, rec, p.Version), nil
}

func (e *AppEnv) appPHPSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name              string   `json:"name"`
		Version           string   `json:"version"`
		InstallExtensions []string `json:"install_extensions"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if !slices.Contains(SupportedPHP, p.Version) {
		return nil, fmt.Errorf("PHP %q is not offered", p.Version)
	}
	if err := validExtRequest(p.InstallExtensions); err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" {
		return nil, errors.New("this app does not use PHP")
	}
	old := rec.PHPVersion
	if old == p.Version {
		return map[string]any{"name": rec.Name, "php_version": old, "changed": false}, nil
	}
	if !slices.Contains(e.installedPHP(), p.Version) {
		return nil, fmt.Errorf("PHP %s is not installed on this server yet", p.Version)
	}
	if !phpVerRe.MatchString(old) {
		return nil, errors.New("the app record on the server is damaged")
	}
	// Respect the PHP version the app asks for in composer.json.
	if c := e.composerConflict(ctx, rec.Name, p.Version); c != "" {
		return nil, errors.New(c)
	}
	// The app must have every extension it uses on the new version. Anything
	// missing is installed only if the request asked for it (or the app's Redis
	// or Memcached needs it), and only from the allowlist.
	if err := e.installExtsForChange(ctx, rec, p.Version, p.InstallExtensions); err != nil {
		return nil, err
	}

	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, err
	}
	beforeOK, _ := e.siteAnswers(ctx, rec.Domain)

	next := rec
	next.PHPVersion = p.Version
	newPool := e.path(poolFile(p.Version, rec.Name))
	undoPool := func() {
		_ = os.Remove(newPool)
		_, _ = e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(p.Version))
	}
	undoSite := func() { web.undo(ctx) }

	// 1. New pool next to the old one.
	if err := writeAtomic(newPool, poolConfig(next), 0o644); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, phpFpmBin(p.Version), "-t"); err != nil {
		_ = os.Remove(newPool)
		return nil, fmt.Errorf("PHP-FPM %s rejected the pool: %s", p.Version, lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(p.Version)); err != nil {
		undoPool()
		return nil, fmt.Errorf("could not start PHP %s: %s", p.Version, lastLine(out, err))
	}
	// The new pool starts once running requests on that version are done.
	e.waitPoolSocket(ctx, rec.Name, p.Version)
	// 2. Point the site at it.
	if err := web.write(next, false); err != nil {
		undoPool()
		return nil, err
	}
	if err := web.test(ctx, "the change"); err != nil {
		undoSite()
		undoPool()
		return nil, err
	}
	if err := web.reload(ctx); err != nil {
		undoSite()
		undoPool()
		return nil, err
	}
	// 3. Does the site still answer? Nginx swaps workers in the background after a
	// reload, so wait a moment and check a few times.
	if beforeOK {
		for i := 0; i < probeRounds; i++ {
			time.Sleep(probeSettle)
			if ok, status := e.siteAnswers(ctx, rec.Domain); !ok {
				undoSite()
				undoPool()
				return nil, fmt.Errorf("the site stopped working on PHP %s (%s), so it was switched back to PHP %s", p.Version, status, old)
			}
		}
	}
	// 4. Stop the old pool and save.
	if err := os.Remove(e.path(poolFile(old, rec.Name))); err != nil && !errors.Is(err, os.ErrNotExist) {
		undoSite()
		undoPool()
		return nil, fmt.Errorf("could not stop the PHP %s pool, so the app stays on it: %w", old, err)
	}
	warn := ""
	if out, err := e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(old)); err != nil {
		warn = "PHP " + old + " could not be reloaded: " + lastLine(out, err)
	}
	if err := e.saveApp(next); err != nil {
		// Put the old pool back, so the record and the running site still agree.
		_ = writeAtomic(e.path(poolFile(old, rec.Name)), poolConfig(rec), 0o644)
		_, _ = e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(old))
		undoSite()
		undoPool()
		return nil, fmt.Errorf("could not save the change, so the app stays on PHP %s: %w", old, err)
	}
	if next.WordPress != nil {
		if err := e.writeWPCron(next); err != nil {
			warn = "WordPress cron could not be updated: " + err.Error()
		}
	}
	res := map[string]any{"name": rec.Name, "php_version": p.Version, "previous": old, "changed": true}
	if warn != "" {
		res["warning"] = warn
	}
	return res, nil
}

// builtinOnly are parts compiled into newer PHP versions that older ones can't
// have (PHP 8.2 added random, PHP 8.5 lexbor and uri). They don't make an app
// need the newer version.
var builtinOnly = map[string]bool{"lexbor": true, "uri": true, "random": true}

// missingModules lists extensions loaded on the old version but not on the new one.
func (e *AppEnv) missingModules(ctx context.Context, oldV, newV string) []string {
	mods := func(v string) (map[string]bool, bool) {
		out, err := e.Run(ctx, "php"+v, "-m")
		if err != nil {
			return nil, false
		}
		m := map[string]bool{}
		for _, l := range strings.Split(out, "\n") {
			l = strings.ToLower(strings.TrimSpace(l))
			if l != "" && !strings.HasPrefix(l, "[") {
				m[l] = true
			}
		}
		return m, true
	}
	om, ok1 := mods(oldV)
	nm, ok2 := mods(newV)
	if !ok1 || !ok2 {
		return nil
	}
	var miss []string
	for k := range om {
		if !nm[k] && !builtinOnly[k] {
			miss = append(miss, k)
		}
	}
	slices.Sort(miss)
	return miss
}

// siteAnswers asks the local web server for the app's home page. 5xx or no answer means broken.
func (e *AppEnv) siteAnswers(ctx context.Context, domain string) (bool, string) {
	if e.Probe == nil {
		return true, ""
	}
	code, err := e.Probe(ctx, domain)
	if err != nil {
		return false, "no answer"
	}
	return code < 500, fmt.Sprintf("HTTP %d", code)
}

// HTTPProbe fetches http://<domain>/ from this server's own web server (never over the network).
func HTTPProbe(ctx context.Context, domain string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:80")
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain+"/", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "ServerNest-health-check")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// HomePage loads the app's home page from this server's own web server, for the
// check after an update. Every connection goes to 127.0.0.1; redirects are followed
// only within the app's own domain (http to https included), at most three times.
// The domain comes from the app's record, never from a request.
func HomePage(ctx context.Context, domain string) (int, []byte, error) {
	return sitePage(ctx, domain, "/")
}

// HealthPage asks for a deploy's health check page (like /up), the same way as HomePage.
// The path was checked by validHealthPath; only the status code is used.
func HealthPage(ctx context.Context, domain, path string) (int, error) {
	if path == "" || validHealthPath(path) != nil {
		return 0, errors.New("invalid health check path")
	}
	status, _, err := sitePage(ctx, domain, path)
	return status, err
}

func sitePage(ctx context.Context, domain, path string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	allowed := map[string]bool{domain: true, "www." + domain: true, strings.TrimPrefix(domain, "www."): true}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		port := "80"
		if strings.HasSuffix(addr, ":443") {
			port = "443"
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+port)
	}
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: dial,
			// nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- our own server, by its domain; test CAs on the lab are fine too
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402 -- our own server, by its domain; test CAs on the lab are fine too
			DisableKeepAlives: true,
			Proxy:             nil,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 || !allowed[req.URL.Hostname()] || req.URL.Port() != "" ||
				(req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "ServerNest-update-check")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes))
	return resp.StatusCode, body, nil
}

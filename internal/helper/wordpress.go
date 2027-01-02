// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- see the SHA-1 note in fetchWordPress
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// WordPress: install, version overview and safe updates, with WP-CLI.
//
// Everything that touches the site's files or runs its PHP is a short-lived
// systemd unit as the app's own user, in the same sandbox as cron jobs. Root
// only downloads and checks the release, and never reads or runs site PHP.
// Arguments are fixed and passed as a list, without a shell. The first admin
// password and the database password go on stdin, never in argv, and the admin
// password leaves the server only sealed to a one-time key from the API.
//
// wp-config.php sits one level above the web root, as WordPress allows, so it
// can't be downloaded even if PHP stops running.

const (
	// Update together: wp-cli-<version>.phar from the project's GitHub release.
	wpCLIVersion = "2.12.0"
	wpCLIDir     = "/usr/local/lib/servernest"
	wpCLIPath    = wpCLIDir + "/wp-cli-" + wpCLIVersion + ".phar"
	wpCLIURL     = "https://github.com/wp-cli/wp-cli/releases/download/v" + wpCLIVersion + "/wp-cli-" + wpCLIVersion + ".phar"
	wpVersionAPI = "https://api.wordpress.org/core/version-check/1.7/"

	wpCronID        = "wpcron"
	wpCronSchedule  = "*/5 * * * *"
	wpStatusTimeout = 120 // seconds per WP-CLI command when reading versions
	wpUpdateTimeout = 280 // seconds; the operation itself may run for 1800 (restore point, check and undo included)
	wpInstallStep   = 300
	maxWPDownload   = 128 << 20
	maxPharDownload = 32 << 20
	maxWPItems      = 100
	maxWPOutput     = 2 << 20
)

// wpCLISHA512 is the SHA-512 of the pinned phar. A var only so tests can pin their own bytes.
var wpCLISHA512 = "be928f6b8ca1e8dfb9d2f4b75a13aa4aee0896f8a9a0a1c45cd5d2c98605e6172e6d014dda2e27f88c98befc16c040cbb2bd1bfa121510ea5cdf5f6a30fe8832"

// Strict on purpose: systemd expands $VAR and %x in the arguments of a unit,
// so these characters must never reach a command line.
var (
	wpTitleRe   = regexp.MustCompile(`^[\p{L}\p{N} .,&'!?:()_-]{1,100}$`)
	wpUserRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,59}$`)
	wpEmailRe   = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}$`)
	wpVersionRe = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,2})?$`)
	wpSHA1Re    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// appWordPress in the app record turns on the WordPress web rules for every
// stack, so they come back with any later config rewrite or stack switch.
type appWordPress struct {
	Database string `json:"database"`
	Version  string `json:"version,omitempty"`
}

// Fetcher downloads a URL to w, at most max bytes. Tests replace it.
type Fetcher func(ctx context.Context, url string, w io.Writer, max int64) error

var wpFetchHosts = map[string]bool{"wordpress.org": true, "api.wordpress.org": true, "downloads.wordpress.org": true,
	"github.com": true, "objects.githubusercontent.com": true, "release-assets.githubusercontent.com": true,
	// Files from Wazuh's install guide, each pinned by SHA-256 (wazuh_server.go).
	"packages.wazuh.com": true, "raw.githubusercontent.com": true}

// HTTPFetch is the real Fetcher: HTTPS only, to known hosts only, also after a redirect.
func HTTPFetch(ctx context.Context, target string, w io.Writer, max int64) error {
	allowed := func(u *url.URL) bool { return u.Scheme == "https" && wpFetchHosts[u.Hostname()] }
	first, err := url.Parse(target)
	if err != nil || !allowed(first) {
		return errors.New("this download address is not allowed")
	}
	c := &http.Client{
		Timeout:   5 * time.Minute,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: nil},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 5 || !allowed(r.URL) {
				return errors.New("redirected to an address that is not allowed")
			}
			return nil
		},
	}
	var res *http.Response
	// wordpress.org rate-limits unnamed clients, so say who we are and wait briefly on a 429.
	for _, wait := range []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 0} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "ServerNest-Agent (+https://servernest.io)")
		if res, err = c.Do(req); err != nil {
			return err
		}
		if res.StatusCode != http.StatusTooManyRequests || wait == 0 {
			break
		}
		res.Body.Close()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("server answered %d", res.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, max+1))
	if err != nil {
		return err
	}
	if n > max {
		return errors.New("the download is larger than expected")
	}
	return nil
}

func (e *AppEnv) fetch(ctx context.Context, target string, w io.Writer, max int64) error {
	if e.Fetch != nil {
		return e.Fetch(ctx, target, w, max)
	}
	return HTTPFetch(ctx, target, w, max)
}

// WordPressActions returns the WordPress handlers.
func WordPressActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.wordpress.install": e.wpInstall,
		"app.wordpress.status":  e.wpStatus,
		"app.wordpress.update":  e.wpUpdate,
	}
}

func wpPublic(app string) string { return filepath.Join(appsDir, app, "public") }
func wpConfigPath(app string) string {
	return filepath.Join(appsDir, app, "wp-config.php")
}
func wpCronScript(app string) string { return filepath.Join(jobScriptDir, app, "wp-cron.sh") }
func wpCronCommand(app string) string {
	return "/bin/sh " + wpCronScript(app)
}

// wpCommand is the argument list that starts WP-CLI for one app. Never root: it
// always runs under systemd-run with User= from the sandbox.
func wpCommand(rec appRecord, timeout int, args ...string) []string {
	cmd := []string{"/usr/bin/timeout", "--kill-after=10", strconv.Itoa(timeout), phpBinPath(rec.PHPVersion), wpCLIPath,
		"--path=" + wpPublic(rec.Name), "--no-color"}
	return append(cmd, args...)
}

// wpUnitArgs are the systemd-run options for one step as the app's user.
func wpUnitArgs(rec appRecord, step string, extra ...string) []string {
	home := filepath.Join(appsDir, rec.Name)
	args := []string{"--unit=servernest-app-" + rec.Name + "-wp-" + step, "--description=ServerNest WordPress " + step + " for app " + rec.Name,
		"--wait", "--collect", "--quiet"}
	for _, l := range strings.Split(strings.TrimSpace(sandbox(rec.Name)), "\n") {
		args = append(args, "-p", l)
	}
	args = append(args, "-p", "SyslogIdentifier=app-"+rec.Name+"-wp", "-p", "UMask=0027",
		"-E", "HOME="+home, "-E", "WP_CLI_CACHE_DIR="+home+"/.wp-cli/cache", "-E", "WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1")
	return append(args, extra...)
}

// wpApp loads a WordPress app by name.
func (e *AppEnv) wpApp(name string) (appRecord, error) {
	if !appNameRe.MatchString(name) {
		return appRecord{}, errors.New("unknown app")
	}
	rec, err := e.readApp(name)
	if err != nil {
		return appRecord{}, err
	}
	if rec.WordPress == nil || rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return appRecord{}, errors.New("this app does not have WordPress")
	}
	return rec, nil
}

// ensureWPCLI puts the pinned WP-CLI on the server, root-owned. Whatever is there
// is checked every time, so a changed file is replaced before it is run.
func (e *AppEnv) ensureWPCLI(ctx context.Context) error {
	p := e.path(wpCLIPath)
	if sum, err := fileSHA512(p); err == nil && sum == wpCLISHA512 && (e.Root != "" || CheckRootOwned(p) == nil) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".wp-cli-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha512.New()
	if err := e.fetch(ctx, wpCLIURL, io.MultiWriter(tmp, h), maxPharDownload); err != nil {
		return fmt.Errorf("could not download WP-CLI: %v", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != wpCLISHA512 {
		return errors.New("the WP-CLI download did not match its checksum, so it was not installed")
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if e.Root == "" {
		if err := os.Chown(tmp.Name(), 0, 0); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), p)
}

func fileSHA512(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// wpDownload gets the current release and checks it against the checksum that
// wordpress.org publishes. It returns the version and a root-only file.
func (e *AppEnv) wpDownload(ctx context.Context, app string) (version, file string, err error) {
	var api bytes.Buffer
	if err := e.fetch(ctx, wpVersionAPI, &api, 1<<20); err != nil {
		return "", "", fmt.Errorf("could not ask wordpress.org for the current version: %v", err)
	}
	var offers struct {
		Offers []struct {
			Version string `json:"version"`
		} `json:"offers"`
	}
	if json.Unmarshal(api.Bytes(), &offers) != nil || len(offers.Offers) == 0 || !wpVersionRe.MatchString(offers.Offers[0].Version) {
		return "", "", errors.New("wordpress.org did not give a usable version number")
	}
	version = offers.Offers[0].Version
	base := "https://wordpress.org/wordpress-" + version + ".tar.gz"

	var sum bytes.Buffer
	if err := e.fetch(ctx, base+".sha1", &sum, 256); err != nil {
		return "", "", fmt.Errorf("could not get the WordPress checksum: %v", err)
	}
	fields := strings.Fields(sum.String())
	if len(fields) == 0 || !wpSHA1Re.MatchString(fields[0]) {
		return "", "", errors.New("wordpress.org did not publish a usable checksum, so nothing was installed")
	}

	dir := filepath.Join(e.StateDir, "wordpress")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	file = filepath.Join(dir, app+".tar.gz")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	// nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1 -- wordpress.org only publishes a SHA-1 checksum
	h := sha1.New() // #nosec G401 -- wordpress.org only publishes a SHA-1 checksum; the download itself is over HTTPS
	if err := e.fetch(ctx, base, io.MultiWriter(f, h), maxWPDownload); err != nil {
		_ = os.Remove(file)
		return "", "", fmt.Errorf("could not download WordPress: %v", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != fields[0] {
		_ = os.Remove(file)
		return "", "", errors.New("the WordPress download did not match its published checksum, so it was not installed")
	}
	return version, file, nil
}

// wpEmptySite refuses an app that already has a site. Only the placeholder page may be there.
func (e *AppEnv) wpEmptySite(app string) error {
	dir := e.path(wpPublic(app))
	fi, err := os.Lstat(dir)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("this app deploys from Git. WordPress can only be installed on an empty app")
	}
	if err != nil || !fi.IsDir() {
		return errors.New("the app's public folder is missing")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, x := range entries {
		if x.Name() != "index.html" {
			return errors.New("this app already has files in its public folder. WordPress can only be installed on an empty app")
		}
	}
	if _, err := os.Lstat(e.path(wpConfigPath(app))); err == nil {
		return errors.New("this app already has a wp-config.php")
	}
	return nil
}

func wpSalt() (string, error) {
	raw := make([]byte, 48)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil // only letters, digits, - and _
}

// wpConfig builds wp-config.php. Every value is a checked name, a domain or
// generated by us, so none of them can break out of its quotes.
func wpConfig(rec appRecord, db, password string) (string, error) {
	var b strings.Builder
	b.WriteString("<?php\n// Made by ServerNest. File edits from the admin area are off.\n")
	def := func(k, v string) { b.WriteString("define( '" + k + "', '" + v + "' );\n") }
	def("DB_NAME", db)
	def("DB_USER", db)
	def("DB_PASSWORD", password)
	def("DB_HOST", "localhost")
	def("DB_CHARSET", "utf8mb4")
	def("DB_COLLATE", "")
	for _, k := range []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"} {
		s, err := wpSalt()
		if err != nil {
			return "", err
		}
		def(k, s)
	}
	// The address follows HTTPS, so turning HTTPS on later needs no change here and can't cause a redirect loop.
	b.WriteString("$servernest_scheme = ( ! empty( $_SERVER['HTTPS'] ) && 'off' !== $_SERVER['HTTPS'] ) ? 'https' : 'http';\n")
	b.WriteString("define( 'WP_HOME', $servernest_scheme . '://" + rec.Domain + "' );\n")
	b.WriteString("define( 'WP_SITEURL', $servernest_scheme . '://" + rec.Domain + "' );\n")
	b.WriteString("define( 'DISABLE_WP_CRON', true );\ndefine( 'DISALLOW_FILE_EDIT', true );\ndefine( 'WP_DEBUG', false );\n")
	b.WriteString("$table_prefix = 'wp_';\n")
	b.WriteString("if ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', '" + wpPublic(rec.Name) + "/' );\n}\nrequire_once ABSPATH . 'wp-settings.php';\n")
	return b.String(), nil
}

// wpCronBody runs due WordPress tasks with the app's current PHP. It is a file,
// so the job's command stays the same when the app changes PHP version.
func wpCronBody(rec appRecord) string {
	return "#!/bin/sh\n# Managed by ServerNest. Changes here are overwritten.\nexec " + phpBinPath(rec.PHPVersion) + " " + wpCLIPath +
		" --path=" + wpPublic(rec.Name) + " --no-color cron event run --due-now\n"
}

func (e *AppEnv) writeWPCron(rec appRecord) error {
	_, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return err
	}
	f := e.path(wpCronScript(rec.Name))
	if err := writeAtomic(f, wpCronBody(rec), 0o640); err != nil {
		return err
	}
	if err := os.Chown(f, 0, gid); err != nil && e.Root == "" {
		return err
	}
	return nil
}

func (e *AppEnv) wpInstall(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name       string `json:"name"`
		Title      string `json:"title"`
		AdminUser  string `json:"admin_user"`
		AdminEmail string `json:"admin_email"`
		Database   string `json:"database"`
		RevealKey  string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if !wpTitleRe.MatchString(p.Title) {
		return nil, errors.New("the site title has characters that are not allowed")
	}
	if !wpUserRe.MatchString(p.AdminUser) {
		return nil, errors.New("the admin user name has characters that are not allowed")
	}
	if len(p.AdminEmail) > 190 || !wpEmailRe.MatchString(p.AdminEmail) {
		return nil, errors.New("that is not a valid admin email address")
	}
	if !validDBName(p.Database) {
		return nil, errors.New("that is not a valid database name")
	}
	revealKey, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("WordPress needs a PHP app")
	}
	if rec.WordPress != nil {
		return nil, errors.New("this app already has WordPress")
	}
	if err := e.wpEmptySite(rec.Name); err != nil {
		return nil, err
	}
	if _, err := os.Stat(e.path(phpBinPath(rec.PHPVersion))); err != nil {
		return nil, fmt.Errorf("PHP %s command line is not installed on this server", rec.PHPVersion)
	}
	if err := e.ensureWPCLI(ctx); err != nil {
		return nil, err
	}
	version, tarball, err := e.wpDownload(ctx, rec.Name)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tarball)

	// The database comes through the normal path. The password is sealed to a
	// key that only lives here, so it is only ever in memory and in wp-config.php.
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dbOut, err := e.internalOp(ctx, e.dbCreate, map[string]any{"app": rec.Name, "name": p.Database,
		"reveal_key": base64.StdEncoding.EncodeToString(pub[:])})
	if err != nil {
		return nil, fmt.Errorf("could not create the database: %v", err)
	}
	dbPassword, err := openSealed(dbOut, pub, priv)
	if err != nil {
		_, _ = e.internalOp(ctx, e.dbDelete, map[string]any{"name": p.Database})
		return nil, err
	}
	adminPassword, err := newPassword()
	if err != nil {
		_, _ = e.internalOp(ctx, e.dbDelete, map[string]any{"name": p.Database})
		return nil, err
	}

	// From here on, undo everything if a step fails.
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		_, _ = e.internalOp(ctx, e.dbDelete, map[string]any{"name": p.Database})
		return nil, err
	}
	fail := func(cause error) (any, error) {
		// The clean-up must still run when the step failed because time ran out.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		e.wpCleanFiles(uctx, rec)
		web.undo(uctx)
		_ = e.saveApp(rec)
		_ = e.internalOpErr(uctx, e.dbDelete, map[string]any{"name": p.Database})
		msg := strings.ReplaceAll(strings.ReplaceAll(cause.Error(), adminPassword, "***"), dbPassword, "***")
		return nil, errors.New(msg)
	}

	// 1. Web rules first, so uploads and the setup pages are closed before any WordPress file exists.
	next := rec
	next.WordPress = &appWordPress{Database: p.Database, Version: version}
	if err := web.write(next, false); err != nil {
		return fail(err)
	}
	if err := web.test(ctx, "the WordPress rules"); err != nil {
		return fail(err)
	}
	if err := web.reload(ctx); err != nil {
		return fail(err)
	}
	if err := e.saveApp(next); err != nil {
		return fail(err)
	}

	// 2. Unpack as the app user. systemd (root) opens the checked file, so the app user never gets a path to it.
	args := wpUnitArgs(rec, "unpack", "-p", "StandardInput=file:"+tarball)
	args = append(args, "/usr/bin/timeout", "--kill-after=10", strconv.Itoa(wpInstallStep), "/usr/bin/tar", "-xzf", "-",
		"-C", wpPublic(rec.Name), "--strip-components=1", "--no-same-owner", "--no-same-permissions")
	if out, err := e.Run(ctx, "systemd-run", args...); err != nil {
		return fail(fmt.Errorf("could not unpack WordPress: %s", lastLine(out, err)))
	}

	// 3. wp-config.php, written by the app user, private to it.
	config, err := wpConfig(rec, p.Database, dbPassword)
	if err != nil {
		return fail(err)
	}
	args = wpUnitArgs(rec, "config", "--pipe", "-p", "UMask=0077")
	args = append(args, "/usr/bin/dd", "of="+wpConfigPath(rec.Name), "status=none")
	if out, err := e.runUnitInput(ctx, config, args); err != nil {
		return fail(fmt.Errorf("could not write wp-config.php: %s", lastLine(out, err)))
	}

	// 4. The install. The password goes on stdin (WP-CLI's --prompt).
	args = wpUnitArgs(rec, "install", "--pipe")
	args = append(args, wpCommand(rec, wpInstallStep, "core", "install", "--url=http://"+rec.Domain, "--title="+p.Title,
		"--admin_user="+p.AdminUser, "--admin_email="+p.AdminEmail, "--skip-email", "--prompt=admin_password")...)
	if out, err := e.runUnitInput(ctx, adminPassword+"\n", args); err != nil {
		return fail(fmt.Errorf("WordPress could not be installed: %s", lastLine(out, err)))
	}

	// 5. Real cron instead of WP-Cron, through the jobs feature so it shows on the Cron page.
	jobs := appJobs{}
	if next.Jobs != nil {
		jobs = *next.Jobs
	}
	jobs.Cron = append(jobs.Cron, cronJob{ID: wpCronID, Schedule: wpCronSchedule, Command: wpCronCommand(rec.Name)})
	if err := e.internalOpErr(ctx, e.appJobsSet, map[string]any{"name": rec.Name, "cron": jobs.Cron, "workers": orEmpty(jobs.Workers)}); err != nil {
		_ = e.removeCron(ctx, rec.Name, wpCronID)
		return fail(err)
	}
	cronRec, err := e.readApp(rec.Name)
	if err != nil {
		_ = e.removeCron(ctx, rec.Name, wpCronID)
		return fail(err)
	}
	if err := e.writeWPCron(cronRec); err != nil {
		_ = e.removeCron(ctx, rec.Name, wpCronID)
		_ = e.saveApp(next)
		return fail(err)
	}

	// 6. The placeholder page goes last, so the site is never without an index before WordPress is ready.
	args = wpUnitArgs(rec, "tidy")
	args = append(args, "/usr/bin/rm", "-f", filepath.Join(wpPublic(rec.Name), "index.html"))
	_, _ = e.Run(ctx, "systemd-run", args...)

	sealed, err := box.SealAnonymous(nil, []byte(adminPassword), revealKey, rand.Reader)
	if err != nil {
		return fail(err)
	}
	return map[string]any{"name": rec.Name, "version": version, "database": p.Database, "admin_user": p.AdminUser,
		"cron_job": wpCronID, "sealed_password": base64.StdEncoding.EncodeToString(sealed)}, nil
}

func orEmpty(w []worker) []worker {
	if w == nil {
		return []worker{}
	}
	return w
}

// internalOp runs another handler in-process with a JSON payload.
func (e *AppEnv) internalOp(ctx context.Context, h ops.Handler, payload any) (any, error) {
	b, _ := json.Marshal(payload)
	return h(ctx, &ops.Operation{Payload: b})
}

func (e *AppEnv) internalOpErr(ctx context.Context, h ops.Handler, payload any) error {
	_, err := e.internalOp(ctx, h, payload)
	return err
}

func openSealed(out any, pub, priv *[32]byte) (string, error) {
	m, _ := out.(map[string]any)
	s, _ := m["sealed_password"].(string)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || s == "" {
		return "", errors.New("the database password could not be read")
	}
	plain, ok := box.OpenAnonymous(nil, raw, pub, priv)
	if !ok {
		return "", errors.New("the database password could not be read")
	}
	return string(plain), nil
}

// wpCleanFiles removes what a failed install unpacked, as the app user, keeping the placeholder page.
func (e *AppEnv) wpCleanFiles(ctx context.Context, rec appRecord) {
	args := wpUnitArgs(rec, "clean")
	args = append(args, "/usr/bin/find", wpPublic(rec.Name), "-mindepth", "1", "!", "-name", "index.html", "-delete")
	_, _ = e.Run(ctx, "systemd-run", args...)
	args = wpUnitArgs(rec, "clean-config")
	args = append(args, "/usr/bin/rm", "-f", wpConfigPath(rec.Name))
	_, _ = e.Run(ctx, "systemd-run", args...)
}

// wpResult runs one WP-CLI command and returns its stdout. systemd (root) opens
// the result file, so the app user can't point it anywhere else.
func (e *AppEnv) wpResult(ctx context.Context, rec appRecord, step string, timeout int, mergeErr bool, args ...string) ([]byte, error) {
	dir := filepath.Join(e.StateDir, "wordpress")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	res := filepath.Join(dir, rec.Name+"-"+step+".out")
	_ = os.Remove(res)
	defer os.Remove(res)
	errTo := "journal"
	if mergeErr {
		errTo = "append:" + res
	}
	stdout := "file:" + res
	if mergeErr {
		stdout = "append:" + res
	}
	cmd := wpUnitArgs(rec, step, "-p", "StandardOutput="+stdout, "-p", "StandardError="+errTo)
	cmd = append(cmd, wpCommand(rec, timeout, args...)...)
	out, runErr := e.Run(ctx, "systemd-run", cmd...)
	f, err := os.Open(res)
	if err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("WP-CLI did not run: %s", lastLine(out, runErr))
		}
		return nil, errors.New("WP-CLI gave no result")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxWPOutput+1))
	if err != nil || len(b) > maxWPOutput {
		return nil, errors.New("the WP-CLI result could not be read or is too large")
	}
	if runErr != nil {
		return b, fmt.Errorf("WP-CLI stopped with an error: %s", clip(lastLine(string(b), runErr), 200))
	}
	return b, nil
}

type wpItem struct {
	Name          string `json:"name"`
	Status        string `json:"status"`
	Version       string `json:"version"`
	UpdateVersion string `json:"update_version"`
}

// wpJSONList finds the JSON list in WP-CLI output. PHP notices can come before it.
func wpJSONList(b []byte) []byte {
	i, j := bytes.IndexByte(b, '['), bytes.LastIndexByte(b, ']')
	if i < 0 || j < i {
		return nil
	}
	return b[i : j+1]
}

func parseWPItems(b []byte) ([]map[string]any, error) {
	list := wpJSONList(b)
	if list == nil {
		if len(bytes.TrimSpace(b)) == 0 {
			return []map[string]any{}, nil
		}
		return nil, errors.New("WP-CLI gave no readable list")
	}
	var items []wpItem
	if err := json.Unmarshal(list, &items); err != nil {
		return nil, errors.New("WP-CLI gave no readable list")
	}
	out := []map[string]any{}
	for i, x := range items {
		if i >= maxWPItems {
			break
		}
		out = append(out, map[string]any{"name": clip(x.Name, 100), "status": clip(x.Status, 20),
			"version": clip(x.Version, 40), "update_version": clip(x.UpdateVersion, 40)})
	}
	return out, nil
}

func (e *AppEnv) wpReadStatus(ctx context.Context, rec appRecord) (map[string]any, error) {
	if err := e.ensureWPCLI(ctx); err != nil {
		return nil, err
	}
	safe := []string{"--skip-plugins", "--skip-themes"}
	run := func(step string, args ...string) ([]byte, error) {
		return e.wpResult(ctx, rec, step, wpStatusTimeout, false, append(args, safe...)...)
	}
	v, err := run("version", "core", "version")
	if err != nil {
		return nil, err
	}
	update := ""
	if b, err := run("check-core", "core", "check-update", "--format=json", "--fields=version,update_type"); err == nil {
		if list := wpJSONList(b); list != nil {
			var offers []struct {
				Version string `json:"version"`
			}
			if json.Unmarshal(list, &offers) == nil && len(offers) > 0 {
				update = clip(offers[0].Version, 40)
			}
		}
	} else {
		return nil, err
	}
	plugins, err := run("list-plugins", "plugin", "list", "--format=json", "--fields=name,status,version,update_version")
	if err != nil {
		return nil, err
	}
	themes, err := run("list-themes", "theme", "list", "--format=json", "--fields=name,status,version,update_version")
	if err != nil {
		return nil, err
	}
	pl, err := parseWPItems(plugins)
	if err != nil {
		return nil, err
	}
	th, err := parseWPItems(themes)
	if err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "core": map[string]any{"version": clip(strings.TrimSpace(string(v)), 40), "update_version": update},
		"plugins": pl, "themes": th}, nil
}

func (e *AppEnv) wpStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.wpApp(p.Name)
	if err != nil {
		return nil, err
	}
	return e.wpReadStatus(ctx, rec)
}

// wpUpdate runs one fixed update. Plugins and themes are not loaded while it runs,
// so a broken plugin can't stop its own update. A restore point is taken first;
// if the update fails or breaks the home page, it is undone (auto_undo, on unless
// turned off) or can be undone from the dashboard.
func (e *AppEnv) wpUpdate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string `json:"name"`
		Action   string `json:"action"`
		AutoUndo *bool  `json:"auto_undo"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.wpApp(p.Name)
	if err != nil {
		return nil, err
	}
	var args []string
	switch p.Action {
	case "core":
		args = []string{"core", "update"}
	case "plugins":
		args = []string{"plugin", "update", "--all"}
	case "themes":
		args = []string{"theme", "update", "--all"}
	default:
		return nil, errors.New("action must be core, plugins or themes")
	}
	if err := e.ensureWPCLI(ctx); err != nil {
		return nil, err
	}
	su, err := e.beginSafeUpdate(ctx, rec, "wordpress", p.Action)
	if err != nil {
		return nil, err
	}
	safe := []string{"--skip-plugins", "--skip-themes"}
	_, updErr := e.wpResult(ctx, rec, "update-"+p.Action, wpUpdateTimeout, true, append(args, safe...)...)
	if updErr == nil && p.Action == "core" {
		_, updErr = e.wpResult(ctx, rec, "update-db", wpStatusTimeout, true, append([]string{"core", "update-db"}, safe...)...)
	}
	outcome := e.finishUpdate(ctx, rec, su.point, updErr, p.AutoUndo == nil || *p.AutoUndo)
	st, err := e.wpReadStatus(ctx, rec)
	if err != nil {
		st = map[string]any{"status_error": "the new versions could not be read"}
	}
	st["action"] = p.Action
	st["safety"] = outcome
	return st, nil
}

// --- Web rules ---

// These paths are refused on every stack. PHP in uploads is the usual way a
// bad upload turns into running code, and install.php must not be open in the
// short time before the install has finished.
const (
	wpBlockedExact   = `xmlrpc\.php|wp-config\.php|wp-admin/install\.php|wp-admin/setup-config\.php`
	wpUploadsPHPExpr = `^/wp-content/uploads/.*\.(?:php[0-9]?|phtml|phar)(?:$|/)`
)

// A visitor may open the login page about once a second, with short bursts. Without this,
// a flood of login attempts keeps every PHP worker busy.
const (
	wpLoginRate  = "60r/m"
	wpLoginBurst = "10"
)

func wpLoginZone(r appRecord) string { return "sn_login_" + strings.ReplaceAll(r.Name, "-", "_") }

// wpNginxTop goes outside the server blocks. Only the login page gets a key;
// requests with an empty key are not counted.
func wpNginxTop(r appRecord) string {
	if r.WordPress == nil {
		return ""
	}
	z := wpLoginZone(r)
	return "map $uri $" + z + " {\n    default \"\";\n    /wp-login.php $binary_remote_addr;\n}\n" +
		"limit_req_zone $" + z + " zone=" + z + ":1m rate=" + wpLoginRate + ";\n"
}

// wpNginxRules go before the PHP location: Nginx uses the first matching regex.
func wpNginxRules(r appRecord) string {
	if r.WordPress == nil {
		return ""
	}
	return `
    # WordPress: never served.
    limit_req zone=` + wpLoginZone(r) + ` burst=` + wpLoginBurst + ` nodelay;
    limit_req_status 429;
    location ~ ^/(?:` + wpBlockedExact + `)$ { deny all; }
    location ~* ` + wpUploadsPHPExpr + ` { deny all; }
`
}

// wpApacheRules can't be changed by a .htaccess file: Location sections are applied last.
func wpApacheRules(r appRecord) string {
	if r.WordPress == nil {
		return ""
	}
	return `
    # WordPress: never served, whatever a .htaccess file says.
    <LocationMatch "^/(?:` + wpBlockedExact + `)$">
        Require all denied
    </LocationMatch>
    <LocationMatch "(?i)` + wpUploadsPHPExpr + `">
        Require all denied
    </LocationMatch>
`
}

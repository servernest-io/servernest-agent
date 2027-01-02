// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/sqlread"
)

// Apps: one Linux user, one PHP-FPM pool, one Nginx site and one folder per app.
//
// Every config change follows the same steps: write the new file next to the
// old one, run the service's own config test, then reload. If a step fails,
// everything created for the app is removed again.

const (
	appsDir     = "/srv/apps"
	nginxAvail  = "/etc/nginx/sites-available"
	nginxEnable = "/etc/nginx/sites-enabled"
)

// The web server's account; Rocky uses another name.
var webUser = "www-data"

var (
	appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,26}[a-z0-9]$`)
	domainRe  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	phpVerRe  = regexp.MustCompile(`^[0-9]\.[0-9]{1,2}$`)
)

// PHP packages for a new server (distribution defaults; more versions come with #21).
var phpPackages = []string{"php-fpm", "php-cli", "php-mysql", "php-curl", "php-mbstring", "php-xml", "php-zip", "php-gd", "php-intl"}

// AppEnv is what the app actions need from the system. Tests replace all of it.
type AppEnv struct {
	Run      Exec
	RunInput ExecInput                                                         // like Run, with text on stdin (SQL, so passwords never appear in argv)
	RunEnv   ExecEnv                                                           // like Run, with extra environment (backup secrets)
	RunStdin ExecStdin                                                         // like RunEnv, with a stream on stdin (database dumps); nil uses the real one
	RunLarge Exec                                                              // like Run, for long output; nil uses Run
	Fetch    Fetcher                                                           // downloads WordPress and WP-CLI; nil uses the real one
	Stream   Streamer                                                          // runs a command with streams on stdin/stdout (migrations)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error) // nil skips reachability checks (tests)
	Root     string                                                            // filesystem prefix; "" on a real server
	StateDir string                                                            // helper state (root-owned): the list of apps we created
	// ControlHost is the control plane's API host (agent.json api_url). Database dump
	// transfers (servernest.io#265) go to this host only; empty turns them off.
	ControlHost string
	Lookup      func(name string) (uid, gid int, err error)
	Probe       func(ctx context.Context, domain string) (status int, err error)              // nil skips site checks (tests)
	Page        func(ctx context.Context, domain string) (status int, body []byte, err error) // the home page for update checks; nil skips them (tests)
	Health      func(ctx context.Context, domain, path string) (status int, err error)        // a deploy's health check page; nil skips it (tests)
	TLSProbe    func(ctx context.Context, domain string) error                                // nil skips HTTPS checks (tests)
	Resolve     func(ctx context.Context, host string) ([]string, error)                      // nil skips DNS checks (tests)
	// OwnAddrs lists this server's own addresses (InterfaceAddrs), which outbound checks always refuse
	// (servernest.io#520). nil skips that check (tests); the helper always sets it.
	OwnAddrs func() ([]netip.Addr, error)
	// Agent updates (agentupdate.go). All optional: "" / nil / 0 use the real version, clock, wait and helper check.
	AgentVersion string
	Now          func() time.Time
	UpdateWait   time.Duration
	PingHelper   func(ctx context.Context, socket string) error
	Self         string // this program, run by the firewall undo timer; "" uses os.Executable
	// The Wazuh server's API (wazuh_api.go). nil uses the real one on 127.0.0.1:55000 (tests use a fake).
	WazuhAPI    *http.Client
	WazuhAPIURL string
	// The Wazuh dashboard check after the door opens it (wazuh_door.go, servernest.io#474). nil asks
	// the real dashboard on 127.0.0.1:8443; 0 uses the real wait (tests use a fake and a short wait).
	WazuhDash     func(ctx context.Context) error
	WazuhDashWait time.Duration
	// DataOpen opens a read-only session for the data browser (dbdata.go, servernest.io#265).
	// nil uses sqlread.Open (tests use a fake).
	DataOpen func(ctx context.Context, t sqlread.Target) (sqlread.Session, error)
	dataMu   sync.Mutex // one read-only login set-up at a time
	// DataOpenWrite opens the write session for "edit one row" (dbedit.go, servernest.io#265
	// step B). nil uses sqlread.OpenWrite (tests use a fake).
	DataOpenWrite func(ctx context.Context, t sqlread.Target) (sqlread.WriteSession, error)
	dataEditMu    sync.Mutex // one row change at a time (the write login is per database)
	// apacheVer caches the Apache version for the WebSockets check (proxyapp.go, servernest.io#588).
	apacheVer apacheVerCache
}

// LookupUser resolves a Linux user and its primary group.
func LookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

type appRecord struct {
	Name       string        `json:"name"`
	Domain     string        `json:"domain"`
	Runtime    string        `json:"runtime"`
	PHPVersion string        `json:"php_version,omitempty"`
	PHP        *PHPSettings  `json:"php,omitempty"`  // nil: defaults
	Jobs       *appJobs      `json:"jobs,omitempty"` // cron jobs and workers
	Redis      *appRedis     `json:"redis,omitempty"`
	Memcached  *appMemcached `json:"memcached,omitempty"`
	Varnish    *appVarnish   `json:"varnish,omitempty"`    // full-page cache; changes the web server chain
	SSL        *appSSL       `json:"ssl,omitempty"`        // HTTPS certificate
	SFTP       *appSFTP      `json:"sftp,omitempty"`       // SSH keys for SFTP
	Shell      bool          `json:"shell,omitempty"`      // shell (SSH) access turned on
	Git        *appGit       `json:"git,omitempty"`        // deploy from Git (git.go)
	WordPress  *appWordPress `json:"wordpress,omitempty"`  // installed by ServerNest; turns on the WordPress web rules
	Framework  *appFramework `json:"framework,omitempty"`  // one-click install (installers.go); turns on its web rules
	StagingOf  string        `json:"staging_of,omitempty"` // a staging copy of this live app (staging.go): noindex, push back to it only
	SystemUser string        `json:"system_user"`
	Domains    []appDomain   `json:"domains,omitempty"` // extra domains, each with its own certificate (domains.go)
	// Maintenance: every PHP request gets the "back in a few minutes" page (maintenance.go, servernest.io#267).
	Maintenance bool `json:"maintenance,omitempty"`
	// Proxy: an "App on a port" (runtime "proxy") sends visitors to 127.0.0.1:<port> (proxyapp.go, servernest.io#588).
	Proxy *appProxy `json:"proxy,omitempty"`
}

func (e *AppEnv) path(p string) string { return filepath.Join(e.Root, p) }
func (e *AppEnv) recordPath(name string) string {
	return filepath.Join(e.StateDir, "apps", name+".json")
}

func appUser(name string) string  { return "app-" + name }
func siteFile(name string) string { return "servernest-" + name + ".conf" }
func poolName(name string) string { return "servernest-" + name }

// One socket per app and PHP version, so a new version can start before the old one stops.
func socketPath(name, ver string) string {
	dir := "/run/php/"
	if rhelLayout {
		dir = "/run/php-fpm/"
		if rhelRemi(ver) {
			dir = remiRunDir(ver)
		}
	}
	return dir + "servernest-" + name + "-" + strings.ReplaceAll(ver, ".", "") + ".sock"
}
func poolFile(v, name string) string {
	if rhelRemi(v) {
		return "/etc/opt/remi/" + remiName(v) + "/php-fpm.d/" + poolName(name) + ".conf"
	}
	if suseLayout {
		return susePoolDir + poolName(name) + ".conf"
	}
	if rhelLayout {
		return "/etc/php-fpm.d/" + poolName(name) + ".conf"
	}
	return "/etc/php/" + v + "/fpm/pool.d/" + poolName(name) + ".conf"
}

// AppActions returns the app handlers.
func AppActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.create": e.afterAppChange(e.create),
		"app.delete": e.afterAppChange(e.delete),
	}
}

func (e *AppEnv) create(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name    string `json:"name"`
		Domain  string `json:"domain"`
		Runtime string `json:"runtime"`
		// "App on a port" only (servernest.io#588).
		Port       int  `json:"port,omitempty"`
		WebSockets bool `json:"websockets,omitempty"`
		BodyMB     int  `json:"body_mb,omitempty"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) || strings.Contains(p.Name, "--") {
		return nil, errors.New("app names use 3-28 lowercase letters, digits and dashes")
	}
	if len(p.Domain) > 253 || !domainRe.MatchString(p.Domain) {
		return nil, errors.New("that is not a valid domain name")
	}
	var proxy *appProxy
	switch p.Runtime {
	case "php", "static":
		if p.Port != 0 || p.WebSockets || p.BodyMB != 0 {
			return nil, errors.New("only an app on a port takes a port")
		}
	case runtimeProxy:
		proxy = &appProxy{Port: p.Port, WebSockets: p.WebSockets, BodyMB: p.BodyMB}
		if err := proxy.validate(); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("runtime must be php, static or proxy")
	}
	if _, err := os.Stat(e.recordPath(p.Name)); err == nil {
		return nil, errors.New("an app with this name already exists on the server")
	}
	if _, err := os.Stat(e.runtimeRecordPath(p.Name)); err == nil {
		return nil, errors.New("a runtime app with this name already exists on the server")
	}
	if _, _, err := e.Lookup(appUser(p.Name)); err == nil {
		return nil, fmt.Errorf("the Linux user %s already exists; choose another app name", appUser(p.Name))
	}
	if _, err := os.Lstat(e.path(filepath.Join(appsDir, p.Name))); err == nil {
		return nil, fmt.Errorf("the folder %s/%s already exists; choose another app name", appsDir, p.Name)
	}
	if err := e.domainFree(p.Domain); err != nil {
		return nil, err
	}
	if proxy != nil {
		if err := e.proxyPortFree(proxy.Port); err != nil {
			return nil, err
		}
		// Nothing answering means a typo or a stopped container: keep the domain off.
		if err := e.proxyCheckPort(ctx, proxy.Port); err != nil {
			return nil, err
		}
	}
	// Someone else's file with our name would be overwritten, then deleted with the app.
	for _, dir := range []string{nginxAvail, nginxEnable, apacheAvail, apacheEnable} {
		if _, err := os.Lstat(e.path(filepath.Join(dir, siteFile(p.Name)))); err == nil {
			return nil, fmt.Errorf("the web server file %s/%s already exists; choose another app name or remove that file", dir, siteFile(p.Name))
		}
	}

	if proxy != nil && proxy.WebSockets {
		// Refused before anything is installed or written (servernest.io#588).
		stack, err := e.webStack()
		if err != nil {
			return nil, err
		}
		if proxyNeedsApacheWebSockets(stack, appRecord{Runtime: runtimeProxy, Proxy: proxy}) {
			if err := e.apacheWebSocketsOK(ctx); err != nil {
				return nil, err
			}
		}
	}
	if err := e.ensureStack(ctx, p.Runtime == "php"); err != nil {
		return nil, err
	}
	rec := appRecord{Name: p.Name, Domain: p.Domain, Runtime: p.Runtime, SystemUser: appUser(p.Name), Proxy: proxy}
	if p.Runtime == "php" {
		v, err := e.phpVersion()
		if err != nil {
			return nil, err
		}
		rec.PHPVersion = v
	}

	// From here on, undo everything if a step fails.
	if err := e.build(ctx, rec); err != nil {
		var reload *webReloadError
		if rerr := e.remove(ctx, rec); rerr != nil && !errors.As(rerr, &reload) {
			return nil, fmt.Errorf("%v (clean-up also failed: %v)", err, rerr)
		}
		return nil, err
	}
	out := map[string]any{
		"name": rec.Name, "domain": rec.Domain, "runtime": rec.Runtime, "php_version": rec.PHPVersion,
		"system_user": rec.SystemUser, "document_root": filepath.Join(appsDir, rec.Name, "public"),
	}
	if proxy != nil {
		out["port"] = proxy.Port
		// Open on a public address too: anyone can skip the domain and HTTPS (servernest.io#588).
		out["exposed"] = e.proxyExposed(proxy.Port)
	}
	return out, nil
}

func (e *AppEnv) build(ctx context.Context, rec appRecord) (err error) {
	u := rec.SystemUser
	if out, err := e.Run(ctx, "useradd", "--system", "--user-group", "--no-create-home",
		"--home-dir", filepath.Join(appsDir, rec.Name), "--shell", "/usr/sbin/nologin", u); err != nil {
		return fmt.Errorf("could not create the Linux user: %s", lastLine(out, err))
	}
	// The web server reads files through the app's group; PHP runs as the app user.
	if out, err := e.Run(ctx, "gpasswd", "-a", webUser, u); err != nil {
		return fmt.Errorf("could not give the web server read access: %s", lastLine(out, err))
	}
	uid, gid, err := e.Lookup(u)
	if err != nil {
		return fmt.Errorf("new user not found: %v", err)
	}

	home := e.path(filepath.Join(appsDir, rec.Name))
	// The web server must be able to pass through /srv/apps (0711: enter, but not list); each app folder is 0750.
	if err := os.MkdirAll(e.path(appsDir), 0o711); err != nil {
		return err
	}
	if err := os.Chmod(e.path(appsDir), 0o711); err != nil {
		return err
	}
	dirs := []struct {
		rel  string
		mode os.FileMode
	}{{"", 0o750}, {"public", 0o750}, {"tmp", 0o700}, {"sessions", 0o700}, {"logs", 0o750}}
	for _, d := range dirs {
		p := filepath.Join(home, d.rel)
		if err := os.Mkdir(p, d.mode); err != nil {
			return fmt.Errorf("could not create %s: %v", p, err)
		}
		if err := os.Chown(p, uid, gid); err != nil {
			return err
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return err
		}
	}
	index := filepath.Join(home, "public", "index.html")
	if err := os.WriteFile(index, []byte(placeholder(rec.Domain)), 0o640); err != nil {
		return err
	}
	if err := os.Chown(index, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(index, 0o640); err != nil { // not left to the umask
		return err
	}

	if err := e.rhelLabel(ctx, home); err != nil {
		return err
	}

	if rec.Runtime == "php" {
		if err := writeAtomic(e.path(poolFile(rec.PHPVersion, rec.Name)), poolConfig(rec), 0o644); err != nil {
			return err
		}
		if out, err := e.Run(ctx, phpFpmBin(rec.PHPVersion), "-t"); err != nil {
			return fmt.Errorf("PHP-FPM rejected the new pool: %s", lastLine(out, err))
		}
	}
	web, err := e.openWeb(ctx, rec.Name, true)
	if err != nil {
		return err
	}
	// Any failure from here puts the web config back, the default site included,
	// so a failed create leaves no change behind (#280).
	defer func() {
		if err != nil {
			web.putBack()
		}
	}()
	if err := web.write(rec, false); err != nil {
		return err
	}
	if err := web.enable(rec); err != nil {
		return err
	}
	if err := web.test(ctx, "the new site"); err != nil {
		return err
	}
	if rec.Runtime == "php" {
		if out, err := e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(rec.PHPVersion)); err != nil {
			return fmt.Errorf("could not reload PHP-FPM: %s", lastLine(out, err))
		}
		// The new pool starts once other apps' running requests are done.
		e.waitPoolSocket(ctx, rec.Name, rec.PHPVersion)
	}
	if err := e.webReload(ctx, web.stack, "reload-or-restart"); err != nil {
		return err
	}
	if err := e.saveApp(rec); err != nil {
		return err
	}
	// Limit the new app user in SSH (SFTP only, no keys of its own) before anyone can use it.
	return e.writeSSHConfig(ctx)
}

func (e *AppEnv) delete(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	b, err := os.ReadFile(e.recordPath(p.Name))
	if errors.Is(err, os.ErrNotExist) {
		// Only apps ServerNest created are ever removed. Nothing of ours is here, so nothing to do.
		return map[string]any{"name": p.Name, "removed": false}, nil
	} else if err != nil {
		return nil, err
	}
	var rec appRecord
	if json.Unmarshal(b, &rec) != nil || rec.Name != p.Name {
		return nil, errors.New("the app record on the server is damaged")
	}
	if dbs := e.appDatabases(rec.Name); len(dbs) > 0 {
		return nil, fmt.Errorf("remove this app's databases first: %s", strings.Join(dbs, ", "))
	}
	if err := e.remove(ctx, rec); err != nil {
		return nil, err
	}
	// Plan the default site again without this app (servernest.io#292): a port only
	// this app had leaves it, and with the last app our Nginx default site goes, so
	// Nginx keeps no port open for it alone. The app is gone either way, so a
	// failure here is a warning, not a failed delete.
	if _, err := e.RepairDefaultSite(ctx); err != nil {
		siteNotesFrom(ctx).add("The default site for unknown names could not be updated: " + err.Error())
	}
	return map[string]any{"name": rec.Name, "removed": true}, nil
}

// remove deletes everything that belongs to the app. Safe to run on a half-built app.
// webReloadError means the app's files are gone and only the web server reload
// failed, which usually means another site's config is broken.
type webReloadError struct{ msg string }

func (w *webReloadError) Error() string { return w.msg }

func (e *AppEnv) remove(ctx context.Context, rec appRecord) error {
	var errs []string
	reloads := 0
	note := func(err error) {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err.Error())
		}
	}
	note(os.Remove(e.path(filepath.Join(nginxEnable, siteFile(rec.Name)))))
	note(os.Remove(e.path(filepath.Join(nginxAvail, siteFile(rec.Name)))))
	for _, n := range apacheSiteNames(rec.Name) {
		note(os.Remove(e.path(filepath.Join(apacheEnable, n))))
		note(os.Remove(e.path(filepath.Join(apacheAvail, n))))
	}
	note(e.removeCustom(rec.Name)) // kept aside, so a new site with this name starts without them (servernest.io#327)
	stack, serr := e.webStack()
	if serr != nil {
		stack = stackNginx // a damaged record must not stop the clean-up
	}
	if _, err := os.Stat(e.path(nginxBin)); err == nil && stackUsesNginx(stack) {
		if out, err := e.Run(ctx, "systemctl", "reload", "nginx"); err != nil {
			errs = append(errs, "reload Nginx: "+lastLine(out, err))
			reloads++
		}
	}
	if _, err := os.Stat(e.path(apacheBin)); err == nil && stackUsesApache(stack) {
		if out, err := e.Run(ctx, "systemctl", "reload", "apache2"); err != nil {
			errs = append(errs, "reload Apache: "+lastLine(out, err))
			reloads++
		}
	}
	if rec.PHPVersion != "" && phpVerRe.MatchString(rec.PHPVersion) {
		pf := e.path(poolFile(rec.PHPVersion, rec.Name))
		if _, err := os.Stat(pf); err == nil {
			note(os.Remove(pf))
			if out, err := e.Run(ctx, "systemctl", "reload", phpFpmService(rec.PHPVersion)); err != nil {
				errs = append(errs, "reload PHP-FPM: "+lastLine(out, err))
			}
		}
	}
	if rec.WordPress != nil {
		note(os.Remove(e.path(wpCronScript(rec.Name))))
	}
	// Stop the app's cron jobs and workers before its user goes away.
	errs = append(errs, e.removeJobs(ctx, rec)...)
	e.removeComposer(ctx, rec.Name)
	if rec.Redis != nil {
		e.removeRedis(ctx, rec.Name)
	}
	if rec.Memcached != nil {
		e.removeMemcached(ctx, rec.Name)
	}
	if rec.Varnish != nil {
		e.removeVarnish(ctx, rec.Name)
	}
	e.removeCert(ctx, rec.Name)
	e.removeDomainCerts(ctx, rec) // after the config is gone, so no web server points at them
	e.removeGit(ctx, rec.Name)
	e.removeSFTP(ctx, rec)
	if _, _, err := e.Lookup(rec.SystemUser); err == nil {
		_, _ = e.Run(ctx, "pkill", "-KILL", "-u", rec.SystemUser)
		if out, err := e.Run(ctx, "userdel", rec.SystemUser); err != nil {
			errs = append(errs, "remove user: "+lastLine(out, err))
		}
		_, _ = e.Run(ctx, "groupdel", rec.SystemUser) // usually removed with the user
	}
	// The name passed the strict pattern, so this is always /srv/apps/<name>.
	home := e.path(filepath.Join(appsDir, rec.Name))
	if fi, err := os.Lstat(home); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			note(os.Remove(home)) // never follow a link out of /srv/apps
		} else {
			note(os.RemoveAll(home))
		}
	}
	note(os.Remove(e.recordPath(rec.Name)))
	if err := e.writeSSHConfig(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		msg := "some parts could not be removed: " + strings.Join(errs, "; ")
		if reloads == len(errs) {
			return &webReloadError{msg}
		}
		return errors.New(msg)
	}
	return nil
}

func (e *AppEnv) ensureStack(ctx context.Context, php bool) error {
	stack, err := e.webStack()
	if err != nil {
		return err
	}
	var pkgs []string
	if _, err := os.Stat(e.path(nginxBin)); err != nil && stackUsesNginx(stack) {
		pkgs = append(pkgs, "nginx")
	}
	remiPHP := false
	if php {
		if _, err := e.phpVersion(); err != nil {
			// EL 8 and 9 only have an end-of-life PHP of their own: the first one comes from Remi.
			if remiPHP = rhelLayout && rhelPHP == ""; !remiPHP {
				pkgs = append(pkgs, phpPackages...)
			}
		}
	}
	if len(pkgs) > 0 {
		if err := aptInstall(ctx, e.Run, pkgs...); err != nil {
			return err
		}
	}
	if remiPHP {
		if err := e.rhelInstallPHP(ctx, rhelStackPHP); err != nil {
			return err
		}
	}
	if php {
		// Best effort: a failure here is logged when the helper starts.
		_ = GracefulPHPReloads(ctx, e)
	}
	if rhelLayout {
		if err := e.rhelPrepareWeb(ctx, php); err != nil {
			return err
		}
	}
	if _, err := os.Stat(e.path(nginxEnable)); err != nil && stackUsesNginx(stack) {
		return errors.New("this Nginx setup has no sites-enabled folder, which ServerNest needs")
	}
	if stackUsesApache(stack) {
		if _, err := os.Stat(e.path(apacheEnable)); err != nil {
			return errors.New("Apache is missing on this server. Choose the web server again on the server page")
		}
	}
	return nil
}

// phpVersion is the newest PHP with FPM installed (for example "8.4").
func (e *AppEnv) phpVersion() (string, error) {
	vs := e.installedPHP()
	if len(vs) == 0 {
		return "", errors.New("PHP-FPM is not installed")
	}
	return vs[len(vs)-1], nil
}

// readApp loads the record of an app ServerNest created.
func (e *AppEnv) readApp(name string) (appRecord, error) {
	var rec appRecord
	b, err := os.ReadFile(e.recordPath(name))
	if err != nil {
		return rec, errors.New("ServerNest has no app with this name on this server")
	}
	if json.Unmarshal(b, &rec) != nil || rec.Name != name || !proxyRecordOK(rec) {
		return rec, errors.New("the app record on the server is damaged")
	}
	return rec, nil
}

func (e *AppEnv) saveApp(rec appRecord) error {
	b, _ := json.Marshal(rec)
	if err := os.MkdirAll(filepath.Dir(e.recordPath(rec.Name)), 0o700); err != nil {
		return err
	}
	return writeAtomic(e.recordPath(rec.Name), string(b), 0o600)
}

func versionLess(a, b string) bool {
	pa, pb := strings.SplitN(a, ".", 2), strings.SplitN(b, ".", 2)
	ma, _ := strconv.Atoi(pa[0])
	mb, _ := strconv.Atoi(pb[0])
	if ma != mb {
		return ma < mb
	}
	na, _ := strconv.Atoi(pa[1])
	nb, _ := strconv.Atoi(pb[1])
	return na < nb
}

// domainFree refuses a domain another ServerNest app on this server already uses.
func (e *AppEnv) domainFree(domain string) error {
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "apps", "*.json"))
	for _, f := range files {
		var r appRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && r.Domain == domain {
			return fmt.Errorf("the app %s already uses %s", r.Name, domain)
		}
	}
	return nil
}

func (e *AppEnv) hasIPv6() bool {
	_, err := os.Stat(e.path("/proc/net/if_inet6"))
	return err == nil
}

func aptInstall(ctx context.Context, run Exec, pkgs ...string) error {
	if rhelLayout {
		return dnfInstall(ctx, run, pkgs...)
	}
	args := append([]string{"install", "-y", "--no-install-recommends"}, pkgs...)
	if _, err := run(ctx, "apt-get", args...); err == nil {
		return nil
	}
	if out, err := run(ctx, "apt-get", "update"); err != nil {
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	if out, err := run(ctx, "apt-get", args...); err != nil {
		return fmt.Errorf("could not install %s: %s", strings.Join(pkgs, " "), lastLine(out, err))
	}
	return nil
}

// writeAtomic writes to a temporary file in the same folder, then renames it.
func writeAtomic(path, content string, mode os.FileMode) error {
	return writeAtomicOwned(path, content, mode, -1, -1)
}

// writeAtomicOwned writes content to a fresh temp file in the target folder, sets its mode and
// (when uid/gid are not -1) its owner on the open descriptor, then renames it over path.
//
// It never follows a symlink. The temp file is made with os.CreateTemp (O_EXCL + a random name),
// so a symlink planted at a guessable temp name can't redirect the write; mode and owner are set on
// the open descriptor, not through a path a symlink could hijack between write and chown; and rename
// replaces whatever sits at path (a planted symlink included) with our regular file. Without this a
// process that can write the target folder — e.g. the unprivileged wazuh / wazuh-indexer /
// wazuh-dashboard service accounts in /var/ossec/etc and the Wazuh config dirs — could get root to
// write attacker-chosen content through, or hand ownership of, a root file such as
// /etc/ld.so.preload (servernest.io#501).
func writeAtomicOwned(path, content string, mode os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(orig error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return orig
	}
	if _, err := f.WriteString(content); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if uid != -1 || gid != -1 {
		if err := f.Chown(uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func placeholder(domain string) string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + domain + `</title></head>
<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#1b2540">
<h1>` + domain + ` is ready</h1>
<p>This app was created with ServerNest. Upload your site to replace this page.</p>
</body></html>
`
}

func poolConfig(r appRecord) string {
	home := filepath.Join(appsDir, r.Name)
	return `; Managed by ServerNest. Changes here are overwritten.
[` + poolName(r.Name) + `]
user = ` + r.SystemUser + `
group = ` + r.SystemUser + `
listen = ` + socketPath(r.Name, r.PHPVersion) + `
listen.owner = ` + webUser + `
listen.group = ` + webUser + `
listen.mode = 0660
pm = ondemand
pm.max_children = ` + strconv.Itoa(r.PHP.withDefaults().Workers) + `
pm.process_idle_timeout = 30s
pm.max_requests = 500
chdir = /
security.limit_extensions = .php
php_admin_value[open_basedir] = ` + home + `/:/usr/share/php/` + maintenancePool(r) + `
php_admin_value[upload_tmp_dir] = ` + home + `/tmp
php_admin_value[sys_temp_dir] = ` + home + `/tmp
php_admin_value[session.save_path] = ` + home + `/sessions
php_admin_value[error_log] = ` + home + `/logs/php-error.log
php_admin_flag[log_errors] = on
` + poolSettings(r.PHP.withDefaults())
}

// bodySize follows the app's post size, so Nginx and PHP agree on upload limits.
func bodySize(r appRecord) string {
	return strconv.Itoa(bodyMB(r)) + "m"
}

func bodyMB(r appRecord) int {
	if r.Runtime == runtimeProxy {
		return r.Proxy.bodyMB()
	}
	if r.Runtime != "php" {
		return 64
	}
	return r.PHP.withDefaults().PostMB
}

func siteConfig(r appRecord, ipv6 bool) string {
	tryFiles := "try_files $uri $uri/ =404;"
	php := ""
	if r.Runtime == "php" {
		tryFiles = "try_files $uri $uri/ /index.php?$query_string;"
		php = `
    location ~ \.php$ {
        try_files $uri =404;
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:` + socketPath(r.Name, r.PHPVersion) + `;
        fastcgi_read_timeout ` + strconv.Itoa(r.PHP.withDefaults().MaxExecutionSecs+30) + `s;
    }
`
	}
	acme := nginxACME()
	common := nginxCommon(r)
	body := `    root ` + filepath.Join(appsDir, r.Name, "public") + `;
    index index.php index.html;
` + common + acme + `
    # Hidden files (.env, .git) are never served.
    location ~ /\.(?!well-known/) { deny all; }
` + wpNginxRules(r) + fwNginxRules(r, true) + `
    location / {
        ` + tryFiles + `
    }
` + php + nginxCustom(r)
	return nginxServers(r, ipv6, common, acme, body)
}

// Certificate checks (Let's Encrypt) are answered from a root-owned folder, never from the app.
func nginxACME() string {
	return `
    location ^~ /.well-known/acme-challenge/ {
        root ` + acmeRoot + `;
        default_type text/plain;
        try_files $uri =404;
    }
`
}

func nginxCommon(r appRecord) string {
	return `    server_tokens off;
    disable_symlinks if_not_owner;
    client_max_body_size ` + bodySize(r) + `;
    access_log /var/log/nginx/servernest-` + r.Name + `.access.log;
    error_log /var/log/nginx/servernest-` + r.Name + `.error.log;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy strict-origin-when-cross-origin always;
` + stagingHeader(r, "    add_header X-Robots-Tag \"noindex, nofollow\" always;\n")
}

// stagingHeader is the line that keeps a staging copy out of search engines, or "".
func stagingHeader(r appRecord, line string) string {
	if r.StagingOf == "" {
		return ""
	}
	return line
}

// nginxServers wraps a body in the HTTP and HTTPS server blocks: the main
// domain's, then one pair per extra domain (servernest.io#274), each with its own
// certificate, chosen by SNI.
func nginxServers(r appRecord, ipv6 bool, common, acme, body string) string {
	listen := "    listen 80;\n"
	if ipv6 {
		listen += "    listen [::]:80;\n"
	}
	names := strings.Join(append([]string{r.Domain}, r.SSL.extraNames(r.Domain)...), " ")
	head := "# Managed by ServerNest. Changes here are overwritten.\n" + wpNginxTop(r) + proxyNginxTop(r)
	if r.SSL == nil {
		return head + "server {\n" + listen + "    server_name " + names + ";\n" + body + "}\n"
	}
	// HTTPS: port 80 only answers certificate checks and sends everyone else to https.
	http := "server {\n" + listen + "    server_name " + names + ";\n" + common + acme
	if r.SSL.Redirect {
		http += "\n    location / {\n        return 301 https://$host$request_uri;\n    }\n}\n"
	} else {
		http = "server {\n" + listen + "    server_name " + names + ";\n" + body + "}\n"
	}
	return head + http + "\nserver {\n" + nginxTLS(r, ipv6, certName(r.Name)) + "    server_name " + names + ";\n" + body + "}\n" +
		nginxExtraServers(r, listen, ipv6, common, acme, body)
}

// nginxTLS is the start of a port 443 server block with one certificate.
func nginxTLS(r appRecord, ipv6 bool, cert string) string {
	tls := "    listen 443 ssl;\n"
	if ipv6 {
		tls += "    listen [::]:443 ssl;\n"
	}
	if r.SSL.HTTP2Directive {
		tls += "    http2 on;\n"
	} else {
		tls = strings.ReplaceAll(tls, " ssl;", " ssl http2;")
	}
	live := "/etc/letsencrypt/live/" + cert
	tls += "    ssl_certificate " + live + "/fullchain.pem;\n    ssl_certificate_key " + live + "/privkey.pem;\n" +
		"    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers off;\n" +
		"    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n" +
		"    ssl_session_cache shared:servernest_ssl:10m;\n    ssl_session_timeout 1d;\n    ssl_session_tickets off;\n"
	if r.SSL.HSTS {
		tls += "    add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
	}
	return tls
}

// nginxExtraServers are the server blocks of the app's extra domains. A domain
// that sends visitors to the main domain uses the fixed name from the record,
// never the visitor's Host header. A domain still waiting for its first
// certificate only answers the certificate check on port 80.
func nginxExtraServers(r appRecord, listen string, ipv6 bool, common, acme, body string) string {
	if r.SSL == nil {
		return ""
	}
	toMain := "\n    location / {\n        return 301 https://" + r.Domain + "$request_uri;\n    }\n"
	var b strings.Builder
	for _, d := range r.Domains {
		names := strings.Join(d.names(), " ")
		b.WriteString("\n# Extra domain " + d.Domain + "\nserver {\n" + listen + "    server_name " + names + ";\n")
		switch {
		case d.pending:
			b.WriteString(common + acme + "\n    location / {\n        return 404;\n    }\n}\n")
			continue
		case d.Mode == domainRedirect:
			b.WriteString(common + acme + toMain + "}\n")
		case r.SSL.Redirect:
			b.WriteString(common + acme + "\n    location / {\n        return 301 https://$host$request_uri;\n    }\n}\n")
		default:
			b.WriteString(body + "}\n")
		}
		b.WriteString("\nserver {\n" + nginxTLS(r, ipv6, certName(d.certID(r.Name))) + "    server_name " + names + ";\n")
		if d.Mode == domainRedirect {
			b.WriteString(common + toMain + "}\n")
		} else {
			b.WriteString(body + "}\n")
		}
	}
	return b.String()
}

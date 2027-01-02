// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Full-page cache per app, with Varnish. Off by default.
//
// Varnish can't do HTTPS, so it sits behind whatever already does it:
//
//	visitor -> Nginx or Apache (HTTPS) -> Varnish -> web server for this app -> PHP
//
// nginx         Nginx (front) -> Varnish -> Nginx on 127.0.0.1:8088 -> PHP-FPM
// apache        Apache (front) -> Varnish -> Apache on 127.0.0.1:8089 -> PHP-FPM
// nginx-apache  Nginx (front) -> Varnish -> Apache on 127.0.0.1:8089 -> PHP-FPM
//
// Each app gets its own Varnish process, like Redis: one app's pages can't be
// served for another, a purge only ever empties that app's own memory, and one
// app can't push another's pages out. It has no TCP port at all, only two Unix
// sockets, in a folder only the web server's group can open:
//
//	http.sock   0660, group www-data: the web server sends visitors here.
//	purge.sock  0600, the cache user: only root (the helper) can connect.
//
// The admin port is off (-T none). The purge command is only obeyed on purge.sock,
// so a PURGE from the internet gets 405. The web server always overwrites the
// client address headers, and only it can reach http.sock, so a visitor can't fake them.
//
// The VCL is built only from checked values. There is no free text.

const (
	varnishConfDir     = "/etc/servernest-varnish"
	varnishTemplate    = "servernest-varnish@.service"
	varnishBin         = "/usr/sbin/varnishd"
	varnishCacheUser   = "servernest-cache"
	nginxBackendPort   = "8088"
	varnishMinMB       = 64
	varnishMaxMB       = 4096
	varnishMinTTL      = 60
	varnishMaxTTL      = 604800
	varnishMaxExcludes = 30
	maxExcludeLen      = 200
)

// appVarnish is the app's page cache settings.
type appVarnish struct {
	MemoryMB       int      `json:"memory_mb"`
	TTLSeconds     int      `json:"ttl_seconds"`
	ExcludePaths   []string `json:"exclude_paths"`
	ExcludeCookies []string `json:"exclude_cookies"`
}

var (
	// Only plain path characters: no quotes, backslashes, regex or percent signs.
	excludePathRe   = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	excludeCookieRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\*?$`)
)

// Validate refuses anything but the plain values the VCL is built from.
func (v appVarnish) Validate() error {
	if err := inRange("Cache memory (MB)", v.MemoryMB, varnishMinMB, varnishMaxMB); err != nil {
		return err
	}
	if err := inRange("Cache time (seconds)", v.TTLSeconds, varnishMinTTL, varnishMaxTTL); err != nil {
		return err
	}
	if len(v.ExcludePaths) > varnishMaxExcludes || len(v.ExcludeCookies) > varnishMaxExcludes {
		return fmt.Errorf("use at most %d exclude rules of each kind", varnishMaxExcludes)
	}
	for _, p := range v.ExcludePaths {
		if len(p) > maxExcludeLen || !excludePathRe.MatchString(p) || p == "/" || strings.Contains(p, "..") || strings.Contains(p, "//") {
			return fmt.Errorf("%q is not a valid path to exclude. Start with / and use letters, digits and . _ ~ - /", clip(p, 80))
		}
	}
	for _, c := range v.ExcludeCookies {
		if !excludeCookieRe.MatchString(c) {
			return fmt.Errorf("%q is not a valid cookie name. Use letters, digits, _ and -, with an optional * at the end", clip(c, 80))
		}
	}
	return nil
}

func varnishUnit(app string) string { return "servernest-varnish@" + app + ".service" }
func varnishVCLPath(app string) string {
	return filepath.Join(varnishConfDir, app+".vcl")
}
func varnishHTTPSock(app string) string  { return "/run/servernest-varnish/" + app + "/http.sock" }
func varnishPurgeSock(app string) string { return "/run/servernest-varnish/" + app + "/purge.sock" }
func varnishDropIn(app string) string {
	return filepath.Join(unitDir, "servernest-varnish@"+app+".service.d", "limits.conf")
}

// varnishBackendPort is where the app's web server answers Varnish.
func varnishBackendPort(stack string) string {
	if stack == stackNginx {
		return nginxBackendPort
	}
	return apacheBackendPort
}

// CacheActions returns the Varnish and Memcached handlers.
func CacheActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.varnish.enable":    e.varnishEnable,
		"app.varnish.disable":   e.varnishDisable,
		"app.varnish.purge":     e.varnishPurge,
		"app.memcached.enable":  e.memcachedEnable,
		"app.memcached.disable": e.memcachedDisable,
	}
}

const varnishUnitFile = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest Varnish for app %i
After=network.target

[Service]
Type=simple
ExecStart=/usr/sbin/varnishd -F -j none -T none -S none -n /var/lib/servernest-varnish/%i -f /etc/servernest-varnish/%i.vcl -a http=/run/servernest-varnish/%i/http.sock,HTTP,mode=0660 -a purge=/run/servernest-varnish/%i/purge.sock,HTTP,mode=0600 -s malloc,${VARNISH_MB}M -p thread_pool_min=5 -p thread_pool_max=200
User=servernest-cache
Group=www-data
RuntimeDirectory=servernest-varnish/%i
RuntimeDirectoryMode=0750
StateDirectory=servernest-varnish/%i
StateDirectoryMode=0700
Restart=always
RestartSec=2
TimeoutStopSec=15
UMask=0027
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
InaccessiblePaths=-/srv/apps
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressDeny=any
IPAddressAllow=localhost
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
LimitNOFILE=16384
LimitMEMLOCK=85M

[Install]
WantedBy=multi-user.target
`

// Tracking cookies don't change the page, so they don't stop caching.
const trackingCookies = `_ga[^=;]*|_gid|_gat[^=;]*|_gcl_[^=;]*|_fbp|_fbc|__utm[^=;]*|_hj[^=;]*`

// Common login and session cookies. Any cookie that is not a tracking cookie skips the cache anyway.
const sessionCookies = `PHPSESSID|[^=;]*session[^=;]*|XSRF-TOKEN|remember_[^=;]*`

// WordPress: what is never cached, in the same form as the customer's own rules.
var (
	wpExcludePaths   = []string{"/wp-admin", "/wp-login.php", "/wp-cron.php", "/xmlrpc.php", "/wp-json", "/cart", "/checkout", "/my-account"}
	wpExcludeCookies = []string{"wordpress_logged_in_*", "wordpress_sec_*", "wp-postpass_*", "comment_author_*", "woocommerce_*", "wp_woocommerce_session_*"}
)

// pathRule turns a checked path into a regular expression that matches it and what is below it.
func pathRule(p string) string {
	q := regexp.QuoteMeta(p)
	if strings.HasSuffix(p, "/") {
		return "^" + q
	}
	return "^" + q + `(?:[/?]|$)`
}

func cookiePattern(names []string) string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if s, ok := strings.CutSuffix(n, "*"); ok {
			out = append(out, regexp.QuoteMeta(s)+`[^=;]*`)
		} else {
			out = append(out, regexp.QuoteMeta(n))
		}
	}
	return strings.Join(out, "|")
}

// varnishVCL builds the app's VCL. Every value was checked first, and the
// result is compiled by varnishd before it goes live.
func varnishVCL(r appRecord, stack string) (string, error) {
	if r.Varnish == nil {
		return "", errors.New("this app has no page cache")
	}
	v := *r.Varnish
	if err := v.Validate(); err != nil {
		return "", err
	}
	if !domainRe.MatchString(r.Domain) || !validStack(stack) {
		return "", errors.New("the app record on the server is damaged")
	}
	if r.SSL != nil && r.SSL.Wildcard {
		// The cache only answers for the domain and www., so subdomains would get "Not found".
		return "", errors.New("the page cache can't be used while the certificate covers all subdomains")
	}
	paths := append([]string{}, v.ExcludePaths...)
	cookies := append([]string{}, v.ExcludeCookies...)
	wp := ""
	if r.WordPress != nil {
		paths = append(paths, wpExcludePaths...)
		cookies = append(cookies, wpExcludeCookies...)
		wp = `    if (req.url ~ "[?&](?:preview|s)=") { return (pass); }
`
	}
	var pathRules strings.Builder
	for _, p := range paths {
		pathRules.WriteString(`    if (req.url ~ "` + pathRule(p) + `") { return (pass); }` + "\n")
	}
	skip := sessionCookies
	if c := cookiePattern(cookies); c != "" {
		skip = c + "|" + skip
	}
	ttl := strconv.Itoa(v.TTLSeconds)
	return `# Managed by ServerNest. Changes here are overwritten.
vcl 4.1;

include "` + customVCL(r.Name) + `";

backend default {
    .host = "127.0.0.1";
    .port = "` + varnishBackendPort(stack) + `";
    .connect_timeout = 5s;
    .first_byte_timeout = 3600s;
    .between_bytes_timeout = 3600s;
}

sub vcl_recv {
    # The private socket only empties this app's cache. Nothing else works there.
    if (local.socket == "purge") {
        if (req.method != "PURGE") { return (synth(405, "Not allowed")); }
        ban("obj.status != 0");
        return (synth(200, "Purged"));
    }
    # From the web server: never a purge, always this app's own name.
    if (req.method == "PURGE" || req.method == "BAN") { return (synth(405, "Not allowed")); }
    if (req.http.Host !~ "(?i)^(?:www\.)?` + regexp.QuoteMeta(r.Domain) + `(?::[0-9]+)?$") { return (synth(404, "Not found")); }
    if (!req.http.X-Real-IP) { return (synth(400, "Bad request")); }
    # The site's own rules (servernest.io#327), after the checks above.
    call sn_custom_recv;

    # The web server set X-Real-IP from the connection. Varnish added its own socket to the list.
    set req.http.X-Forwarded-For = req.http.X-Real-IP;
    if (req.http.X-Forwarded-Proto != "https") { set req.http.X-Forwarded-Proto = "http"; }
    # Headers that can change a page without being part of the address.
    unset req.http.X-Forwarded-Host;
    unset req.http.X-Forwarded-Server;
    unset req.http.X-Original-URL;
    unset req.http.X-Rewrite-URL;
    unset req.http.Forwarded;
    unset req.http.Proxy;

    # Only plain page views are ever cached.
    if (req.method != "GET" && req.method != "HEAD") { return (pass); }
    if (req.http.Authorization) { return (pass); }
` + wp + pathRules.String() + `
    if (req.http.Cookie) {
        if (req.http.Cookie ~ "(?:^|;\s*)(?:` + skip + `)=") { return (pass); }
        set req.http.Cookie = regsuball(req.http.Cookie, "(?:^|(?<=;))\s*(?:` + trackingCookies + `)=[^;]*;?", "");
        if (req.http.Cookie ~ "^[;\s]*$") { unset req.http.Cookie; }
        # Any other cookie might be a login we don't know about.
        if (req.http.Cookie) { return (pass); }
    }
    return (hash);
}

sub vcl_hash {
    # http and https pages are kept apart (links in them differ).
    hash_data(req.http.X-Forwarded-Proto);
}

sub vcl_backend_response {
    if (bereq.uncacheable) { return (deliver); }
    call sn_custom_backend_response;
    if (beresp.http.Set-Cookie
        || beresp.http.Cache-Control ~ "(?i)no-store|no-cache|private"
        || beresp.http.Surrogate-Control ~ "(?i)no-store"
        || beresp.http.Vary == "*"
        || (beresp.status != 200 && beresp.status != 301 && beresp.status != 404)) {
        set beresp.uncacheable = true;
        set beresp.ttl = 120s;
        return (deliver);
    }
    if (beresp.http.Cache-Control !~ "(?i)max-age" || beresp.ttl > ` + ttl + `s) { set beresp.ttl = ` + ttl + `s; }
    if (beresp.status == 404 && beresp.ttl > 60s) { set beresp.ttl = 60s; }
    set beresp.grace = 60s;
    return (deliver);
}

sub vcl_deliver {
    set resp.http.X-Cache = "MISS";
    if (obj.hits > 0) { set resp.http.X-Cache = "HIT"; }
    unset resp.http.Via;
    unset resp.http.X-Varnish;
}

sub vcl_synth {
    set resp.http.Content-Type = "text/plain; charset=utf-8";
    synthetic(resp.reason);
    return (deliver);
}

sub vcl_backend_error {
    set beresp.http.Content-Type = "text/plain; charset=utf-8";
    synthetic("The site is not answering.");
    return (deliver);
}
`, nil
}

func varnishLimits(memMB int) string {
	// Room for Varnish itself above the cache size.
	return "# Managed by ServerNest. Changes here are overwritten.\n[Service]\nEnvironment=VARNISH_MB=" + strconv.Itoa(memMB) +
		"\nMemoryMax=" + strconv.Itoa(memMB*3/2+200) + "M\n"
}

// installNoStart installs a package without letting its service start.
// Some services must not start at all (a shared cache on an open port), and a
// failed start during the install would break the install.
func (e *AppEnv) installNoStart(ctx context.Context, comment string, pkgs ...string) error {
	p := e.path("/usr/sbin/policy-rc.d")
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		if err := writeAtomic(p, "#!/bin/sh\n# ServerNest: "+comment+" Removed right after.\nexit 101\n", 0o755); err != nil {
			return err
		}
		defer os.Remove(p)
	}
	return aptInstall(ctx, e.Run, pkgs...)
}

func (e *AppEnv) ensureVarnish(ctx context.Context) error {
	if _, err := os.Stat(e.path(varnishBin)); err != nil {
		if err := e.installNoStart(ctx, "Varnish must not start during its install.", "varnish"); err != nil {
			return err
		}
		// The package's own services would listen on every address. ServerNest never uses them.
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", "varnish.service", "varnishncsa.service")
	}
	if _, _, err := e.Lookup(varnishCacheUser); err != nil {
		if out, err := e.Run(ctx, "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
			"--shell", "/usr/sbin/nologin", "--gid", webUser, varnishCacheUser); err != nil {
			return fmt.Errorf("could not create the cache user: %s", lastLine(out, err))
		}
	}
	if err := writeAtomic(e.path(filepath.Join(unitDir, varnishTemplate)), varnishUnitFile, 0o644); err != nil {
		return err
	}
	return os.MkdirAll(e.path(varnishConfDir), 0o755)
}

// checkVarnishVCL compiles the app's VCL. Nothing is live yet.
func (e *AppEnv) checkVarnishVCL(ctx context.Context, app string) error {
	// varnishd makes the last folder of -n itself, but not its parent.
	if err := os.MkdirAll(e.path("/var/lib/servernest-varnish"), 0o755); err != nil {
		return err
	}
	check := "/var/lib/servernest-varnish/check-" + app
	defer os.RemoveAll(e.path(check))
	if out, err := e.Run(ctx, "varnishd", "-C", "-f", varnishVCLPath(app), "-n", check); err != nil {
		if cerr := customTestError("Varnish", out); cerr != nil {
			return cerr
		}
		return fmt.Errorf("Varnish rejected the settings: %s", lastLine(out, err))
	}
	return nil
}

// checkVarnishNoPorts refuses a setup where Varnish listens on any TCP port.
func (e *AppEnv) checkVarnishNoPorts(ctx context.Context) error {
	out, err := e.Run(ctx, "ss", "-H", "-ltnp")
	if err != nil {
		return fmt.Errorf("could not check Varnish's ports: %s", lastLine(out, err))
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && (strings.Contains(l, "\"varnishd\"") || strings.Contains(l, "\"cache-main\"")) {
			return fmt.Errorf("Varnish is listening on %s, but it must have no TCP port", clip(f[3], 60))
		}
	}
	return nil
}

// socketRequest sends one request to a local Unix socket and returns the status.
func (e *AppEnv) socketRequest(ctx context.Context, sock, method string) (int, error) {
	if e.Dial == nil {
		return 0, errors.New("no way to reach the cache")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return e.Dial(ctx, "unix", e.path(sock))
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost/", nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// waitVarnish waits until Varnish answers, then proves that the visitors' socket refuses a purge.
func (e *AppEnv) waitVarnish(ctx context.Context, app string) error {
	if e.Dial == nil { // tests without a socket
		return nil
	}
	var last error
	for i := 0; i < 30; i++ {
		status, err := e.socketRequest(ctx, varnishHTTPSock(app), "PURGE")
		if err == nil {
			if status != http.StatusMethodNotAllowed {
				return fmt.Errorf("Varnish answered a purge on the public side with status %d, so it was not turned on", status)
			}
			return nil
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(probeWait):
		}
	}
	return fmt.Errorf("Varnish did not start: %v", last)
}

var probeWait = 500 * time.Millisecond

// otherVarnish says whether an app other than this one uses the page cache.
func (e *AppEnv) otherVarnish(app string) bool {
	for _, a := range e.allApps() {
		if a.Name != app && a.Varnish != nil {
			return true
		}
	}
	return false
}

func anyVarnish(apps []appRecord) bool {
	for _, a := range apps {
		if a.Varnish != nil {
			return true
		}
	}
	return false
}

// portInUse says whether something already listens on a port of this machine.
func (e *AppEnv) portInUse(ctx context.Context, port string) bool {
	if e.Dial == nil {
		return false
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c, err := e.Dial(dctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// cacheChange is one app's switch of the page cache: all files it can touch, and how to go back.
type cacheChange struct {
	e      *AppEnv
	stack  string
	web    *appWeb
	snaps  []fileSnap
	unit   string
	hadApp bool // the app's Varnish was already running
}

func (e *AppEnv) openCacheChange(ctx context.Context, rec appRecord, stack string) (*cacheChange, error) {
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, err
	}
	c := &cacheChange{e: e, stack: stack, web: web, unit: varnishUnit(rec.Name), hadApp: rec.Varnish != nil}
	paths := []string{varnishVCLPath(rec.Name), varnishDropIn(rec.Name)}
	if stack == stackApache {
		paths = append(paths, apachePortsFile, filepath.Join(apacheAvail, apacheDefaultSite))
	}
	for _, p := range paths {
		s, err := snapFile(e.path(p))
		if err != nil {
			return nil, err
		}
		c.snaps = append(c.snaps, s)
	}
	return c, nil
}

// rollback puts every file back and brings the services to how they were.
func (c *cacheChange) rollback(ctx context.Context, cause error) error {
	e := c.e
	for _, s := range c.snaps {
		_ = s.restore()
	}
	c.web.putBack()
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	if c.hadApp {
		_, _ = e.Run(ctx, "systemctl", "restart", c.unit)
	} else {
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", c.unit)
	}
	_ = e.webReload(ctx, c.stack, "reload")
	return fmt.Errorf("%v. The old setup was put back", cause)
}

// setApachePorts writes the files that say whether Apache alone also listens on 127.0.0.1 for Varnish.
func (c *cacheChange) setApachePorts(cached bool) (bool, error) {
	if c.stack != stackApache {
		return false, nil
	}
	e := c.e
	next := apachePorts(c.stack, cached)
	old, _ := os.ReadFile(e.path(apachePortsFile))
	if string(old) == next {
		return false, nil
	}
	if err := writeAtomic(e.path(apachePortsFile), next, 0o644); err != nil {
		return false, err
	}
	if _, err := e.ensureDefaultCert(); err != nil { // the default site's HTTPS part needs it
		return false, err
	}
	return true, writeAtomic(e.path(filepath.Join(apacheAvail, apacheDefaultSite)), apacheDefault(c.stack, cached), 0o644)
}

// live tests the web server config, reloads it (or restarts it, for new ports) and checks the site.
func (c *cacheChange) live(ctx context.Context, rec appRecord, restart, beforeOK bool) error {
	e := c.e
	if err := c.web.test(ctx, "the change"); err != nil {
		return err
	}
	verb := "reload"
	if restart {
		verb = "restart"
	}
	if err := e.webReload(ctx, c.stack, verb); err != nil {
		return err
	}
	if beforeOK {
		for i := 0; i < probeRounds; i++ {
			time.Sleep(probeSettle)
			if ok, status := e.siteAnswers(ctx, rec.Domain); !ok {
				return fmt.Errorf("the site stopped working with the page cache change (%s)", status)
			}
		}
	}
	if rec.SSL != nil && e.TLSProbe != nil {
		if err := e.TLSProbe(ctx, rec.Domain); err != nil {
			return fmt.Errorf("HTTPS for %s did not answer after the change (%v)", rec.Domain, err)
		}
	}
	return nil
}

func (e *AppEnv) varnishEnable(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name           string   `json:"name"`
		MemoryMB       int      `json:"memory_mb"`
		TTLSeconds     int      `json:"ttl_seconds"`
		ExcludePaths   []string `json:"exclude_paths"`
		ExcludeCookies []string `json:"exclude_cookies"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	v := appVarnish{MemoryMB: p.MemoryMB, TTLSeconds: p.TTLSeconds, ExcludePaths: nonNil(p.ExcludePaths), ExcludeCookies: nonNil(p.ExcludeCookies)}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return nil, errors.New("the page cache is only for PHP apps")
	}
	stack, err := e.webStack()
	if err != nil {
		return nil, err
	}
	next := rec
	next.Varnish = &v
	vcl, err := varnishVCL(next, stack)
	if err != nil {
		return nil, err
	}
	first := rec.Varnish == nil && !e.otherVarnish(rec.Name)
	if first && stack != stackCombined && e.portInUse(ctx, varnishBackendPort(stack)) {
		return nil, fmt.Errorf("port %s on this server is already in use, and the page cache needs it. Free the port first", varnishBackendPort(stack))
	}
	if err := e.ensureVarnish(ctx); err != nil {
		return nil, err
	}
	if stack == stackApache {
		if out, err := e.Run(ctx, "a2enmod", "-q", "proxy_http"); err != nil {
			return nil, fmt.Errorf("could not turn on an Apache module: %s", lastLine(out, err))
		}
	}
	change, err := e.openCacheChange(ctx, rec, stack)
	if err != nil {
		return nil, err
	}
	beforeOK, _ := e.siteAnswers(ctx, rec.Domain)
	if err := e.checkCustom(rec.Name); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := writeAtomic(e.path(varnishVCLPath(rec.Name)), vcl, 0o644); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := e.checkVarnishVCL(ctx, rec.Name); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := writeAtomic(e.path(varnishDropIn(rec.Name)), varnishLimits(v.MemoryMB), 0o644); err != nil {
		return nil, change.rollback(ctx, err)
	}
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	verb := []string{"enable", "--now", change.unit}
	if rec.Varnish != nil {
		verb = []string{"restart", change.unit}
	}
	if out, err := e.Run(ctx, "systemctl", verb...); err != nil {
		return nil, change.rollback(ctx, fmt.Errorf("Varnish did not start: %s", lastLine(out, err)))
	}
	if err := e.waitVarnish(ctx, rec.Name); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := e.checkVarnishNoPorts(ctx); err != nil {
		return nil, change.rollback(ctx, err)
	}
	restart, err := change.setApachePorts(true)
	if err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := change.web.write(next, false); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := change.live(ctx, rec, restart, beforeOK); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := e.saveApp(next); err != nil {
		return nil, change.rollback(ctx, err)
	}
	return map[string]any{"name": rec.Name, "enabled": true, "memory_mb": v.MemoryMB}, nil
}

func (e *AppEnv) varnishDisable(ctx context.Context, op *ops.Operation) (any, error) {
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
	if rec.Varnish == nil {
		return map[string]any{"name": rec.Name, "enabled": false}, nil
	}
	stack, err := e.webStack()
	if err != nil {
		return nil, err
	}
	change, err := e.openCacheChange(ctx, rec, stack)
	if err != nil {
		return nil, err
	}
	beforeOK, _ := e.siteAnswers(ctx, rec.Domain)
	next := rec
	next.Varnish = nil
	restart, err := change.setApachePorts(e.otherVarnish(rec.Name))
	if err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := change.web.write(next, false); err != nil {
		return nil, change.rollback(ctx, err)
	}
	// Still running here, so going back needs no restart of Varnish.
	if err := change.live(ctx, rec, restart, beforeOK); err != nil {
		return nil, change.rollback(ctx, err)
	}
	if err := e.saveApp(next); err != nil {
		return nil, change.rollback(ctx, err)
	}
	e.removeVarnish(ctx, rec.Name)
	return map[string]any{"name": rec.Name, "enabled": false}, nil
}

func (e *AppEnv) varnishPurge(ctx context.Context, op *ops.Operation) (any, error) {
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
	if rec.Varnish == nil {
		return nil, errors.New("the page cache is off for this app")
	}
	status, err := e.socketRequest(ctx, varnishPurgeSock(rec.Name), "PURGE")
	if err != nil {
		return nil, errors.New("the page cache did not answer")
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the page cache could not be emptied (status %d)", status)
	}
	return map[string]any{"name": rec.Name, "purged": true}, nil
}

// removeVarnish stops the app's Varnish and deletes its files (also used when the app is deleted).
func (e *AppEnv) removeVarnish(ctx context.Context, app string) {
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", varnishUnit(app))
	_, _ = e.Run(ctx, "systemctl", "reset-failed", varnishUnit(app)) // stopping it can leave a "failed" mark
	_ = os.Remove(e.path(varnishVCLPath(app)))
	_ = os.Remove(e.path(varnishDropIn(app)))
	_ = os.Remove(filepath.Dir(e.path(varnishDropIn(app))))
	_ = os.RemoveAll(e.path(filepath.Join("/var/lib/servernest-varnish", app)))
	_ = os.RemoveAll(e.path(filepath.Join("/var/lib/servernest-varnish", "check-"+app)))
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
}

// writeVarnishFor rewrites the VCL of every cached app for a stack (the backend port differs).
func (e *AppEnv) writeVarnishFor(stack string, apps []appRecord) error {
	for _, a := range apps {
		if a.Varnish == nil {
			continue
		}
		vcl, err := varnishVCL(a, stack)
		if err != nil {
			return err
		}
		if err := e.checkCustom(a.Name); err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
		if err := writeAtomic(e.path(varnishVCLPath(a.Name)), vcl, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// restartVarnish starts each cached app's Varnish on its current VCL. A restart empties the cache.
func (e *AppEnv) restartVarnish(ctx context.Context, apps []appRecord) error {
	for _, a := range apps {
		if a.Varnish == nil {
			continue
		}
		if out, err := e.Run(ctx, "systemctl", "restart", varnishUnit(a.Name)); err != nil {
			return fmt.Errorf("could not restart the page cache of %s: %s", a.Name, lastLine(out, err))
		}
	}
	return nil
}

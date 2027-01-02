// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Web server stack, chosen per server. Three stacks:
//
//	nginx         Nginx + PHP-FPM (the default; output never changes for existing servers)
//	apache        Apache (event MPM) + PHP-FPM through proxy_fcgi
//	nginx-apache  Nginx in front of Apache + PHP-FPM
//
// The choice lives in a root-owned record in the helper's state folder, never in
// an app folder an app could write to. No record means the default.
//
// Apache never gets mod_php. PHP keeps running in each app's own FPM pool and
// socket, so PHP versions and pool settings work the same on every stack.

const (
	stackNginx    = "nginx"
	stackApache   = "apache"
	stackCombined = "nginx-apache"

	apacheBin         = "/usr/sbin/apache2"
	nginxBin          = "/usr/sbin/nginx"
	apacheAvail       = "/etc/apache2/sites-available"
	apacheEnable      = "/etc/apache2/sites-enabled"
	apacheConfAvail   = "/etc/apache2/conf-available"
	apacheConfEnable  = "/etc/apache2/conf-enabled"
	apachePortsFile   = "/etc/apache2/ports.conf"
	apacheConfName    = "servernest.conf"
	apacheDefaultSite = "000-servernest-default.conf"
	apacheDistroSite  = "000-default.conf"
	apacheBackendPort = "8089"
	apacheBackend     = "127.0.0.1:" + apacheBackendPort
	apacheLogDir      = "/var/log/apache2"
	nginxLogDir       = "/var/log/nginx"
	webStackFile      = "web-stack.json"
)

// Modules the Apache stacks need. All ship in Debian's and Ubuntu's apache2 package.
var apacheModules = []string{"mpm_event", "proxy", "proxy_fcgi", "proxy_http", "setenvif", "rewrite", "headers", "remoteip", "ssl", "http2", "alias", "dir", "mime", "authz_core", "env"}

func validStack(s string) bool {
	return s == stackNginx || s == stackApache || s == stackCombined
}

func stackUsesNginx(s string) bool  { return s != stackApache }
func stackUsesApache(s string) bool { return s != stackNginx }

type webStackRecord struct {
	Stack string `json:"stack"`
}

func (e *AppEnv) webStackPath() string { return filepath.Join(e.StateDir, webStackFile) }

// webStack reads the server's stack. A missing record is the default; a damaged
// one is an error, so nothing is ever written for the wrong web server.
func (e *AppEnv) webStack() (string, error) {
	b, err := os.ReadFile(e.webStackPath())
	if errors.Is(err, os.ErrNotExist) {
		return stackNginx, nil
	} else if err != nil {
		return "", errors.New("the web server record on the server could not be read")
	}
	var r webStackRecord
	if json.Unmarshal(b, &r) != nil || !validStack(r.Stack) {
		return "", errors.New("the web server record on the server is damaged")
	}
	return r.Stack, nil
}

func (e *AppEnv) saveWebStack(s string) error {
	b, _ := json.Marshal(webStackRecord{Stack: s})
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(e.webStackPath(), string(b), 0o600)
}

// accessLogPath is the log with one line per visitor for this stack.
func (e *AppEnv) accessLogPath(stack, app string) string {
	dir := nginxLogDir
	if stack == stackApache { // Nginx sees every visit on the other stacks
		dir = apacheLogDir
	}
	return e.path(dir + "/servernest-" + app + ".access.log")
}

// certbotHook is the fixed command certbot runs after a renewal.
func certbotHook(stack string) string {
	if stack == stackApache {
		return "systemctl reload apache2"
	}
	return "systemctl reload nginx" // Nginx holds the certificates on the other stacks
}

// --- Per-app config for the server's stack ---

// webFile is one site config file: its place in sites-available and sites-enabled.
type webFile struct {
	avail, enable, content string
}

// wildcardPrefix names an app's second Apache file, which holds only its
// wildcard names. Apache uses the first vhost whose ServerName or ServerAlias
// matches, in file order, so "*.shop.example.com" would also catch
// zeta.shop.example.com of another app whose file sorts later (#224). Each app
// keeps its exact names in servernest-<app>.conf and its wildcards in
// zz-servernest-<app>.conf, so every exact name on the server loads before any
// wildcard, whatever the app names (servernest.io#285). Nginx always prefers
// exact names over wildcards, so it has one file per app.
//
// Wildcards are split again by depth (servernest.io#296): *.shop.example.com of
// one app must load before *.example.com of another, as Nginx picks the longest
// match. Each app has one file per depth, zz-<99-depth>-servernest-<app>.conf,
// so deeper wildcards sort first on the whole server. Wildcards of the same depth
// can't overlap, so their order doesn't matter.
const wildcardPrefix = "zz-"

// maxWildDepth is the deepest wildcard with a file of its own; deeper ones share it.
const maxWildDepth = 98

// wildDepth is the number of dots in a wildcard's base: *.shop.example.com is 2.
func wildDepth(name string) int {
	return strings.Count(strings.TrimPrefix(name, "*."), ".")
}

// wildFile is the app's Apache file for its wildcards of one depth.
func wildFile(app string, depth int) string {
	depth = max(1, min(depth, maxWildDepth))
	return fmt.Sprintf("%s%02d-%s", wildcardPrefix, 99-depth, siteFile(app))
}

// legacyWildFile is the single wildcard file of agents before servernest.io#296.
func legacyWildFile(app string) string { return wildcardPrefix + siteFile(app) }

// apacheSiteNames are every name an app's Apache files can have: exact names,
// the old single wildcard file and one wildcard file per depth. Snapshots,
// clean-up and removal go through all of them.
func apacheSiteNames(app string) []string {
	n := []string{siteFile(app), legacyWildFile(app)}
	for d := 1; d <= maxWildDepth; d++ {
		n = append(n, wildFile(app, d))
	}
	return n
}

var ourApacheWildRe = regexp.MustCompile(`^zz-([0-9]{2}-)?servernest-`)

// ourApacheFile is true for an Apache site file ServerNest writes.
func ourApacheFile(n string) bool {
	return n == apacheDefaultSite || strings.HasPrefix(n, "servernest-") || ourApacheWildRe.MatchString(n)
}

// siteFiles renders the app's config for a stack. wwwBeforeCert also answers the
// www. name on port 80 while a first certificate is being requested.
func (e *AppEnv) siteFiles(stack string, r appRecord, wwwBeforeCert bool) []webFile {
	name := siteFile(r.Name)
	ipv6 := e.hasIPv6()
	var out []webFile
	if stackUsesNginx(stack) {
		var c string
		switch {
		case r.Runtime == runtimeProxy:
			// Nginx sends visitors straight to the port on every stack it is in (servernest.io#588).
			c = proxySiteConfig(r, ipv6)
			if wwwBeforeCert && r.SSL == nil {
				c = strings.ReplaceAll(c, "server_name "+r.Domain+";", "server_name "+r.Domain+" www."+r.Domain+";")
			}
		case stack == stackCombined:
			c = frontendConfig(r, ipv6, wwwBeforeCert)
		case r.Varnish != nil:
			// Nginx alone with the page cache: the visitor side, then the side Varnish talks to.
			c = frontendConfig(r, ipv6, wwwBeforeCert) + nginxBackend(r)
		default:
			c = siteConfig(r, ipv6)
			if wwwBeforeCert && r.SSL == nil {
				c = strings.ReplaceAll(c, "server_name "+r.Domain+";", "server_name "+r.Domain+" www."+r.Domain+";")
			}
		}
		out = append(out, webFile{filepath.Join(nginxAvail, name), filepath.Join(nginxEnable, name), c})
	}
	if stackUsesApache(stack) {
		exact, wild := apacheVhost(stack, r, wwwBeforeCert)
		out = append(out, webFile{filepath.Join(apacheAvail, name), filepath.Join(apacheEnable, name), exact})
		for _, d := range slices.Sorted(maps.Keys(wild)) {
			wn := wildFile(r.Name, d)
			out = append(out, webFile{filepath.Join(apacheAvail, wn), filepath.Join(apacheEnable, wn), wild[d]})
		}
	}
	return out
}

// appWeb changes one app's web server config: write, test, reload, or put back.
type appWeb struct {
	e     *AppEnv
	stack string
	app   string
	snaps []fileSnap
	// The default site for unknown names (#280), repaired with every write on a best-effort basis.
	nginx      nginxFacts // read at open, so write itself runs nothing
	defSnaps   []fileSnap
	defChanged bool
	warnings   []string   // default-site problems that did not stop the app change
	notes      *siteNotes // the operation's list for the log and the result (servernest.io#292); may be nil
}

// warn keeps default-site warnings for the operation's log and result. Called
// with none, it still says the default site was planned, so an empty list
// clears an old notice on the server page.
func (w *appWeb) warn(msgs ...string) {
	w.warnings = append(w.warnings, msgs...)
	w.notes.add(msgs...)
}

// openWeb remembers the app's current config and the default site. missingOK is for a new app.
func (e *AppEnv) openWeb(ctx context.Context, name string, missingOK bool) (*appWeb, error) {
	stack, err := e.webStack()
	if err != nil {
		return nil, err
	}
	w := &appWeb{e: e, stack: stack, app: name, nginx: e.readNginxFacts(ctx, stack), notes: siteNotesFrom(ctx)}
	if w.defSnaps, err = e.snapDefaultSite(); err != nil {
		return nil, err
	}
	w.snaps = append(w.snaps, w.defSnaps...)
	// Each web server's config files; one of each group must exist.
	var groups [][]string
	if stackUsesNginx(stack) {
		groups = append(groups, []string{filepath.Join(nginxAvail, siteFile(name))})
	}
	if stackUsesApache(stack) {
		var g []string
		for _, n := range apacheSiteNames(name) {
			g = append(g, filepath.Join(apacheAvail, n), filepath.Join(apacheEnable, n))
		}
		groups = append(groups, g)
	}
	for _, g := range groups {
		found := false
		for _, f := range g {
			s, err := snapFile(e.path(f))
			if err != nil {
				return nil, err
			}
			if s.exists && filepath.Base(filepath.Dir(f)) != filepath.Base(apacheEnable) {
				found = true // the config file itself, not only a link to it
			}
			w.snaps = append(w.snaps, s)
		}
		if !found && !missingOK {
			return nil, errors.New("the app's web server config is missing")
		}
	}
	return w, nil
}

// write puts the app's new config in place, and repairs the default site, so
// older servers get it with their next change. Nothing is live until reload.
func (w *appWeb) write(r appRecord, wwwBeforeCert bool) error {
	if err := w.e.checkCustom(r.Name); err != nil {
		return err
	}
	files := w.e.siteFiles(w.stack, r, wwwBeforeCert)
	w.repairDefault(r, files)
	for _, f := range files {
		if err := writeAtomic(w.e.path(f.avail), f.content, 0o644); err != nil {
			return err
		}
	}
	if !stackUsesApache(w.stack) {
		return nil
	}
	// The wildcard file comes and goes with the wildcards. A site that is on
	// (either file linked) gets both its files linked; a file it no longer has
	// goes, with its link. A new app is linked by enable after this.
	on := false
	for _, n := range apacheSiteNames(r.Name) {
		if _, err := os.Lstat(w.e.path(filepath.Join(apacheEnable, n))); err == nil {
			on = true
		}
	}
	return w.e.syncApacheFiles(r.Name, files, on)
}

// syncApacheFiles links the app's Apache files when link is set, and removes
// the file of the two it no longer has, with its link (servernest.io#285).
func (e *AppEnv) syncApacheFiles(app string, files []webFile, link bool) error {
	for _, n := range apacheSiteNames(app) {
		avail, enable := filepath.Join(apacheAvail, n), filepath.Join(apacheEnable, n)
		if slices.ContainsFunc(files, func(f webFile) bool { return f.avail == avail }) {
			if link {
				if err := e.linkSite(enable, avail); err != nil {
					return err
				}
			}
			continue
		}
		for _, p := range []string{enable, avail} {
			if err := os.Remove(e.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// RepairApacheSplit moves apps written by older agents to the current Apache
// files: their single zz-servernest-<app>.conf held exact names (before
// servernest.io#285), which another app's earlier zz- wildcard could catch, or
// every wildcard of the app at once (before #296), so a shallow wildcard could
// catch a deeper one of another app. Called when the helper starts; each app is
// written, tested and reloaded on its own, and put back on failure.
func (e *AppEnv) RepairApacheSplit(ctx context.Context) error {
	if len(e.allApps()) == 0 {
		return nil
	}
	stack, err := e.webStack()
	if err != nil || !stackUsesApache(stack) {
		return err
	}
	var errs []error
	for _, a := range e.allApps() {
		if !e.exists(filepath.Join(apacheAvail, legacyWildFile(a.Name))) {
			continue // already in the current files, or no wildcard
		}
		web, err := e.openWeb(ctx, a.Name, false)
		if err == nil {
			err = e.applyWeb(ctx, web, a, "the Apache config")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
		}
	}
	return errors.Join(errs...)
}

// enable links a new app's config into sites-enabled.
func (w *appWeb) enable(r appRecord) error {
	for _, f := range w.e.siteFiles(w.stack, r, false) {
		if err := os.Symlink(f.avail, w.e.path(f.enable)); err != nil {
			return err
		}
	}
	return nil
}

// configTest runs each web server's own config test.
func (e *AppEnv) configTest(ctx context.Context, stack, what string) error {
	if stackUsesNginx(stack) {
		if out, err := e.Run(ctx, "nginx", "-t"); err != nil {
			if cerr := customTestError("Nginx", out); cerr != nil {
				return cerr
			}
			return fmt.Errorf("Nginx rejected %s: %s", what, lastLine(out, err))
		}
	}
	if stackUsesApache(stack) {
		if out, err := e.Run(ctx, "apache2ctl", "configtest"); err != nil {
			if cerr := customTestError("Apache", out); cerr != nil {
				return cerr
			}
			return fmt.Errorf("Apache rejected %s: %s", what, lastLine(out, err))
		}
	}
	return nil
}

// repairDefault plans the default site with the app's new config (it may add a
// port, and its page cache decides Apache's 127.0.0.1 default) and writes it.
// Best effort: a failure puts the default site back and the app change goes on.
func (w *appWeb) repairDefault(r appRecord, files []webFile) {
	apps := map[string]string{}
	for _, f := range files {
		if strings.HasPrefix(f.enable, nginxEnable+"/") {
			apps[f.enable] = f.content
		}
	}
	all := []appRecord{r}
	for _, a := range w.e.allApps() {
		if a.Name != r.Name {
			all = append(all, a)
		}
	}
	d := w.e.planDefaultSite(w.stack, w.nginx, apps, anyVarnish(all))
	w.warn(d.warnings...)
	changed, err := w.e.applyDefaultSite(d)
	if err != nil {
		w.putBackDefault()
		w.warn("The default site for unknown names could not be written: " + err.Error())
		return
	}
	w.defChanged = changed
}

func (w *appWeb) putBackDefault() {
	for _, s := range w.defSnaps {
		_ = s.restore()
	}
	w.defChanged = false
}

// test runs the config test. If it fails with a new default site, the default
// site alone is put back and tested again: the app change must not depend on it.
func (w *appWeb) test(ctx context.Context, what string) error {
	err := w.e.configTest(ctx, w.stack, what)
	if err == nil || !w.defChanged {
		return err
	}
	w.putBackDefault()
	if err2 := w.e.configTest(ctx, w.stack, what); err2 != nil {
		return err2
	}
	w.warn("The default site for unknown names was left out: " + err.Error())
	return nil
}

// webReload reloads the stack's web servers. Apache first, so Nginx never points
// at a backend that does not know the app yet.
func (e *AppEnv) webReload(ctx context.Context, stack, verb string) error {
	if stackUsesApache(stack) {
		if out, err := e.Run(ctx, "systemctl", verb, "apache2"); err != nil {
			return fmt.Errorf("could not reload Apache: %s", lastLine(out, err))
		}
	}
	if stackUsesNginx(stack) {
		if out, err := e.Run(ctx, "systemctl", verb, "nginx"); err != nil {
			return fmt.Errorf("could not reload Nginx: %s", lastLine(out, err))
		}
	}
	return nil
}

func (w *appWeb) reload(ctx context.Context) error {
	return w.e.webReload(ctx, w.stack, "reload")
}

// putBack restores the old files without reloading.
func (w *appWeb) putBack() {
	for _, s := range w.snaps {
		_ = s.restore()
	}
}

// undo restores the old files and reloads the web servers.
func (w *appWeb) undo(ctx context.Context) {
	w.putBack()
	_ = w.e.webReload(ctx, w.stack, "reload")
}

// --- Saved copies of files ---

// fileSnap is a file (or symlink, or nothing) as it was before a change.
type fileSnap struct {
	path    string
	exists  bool
	link    string
	mode    os.FileMode
	content []byte
}

func snapFile(p string) (fileSnap, error) {
	s := fileSnap{path: p}
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	s.exists, s.mode = true, fi.Mode().Perm()
	if fi.Mode()&os.ModeSymlink != 0 {
		s.link, err = os.Readlink(p)
		return s, err
	}
	s.content, err = os.ReadFile(p)
	return s, err
}

func (s fileSnap) restore() error {
	if !s.exists {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if s.link != "" {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.Symlink(s.link, s.path)
	}
	return writeAtomic(s.path, string(s.content), s.mode)
}

// --- Nginx in front of Apache ---

// Files Nginx serves itself when they exist. Only web assets: never scripts,
// documents or archives, which a .htaccess file might be protecting.
const nginxStaticExt = `css|js|mjs|jpe?g|png|gif|ico|svg|webp|avif|woff2?|ttf|otf|eot`

// frontendConfig is the Nginx site for the combined stack. Nginx does TLS and
// static files; everything else goes to Apache on 127.0.0.1. Client IP headers
// are always set by Nginx, so a value sent by a visitor never reaches Apache.
func frontendConfig(r appRecord, ipv6, wwwBeforeCert bool) string {
	acme, common := nginxACME(), nginxCommon(r)
	proxy := `    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Proxy "";
    proxy_read_timeout ` + strconv.Itoa(r.PHP.withDefaults().MaxExecutionSecs+30) + `s;
    proxy_hide_header X-Content-Type-Options;
    proxy_hide_header Referrer-Policy;
`
	target := "http://" + apacheBackend
	if r.Varnish != nil {
		target = "http://unix:" + varnishHTTPSock(r.Name)
	}
	body := `    root ` + filepath.Join(appsDir, r.Name, "public") + `;
` + common + proxy + acme + `
    # Hidden files (.env, .git) are never served.
    location ~ /\.(?!well-known/) { deny all; }
` + wpNginxRules(r) + fwNginxRules(r, false) + `
    # Web assets come straight from disk. Everything else goes to Apache.
    location ~* \.(?:` + nginxStaticExt + `)$ {
        disable_symlinks if_not_owner;
        try_files $uri @apache;
    }

    location / {
        proxy_pass ` + target + `;
    }

    location @apache {
        proxy_pass ` + target + `;
    }
` + nginxCustom(r)
	c := nginxServers(r, ipv6, common, acme, body)
	if wwwBeforeCert && r.SSL == nil {
		c = strings.ReplaceAll(c, "server_name "+r.Domain+";", "server_name "+r.Domain+" www."+r.Domain+";")
	}
	return c
}

// --- Apache ---

// apacheLogFormat is the combined format with the real client address, which is
// what the usage counts read.
const apacheLogFormat = `"%a %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\""`

// apacheOverride is what a .htaccess file may change. FollowSymLinks stays out:
// the web server can read every app's files, so a link must never reach another app.
const apacheOverride = "AuthConfig FileInfo Indexes Limit Options=Indexes,MultiViews,SymLinksIfOwnerMatch"

// aliasLines are ServerAlias lines for names.
func aliasLines(names []string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString("    ServerAlias " + n + "\n")
	}
	return b.String()
}

// splitWild separates wildcard names ("*.") from exact ones, keeping the order.
func splitWild(names []string) (exact, wild []string) {
	for _, n := range names {
		if strings.HasPrefix(n, "*.") {
			wild = append(wild, n)
		} else {
			exact = append(exact, n)
		}
	}
	return exact, wild
}

// apacheVhost renders the app's Apache files: exact holds every exact name,
// wild the wildcard names by depth, one zz- file each (servernest.io#285, #296;
// empty without wildcards). A name with a wildcard gets the same vhosts twice: the
// exact name in the first file, the wildcard in the second, with the same
// certificate. With Apache alone and HTTPS, each extra domain gets its own
// vhosts and certificate (servernest.io#274). On the
// local back ends (combined stack, page cache) the extra domains that show the
// site are aliases.
func apacheVhost(stack string, r appRecord, wwwBeforeCert bool) (exact string, wild map[int]string) {
	root := filepath.Join(appsDir, r.Name, "public")
	extra := r.SSL.extraNames(r.Domain)
	if wwwBeforeCert && (r.SSL == nil || !r.SSL.Wildcard) {
		extra = []string{"www." + r.Domain}
	}
	server := "    ServerName " + r.Domain + "\n"
	exExtra, wExtra := splitWild(extra)
	exServe, wServe := splitWild(serveNames(r))
	names := server + aliasLines(exExtra)
	local := names + aliasLines(exServe)
	// The wildcard names by depth: wnames for the main domain's own vhosts, wlocal for the local back ends.
	wnames, wlocal := map[int]string{}, map[int]string{}
	// addName puts a wildcard under its depth, after the main domain's ServerName line.
	addName := func(m map[int]string, n string) {
		d := wildDepth(n)
		if m[d] == "" {
			m[d] = server
		}
		m[d] += aliasLines([]string{n})
	}
	for _, n := range wExtra {
		addName(wnames, n)
		addName(wlocal, n)
	}
	for _, n := range wServe {
		addName(wlocal, n)
	}
	logs := "    ErrorLog " + apacheLogDir + "/servernest-" + r.Name + ".error.log\n" +
		"    CustomLog " + apacheLogDir + "/servernest-" + r.Name + ".access.log " + apacheLogFormat + "\n"
	secs := r.PHP.withDefaults().MaxExecutionSecs + 30

	handler := `    <FilesMatch "\.php$">
        Require all denied
    </FilesMatch>
`
	fallback := ""
	index := "index.html"
	if r.Runtime == "php" {
		index = "index.php index.html"
		fallback = "        FallbackResource /index.php\n"
		handler = `    <FilesMatch "\.php$">
        <If "-f %{REQUEST_FILENAME}">
            SetHandler "proxy:unix:` + socketPath(r.Name, r.PHPVersion) + `|fcgi://servernest-` + r.Name + `/"
        </If>
    </FilesMatch>
    ProxyTimeout ` + strconv.Itoa(secs) + `
    # A .htaccess file can't change PHP's own limits for this app.
    ProxyFCGISetEnvIf "true" !PHP_VALUE
    ProxyFCGISetEnvIf "true" !PHP_ADMIN_VALUE
`
	}
	limit := "    LimitRequestBody " + strconv.Itoa(bodyMB(r)*1024*1024) + "\n"
	// The site's own rules come first: for the same kind of section Apache lets the later one win,
	// so ServerNest's rules below stay in force (servernest.io#327).
	site := apacheCustom(r) + `    DocumentRoot ` + root + `
    DirectoryIndex ` + index + `
` + limit + logs + `    <Directory ` + root + `>
        Options SymLinksIfOwnerMatch
        AllowOverride ` + apacheOverride + `
        Require all granted
` + fallback + `    </Directory>
` + handler + `
    # Hidden files (.env, .git) are never served, whatever a .htaccess file says.
    <LocationMatch "/\.(?!well-known/)">
        Require all denied
    </LocationMatch>
` + wpApacheRules(r) + fwApacheRules(r)
	if r.Runtime == runtimeProxy {
		// An "App on a port" has no files to serve: everything goes to the port (servernest.io#588).
		site = apacheCustom(r) + limit + logs + proxyApacheSite(stack, r)
	}
	head := "# Managed by ServerNest. Changes here are overwritten.\n"
	// file is one Apache file: the header and the vhosts, or nothing without vhosts.
	file := func(vhosts string) string {
		if vhosts == "" {
			return ""
		}
		return head + strings.TrimPrefix(vhosts, "\n")
	}
	wild = map[int]string{}
	// addWild adds text to the depth's wildcard file.
	addWild := func(d int, text string) {
		if text != "" {
			wild[d] += text
		}
	}
	// files turns each depth's text into a file.
	files := func() map[int]string {
		for d, t := range wild {
			wild[d] = file(t)
		}
		return wild
	}
	if stack == stackCombined {
		// Nginx already sends the security headers and does HTTPS; PHP still needs to know about it.
		vh := func(names string) string {
			if names == "" {
				return ""
			}
			return "<VirtualHost " + apacheBackend + ">\n" + names + site +
				"    SetEnvIf X-Forwarded-Proto \"^https$\" HTTPS=on\n    RequestHeader unset Proxy early\n</VirtualHost>\n"
		}
		for _, d := range slices.Sorted(maps.Keys(wlocal)) {
			addWild(d, vh(wlocal[d]))
		}
		return file(vh(local)), files()
	}
	// Apache alone: it answers visitors, so it also sends headers and does certificate checks.
	headers := "    Header always set X-Content-Type-Options nosniff\n    Header always set Referrer-Policy strict-origin-when-cross-origin\n    RequestHeader unset Proxy early\n" +
		stagingHeader(r, "    Header always set X-Robots-Tag \"noindex, nofollow\"\n")
	acme := `
    Alias /.well-known/acme-challenge/ ` + acmeRoot + `/.well-known/acme-challenge/
    <Directory ` + acmeRoot + `/.well-known/acme-challenge>
        Options None
        AllowOverride None
        ForceType text/plain
        Require all granted
    </Directory>
`
	// What visitors of one set of names get: the site, or (with the page cache) a
	// proxy to Varnish, and a second vhost on 127.0.0.1 does the work for Varnish.
	// No log line there, or each visit counts twice.
	visit := func(names string) string {
		if r.Varnish != nil {
			return names + limit + logs + apacheToVarnish(r, secs)
		}
		return names + site
	}
	backend := func(names string) string {
		if r.Varnish == nil || names == "" {
			return ""
		}
		return "\n<VirtualHost " + apacheBackend + ">\n" + names + strings.Replace(site, logs, "    CustomLog /dev/null common\n", 1) +
			"    SetEnvIf X-Forwarded-Proto \"^https$\" HTTPS=on\n    RemoteIPHeader X-Real-IP\n    RemoteIPInternalProxy 127.0.0.1\n    RequestHeader unset Proxy early\n</VirtualHost>\n"
	}
	if r.SSL == nil {
		plain := func(names string) string {
			if names == "" {
				return ""
			}
			return "<VirtualHost *:80>\n" + visit(names) + headers + acme + "</VirtualHost>\n"
		}
		for _, d := range slices.Sorted(maps.Keys(wlocal)) {
			addWild(d, plain(wnames[d])+backend(wlocal[d]))
		}
		return file(plain(names) + backend(local)), files()
	}
	// redirect sends everything but certificate checks to target, a fixed URL start.
	redirect := func(names, target string) string {
		return names + logs + headers + acme + `
    RewriteEngine on
    RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
    RewriteRule ^ ` + target + `%{REQUEST_URI} [END,NE,R=permanent]
`
	}
	tls := func(cert string) string {
		live := "/etc/letsencrypt/live/" + cert
		t := `    SSLEngine on
    SSLCertificateFile ` + live + `/fullchain.pem
    SSLCertificateKeyFile ` + live + `/privkey.pem
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder off
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    SSLSessionTickets off
    Protocols h2 http/1.1
`
		if r.SSL.HSTS {
			t += "    Header always set Strict-Transport-Security \"max-age=31536000\"\n"
		}
		return t
	}
	// main is the main domain's vhosts for one set of its names.
	main := func(names string) string {
		body := visit(names) + headers + acme
		http := "<VirtualHost *:80>\n" + body + "</VirtualHost>\n"
		if r.SSL.Redirect {
			http = "<VirtualHost *:80>\n" + redirect(names, "https://%{SERVER_NAME}") + "</VirtualHost>\n"
		}
		return http + "\n<VirtualHost *:443>\n" + tls(certName(r.Name)) + body + "</VirtualHost>\n"
	}
	// Extra domains. A redirect goes to the fixed main domain, never the visitor's Host.
	toMain := "https://" + r.Domain
	extraVhosts := func(d appDomain, dn string) string {
		var v string
		switch {
		case d.pending:
			v = "<VirtualHost *:80>\n" + dn + logs + headers + acme + `
    RewriteEngine on
    RewriteCond %{REQUEST_URI} !^/\.well-known/acme-challenge/
    RewriteRule ^ - [END,R=404]
</VirtualHost>
`
		case d.Mode == domainRedirect:
			v = "<VirtualHost *:80>\n" + redirect(dn, toMain) + "</VirtualHost>\n" +
				"\n<VirtualHost *:443>\n" + tls(certName(d.certID(r.Name))) + redirect(dn, toMain) + "</VirtualHost>\n"
		default:
			h := "<VirtualHost *:80>\n" + visit(dn) + headers + acme + "</VirtualHost>\n"
			if r.SSL.Redirect {
				h = "<VirtualHost *:80>\n" + redirect(dn, "https://%{SERVER_NAME}") + "</VirtualHost>\n"
			}
			v = h + "\n<VirtualHost *:443>\n" + tls(certName(d.certID(r.Name))) + visit(dn) + headers + acme + "</VirtualHost>\n"
		}
		return "\n# Extra domain " + d.Domain + "\n" + v
	}
	// Wildcard vhosts, each in its depth's file.
	var ex strings.Builder
	for _, d := range slices.Sorted(maps.Keys(wnames)) {
		addWild(d, "\n"+main(wnames[d]))
	}
	for _, d := range r.Domains {
		dex, dwild := splitWild(d.names())
		ex.WriteString(extraVhosts(d, "    ServerName "+d.Domain+"\n"+aliasLines(dex[1:])))
		if len(dwild) > 0 {
			addWild(wildDepth(dwild[0]), extraVhosts(d, "    ServerName "+d.Domain+"\n"+aliasLines(dwild)))
		}
	}
	for _, d := range slices.Sorted(maps.Keys(wlocal)) {
		addWild(d, backend(wlocal[d]))
	}
	return file(ex.String() + nl(ex.Len() > 0) + main(names) + backend(local)), files()
}

func nl(b bool) string {
	if b {
		return "\n"
	}
	return ""
}

// apacheToVarnish sends visitors to the app's Varnish. The client address headers
// are always overwritten, so a value sent by a visitor never gets through.
func apacheToVarnish(r appRecord, secs int) string {
	return `    ProxyPreserveHost On
    ProxyAddHeaders Off
    ProxyTimeout ` + strconv.Itoa(secs) + `
    RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"
    RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"
    RequestHeader set X-Forwarded-Proto "expr=%{REQUEST_SCHEME}"
    RequestHeader unset Proxy early
    ProxyPass /.well-known/acme-challenge/ !
    ProxyPass / "unix:` + varnishHTTPSock(r.Name) + `|http://localhost/"
`
}

// nginxBackend is the Nginx site Varnish talks to, on this machine only. It does
// what the normal site does for PHP. It trusts the address Varnish passes on,
// and the web server in front is the only way in from outside.
func nginxBackend(r appRecord) string {
	secs := strconv.Itoa(r.PHP.withDefaults().MaxExecutionSecs + 30)
	return `
server {
    listen 127.0.0.1:` + nginxBackendPort + `;
    server_name ` + strings.Join(append([]string{r.Domain, "www." + r.Domain}, serveNames(r)...), " ") + `;
    root ` + filepath.Join(appsDir, r.Name, "public") + `;
    index index.php index.html;
    server_tokens off;
    client_max_body_size ` + bodySize(r) + `;
    access_log off;
    error_log /var/log/nginx/servernest-` + r.Name + `.error.log;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Real-IP;

    # Hidden files (.env, .git) are never served.
    location ~ /\\.(?!well-known/) { deny all; }
` + wpNginxRules(r) + fwNginxRules(r, true) + `
    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \\.php$ {
        try_files $uri =404;
        fastcgi_split_path_info ^(.+\\.php)(/.+)$;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        set $sn_https "";
        if ($http_x_forwarded_proto = "https") { set $sn_https on; }
        fastcgi_param HTTPS $sn_https if_not_empty;
        fastcgi_pass unix:` + socketPath(r.Name, r.PHPVersion) + `;
        fastcgi_read_timeout ` + secs + `s;
    }
}
`
}

// apacheGlobalConf holds the server-wide hardening. It loads after Debian's
// security.conf, so these values win.
func apacheGlobalConf(stack string) string {
	c := `# Managed by ServerNest. Changes here are overwritten.
ServerName localhost
ServerTokens Prod
ServerSignature Off
TraceEnable Off
`
	if stack == stackCombined {
		// Only trust the address Nginx sends, and only from this machine.
		c += "RemoteIPHeader X-Real-IP\nRemoteIPInternalProxy 127.0.0.1\n"
	}
	return c
}

// apachePorts says where Apache listens. In the combined stack: this machine only.
func apachePorts(stack string, cached bool) string {
	c := "# Managed by ServerNest. Changes here are overwritten.\n"
	if stack == stackCombined {
		return c + "Listen " + apacheBackend + "\n"
	}
	c += "Listen 80\nListen 443 https\n" // both always, so a first HTTPS app needs no restart
	if cached {
		c += "Listen " + apacheBackend + "\n" // for Varnish, this machine only
	}
	return c
}

// apacheDefault answers names no app has, so an unknown name never gets an app.
// Its file name sorts before every app's file, and Apache uses the first vhost of
// an address for names no vhost lists. On 443 it shows the self-signed default
// certificate, never an app's (#280).
func apacheDefault(stack string, cached bool) string {
	addrs := []string{"*:80"}
	if stack == stackCombined {
		addrs = []string{apacheBackend}
	} else if cached {
		addrs = append(addrs, apacheBackend)
	}
	c := "# Managed by ServerNest. Changes here are overwritten.\n"
	for _, addr := range addrs {
		c += `<VirtualHost ` + addr + `>
    ServerName servernest-default.invalid
    DocumentRoot ` + acmeRoot + `
    <Location "/">
        Require all denied
    </Location>
</VirtualHost>
`
	}
	if stack == stackApache { // Apache answers HTTPS itself only when it is alone
		c += `<VirtualHost *:443>
    ServerName servernest-default.invalid
    DocumentRoot ` + acmeRoot + `
    SSLEngine on
    SSLCertificateFile ` + defaultTLSCert + `
    SSLCertificateKeyFile ` + defaultTLSKey + `
    <Location "/">
        Require all denied
    </Location>
</VirtualHost>
`
	}
	return c
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

type oneClickSys struct {
	f        *fakeSys
	env      *AppEnv
	sql      *sqlLog
	stdin    map[string]string // step -> what went on stdin
	steps    []string
	failStep string
	tarBody  string
	pub      *[32]byte
	priv     *[32]byte
	noMods   map[string]bool // PHP extensions the app's PHP lacks until a package install
	pkgCalls []string        // package installs (apt-get, dnf or zypper)
	pkgFixes bool            // whether a package install brings the missing extensions
}

// phpModules is what "php -m" prints: every extension a framework needs, minus noMods.
func (s *oneClickSys) phpModules() string {
	out := "[PHP Modules]\nCore\nctype\n"
	seen := map[string]bool{}
	for _, mods := range fwExts {
		for _, m := range mods {
			if !seen[m] && !s.noMods[m] {
				seen[m] = true
				out += m + "\n"
			}
		}
	}
	return out
}

var oneClickStepRe = regexp.MustCompile(`--unit=servernest-app-[a-z0-9-]+?-install-([a-z-]+)`)

func oneClickSetup(t *testing.T) *oneClickSys {
	t.Helper()
	f, env, _ := composerSys(t)
	s := &oneClickSys{f: f, env: env, sql: withSQL(f, env, true), stdin: map[string]string{}, tarBody: "fake joomla tar",
		noMods: map[string]bool{}, pkgFixes: true}
	s.pub, s.priv, _ = box.GenerateKey(rand.Reader)
	// composer is "installed" so ensureComposer does nothing.
	_ = os.WriteFile(filepath.Join(f.root, composerBin), nil, 0o755)
	old := joomlaSHA256
	sum := sha256.Sum256([]byte(s.tarBody))
	joomlaSHA256 = hex.EncodeToString(sum[:])
	t.Cleanup(func() { joomlaSHA256 = old })
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if len(args) == 1 && args[0] == "-m" && (strings.HasPrefix(name, "php") || strings.HasSuffix(name, "/php")) {
			f.calls = append(f.calls, name+" -m")
			return s.phpModules(), nil
		}
		if c := name + " " + strings.Join(args, " "); name == "apt-get" && args[0] == "install" || name == "systemd-run" && (strings.Contains(c, " dnf install ") || strings.Contains(c, " zypper ")) {
			f.calls = append(f.calls, c)
			s.pkgCalls = append(s.pkgCalls, c)
			if s.pkgFixes {
				s.noMods = map[string]bool{}
			}
			return "", nil
		}
		if name == "systemd-run" {
			c := name + " " + strings.Join(args, " ")
			m := oneClickStepRe.FindStringSubmatch(c)
			if m != nil {
				step := m[1]
				s.steps = append(s.steps, step)
				if step == "move" { // what the project brings into the app folder
					_ = os.MkdirAll(filepath.Join(f.root, appsDir, "shop", "vendor"), 0o750)
				}
				for _, a := range args {
					if p, ok := strings.CutPrefix(a, "StandardInput=file:"); ok {
						b, err := os.ReadFile(p)
						if err != nil {
							t.Errorf("step %s: input file not readable: %v", step, err)
						}
						s.stdin[step] = string(b)
					}
				}
				if s.failStep != "" && step == s.failStep {
					f.calls = append(f.calls, c)
					for _, a := range args {
						if p, ok := strings.CutPrefix(a, "StandardOutput=append:"); ok {
							_ = os.WriteFile(p, []byte("Error: it broke "+s.stdin[step]+"\n"), 0o600)
						}
					}
					return "", errors.New("exit 1")
				}
			}
		}
		return inner(ctx, name, args...)
	}
	env.Fetch = func(_ context.Context, url string, w io.Writer, _ int64) error {
		if url != joomlaURL {
			return fmt.Errorf("unexpected URL %s", url)
		}
		_, _ = io.WriteString(w, s.tarBody)
		return nil
	}
	return s
}

func oneClickOp(s *oneClickSys, framework string, extra map[string]any) *ops.Operation {
	p := map[string]any{"name": "shop", "framework": framework, "database": "fw_shop"}
	if fwKinds[framework].cms {
		p["title"], p["admin_user"], p["admin_email"] = "My Site", "boss", "a@example.com"
		p["reveal_key"] = base64.StdEncoding.EncodeToString(s.pub[:])
	}
	for k, v := range extra {
		if v == nil {
			delete(p, k)
		} else {
			p[k] = v
		}
	}
	b, _ := json.Marshal(p)
	return &ops.Operation{ID: "op_fw", Type: "app.framework.install", Payload: b}
}

func oneClickRun(s *oneClickSys, op *ops.Operation) (map[string]any, error) {
	out, err := InstallerActions(s.env)["app.framework.install"](context.Background(), op)
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func (s *oneClickSys) call(step string) string {
	for _, c := range s.f.calls {
		if strings.Contains(c, "-install-"+step+" ") {
			return c
		}
	}
	return ""
}

// Every step runs as the app's user in the sandbox, and no secret is ever on a command line.
func (s *oneClickSys) checkCalls(t *testing.T, secrets ...string) {
	t.Helper()
	for _, c := range s.f.calls {
		if !strings.HasPrefix(c, "systemd-run") || !strings.Contains(c, "-install-") {
			continue
		}
		for _, want := range []string{"-p User=app-shop", "-p NoNewPrivileges=yes", "-p ProtectSystem=strict", "-p ReadWritePaths=/srv/apps/shop", "StandardOutput=append:"} {
			if !strings.Contains(c, want) {
				t.Fatalf("missing %q: %s", want, c)
			}
		}
		if strings.Contains(c, "StandardOutput=journal") || strings.Contains(c, "--pipe") {
			t.Fatalf("output can reach the journal: %s", c)
		}
		for _, x := range secrets {
			if x != "" && strings.Contains(c, x) {
				t.Fatalf("secret on a command line: %s", c)
			}
		}
	}
}

func (s *oneClickSys) dbPassword(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`IDENTIFIED BY '([^']+)'`).FindStringSubmatch(strings.Join(s.sql.stmts, "\n"))
	if m == nil {
		t.Fatal("no database user made")
	}
	return m[1]
}

func TestFrameworkLaravel(t *testing.T) {
	s := oneClickSetup(t)
	out, err := oneClickRun(s, oneClickOp(s, "laravel", nil))
	if err != nil {
		t.Fatal(err)
	}
	if out["framework"] != "laravel" || out["sealed_password"] != nil {
		t.Fatalf("out %v", out)
	}
	pw := s.dbPassword(t)
	s.checkCalls(t, pw)
	create := s.call("create")
	for _, want := range []string{"/usr/bin/php8.4 /usr/bin/composer create-project laravel/laravel /srv/apps/shop/.servernest-install --no-dev --prefer-dist --no-scripts --no-interaction"} {
		if !strings.Contains(create, want) {
			t.Fatalf("create: %s", create)
		}
	}
	if !strings.Contains(s.call("move"), "/usr/bin/find /srv/apps/shop/.servernest-install -mindepth 1 -maxdepth 1 -exec /usr/bin/mv -n -t /srv/apps/shop -- {} +") {
		t.Fatalf("move: %s", s.call("move"))
	}
	env := s.call("env")
	if !strings.Contains(env, "UMask=0077") || !strings.Contains(env, "of=/srv/apps/shop/.env") {
		t.Fatalf("env: %s", env)
	}
	for _, want := range []string{"APP_ENV=production", "APP_DEBUG=false", "APP_KEY=base64:", "DB_DATABASE=fw_shop", "DB_USERNAME=fw_shop", "DB_PASSWORD=" + pw} {
		if !strings.Contains(s.stdin["env"], want) {
			t.Fatalf(".env misses %q", want)
		}
	}
	if !strings.Contains(s.call("migrate"), "/usr/bin/php8.4 /srv/apps/shop/artisan migrate --force") {
		t.Fatal("no migrate")
	}
	rec, _ := s.env.readApp("shop")
	if rec.Framework == nil || rec.Framework.Name != "laravel" || rec.Framework.Database != "fw_shop" {
		t.Fatalf("record %+v", rec.Framework)
	}
	nginx := s.f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(nginx, `location ~ ^/(?!(?:index\.php)(?:$|/)).*\.php(?:$|/) { deny all; }`) {
		t.Fatalf("rules missing:\n%s", nginx)
	}
	// No input file is left on tmpfs.
	if left, _ := filepath.Glob(filepath.Join(s.f.root, fwRunDir, "install-*")); len(left) > 0 {
		t.Fatalf("input files left: %v", left)
	}
}

func TestFrameworkSymfony(t *testing.T) {
	s := oneClickSetup(t)
	if _, err := oneClickRun(s, oneClickOp(s, "symfony", nil)); err != nil {
		t.Fatal(err)
	}
	pw := s.dbPassword(t)
	s.checkCalls(t, pw)
	if !strings.Contains(s.call("create"), "create-project symfony/skeleton") || strings.Contains(s.call("create"), "--no-scripts") {
		t.Fatalf("create: %s", s.call("create"))
	}
	if !strings.Contains(s.stdin["env"], "APP_ENV=prod") || !strings.Contains(s.stdin["env"], `DATABASE_URL="mysql://fw_shop:`+pw+`@localhost:3306/fw_shop`) {
		t.Fatalf(".env.local: %s", s.stdin["env"])
	}
	// The production settings exist before the web app packages run their scripts.
	order := strings.Join(s.steps, ",")
	// Composer's "config" command refuses --no-progress (found on a real server).
	if c := s.call("no-docker"); !strings.Contains(c, "config --json extra.symfony.docker false") || strings.Contains(c, "--no-progress") {
		t.Fatalf("no-docker: %s", c)
	}
	if !strings.Contains(order, "env,no-docker,webapp") || !strings.Contains(s.call("webapp"), "require symfony/webapp-pack --update-no-dev") {
		t.Fatalf("steps %s", order)
	}
}

func TestFrameworkDrupal(t *testing.T) {
	s := oneClickSetup(t)
	out, err := oneClickRun(s, oneClickOp(s, "drupal", nil))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(out["sealed_password"].(string))
	plain, ok := box.OpenAnonymous(nil, raw, s.pub, s.priv)
	if !ok || len(plain) != 32 {
		t.Fatal("admin password not sealed to the one-time key")
	}
	pw := s.dbPassword(t)
	s.checkCalls(t, pw, string(plain))
	if !strings.Contains(s.call("create"), "create-project drupal/recommended-project") || !strings.Contains(s.call("drush"), "require drush/drush") {
		t.Fatal("composer steps")
	}
	if !strings.Contains(s.stdin["settings-add"], `'^shop\.example\.com$'`) || !strings.Contains(s.stdin["settings-add"], "'../config/sync'") ||
		!strings.Contains(s.call("settings-add"), "oflag=append conv=notrunc") {
		t.Fatalf("settings: %s", s.stdin["settings-add"])
	}
	// The install's arguments only exist inside PHP, read from stdin.
	si := s.call("site-install")
	if !strings.HasSuffix(si, "/usr/bin/timeout --kill-after=30 600 /usr/bin/php8.4") {
		t.Fatalf("site-install: %s", si)
	}
	args := phpScriptArgs(t, s.stdin["site-install"])
	for _, want := range []string{"/srv/apps/shop/vendor/drush/drush/drush.php", "site:install", "--account-name=boss", "--account-pass=" + string(plain),
		"--db-url=mysql://fw_shop:" + pw + "@localhost/fw_shop", "--site-name=My Site"} {
		if !hasItem(args, want) {
			t.Fatalf("drush args miss %q: %v", want, args)
		}
	}
	if !strings.Contains(s.call("public-link"), "/usr/bin/ln -s web /srv/apps/shop/public") {
		t.Fatal("no web root link")
	}
	nginx := s.f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(nginx, `core/authorize\.php`) || !strings.Contains(nginx, "/private/") || !strings.Contains(nginx, "twig") {
		t.Fatalf("Drupal rules missing:\n%s", nginx)
	}
}

func TestFrameworkJoomla(t *testing.T) {
	s := oneClickSetup(t)
	out, err := oneClickRun(s, oneClickOp(s, "joomla", nil))
	if err != nil {
		t.Fatal(err)
	}
	if out["version"] != joomlaVersion {
		t.Fatalf("out %v", out)
	}
	raw, _ := base64.StdEncoding.DecodeString(out["sealed_password"].(string))
	plain, ok := box.OpenAnonymous(nil, raw, s.pub, s.priv)
	if !ok {
		t.Fatal("not sealed")
	}
	pw := s.dbPassword(t)
	s.checkCalls(t, pw, string(plain))
	unpack := s.call("unpack")
	if !strings.Contains(unpack, "StandardInput=file:") || !strings.Contains(unpack, "/usr/bin/tar -xzf - -C /srv/apps/shop/public --no-same-owner") {
		t.Fatalf("unpack: %s", unpack)
	}
	args := phpScriptArgs(t, s.stdin["site-install"])
	for _, want := range []string{"/srv/apps/shop/public/installation/joomla.php", "install", "--no-interaction", "--admin-username=boss",
		"--admin-password=" + string(plain), "--db-pass=" + pw, "--db-name=fw_shop", "--db-type=mysqli"} {
		if !hasItem(args, want) {
			t.Fatalf("joomla args miss %q: %v", want, args)
		}
	}
	if !strings.Contains(s.call("tidy"), "/srv/apps/shop/public/installation /srv/apps/shop/public/index.html") {
		t.Fatal("installation folder not removed")
	}
	if s.f.exists(filepath.Join("state", "installer", "shop-joomla.tar.gz")) {
		t.Fatal("download left behind")
	}
	nginx := s.f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(nginx, "installation|tmp|cache") || !strings.Contains(nginx, "location /api/ {") {
		t.Fatalf("Joomla rules missing:\n%s", nginx)
	}
}

func TestFrameworkJoomlaBadChecksum(t *testing.T) {
	s := oneClickSetup(t)
	joomlaSHA256 = strings.Repeat("0", 64)
	if _, err := oneClickRun(s, oneClickOp(s, "joomla", nil)); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("got %v", err)
	}
	if len(s.steps) != 0 || len(s.sql.stmts) != 0 {
		t.Fatal("something ran after a bad checksum")
	}
}

func TestFrameworkFailedInstallIsUndoneAndHidesSecrets(t *testing.T) {
	s := oneClickSetup(t)
	s.failStep = "site-install"
	_, err := oneClickRun(s, oneClickOp(s, "drupal", nil))
	if err == nil {
		t.Fatal("expected failure")
	}
	pw := s.dbPassword(t)
	if strings.Contains(err.Error(), pw) || !strings.Contains(err.Error(), "Drupal could not be installed") {
		t.Fatalf("error: %v", err)
	}
	rec, _ := s.env.readApp("shop")
	if rec.Framework != nil {
		t.Fatal("record kept")
	}
	if !strings.Contains(strings.Join(s.sql.stmts, "\n"), "DROP DATABASE IF EXISTS `fw_shop`") {
		t.Fatal("database not removed")
	}
	if strings.Contains(s.f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "authorize") {
		t.Fatal("web rules kept")
	}
	if !strings.Contains(s.call("clean"), "/usr/bin/rm -rf -- /srv/apps/shop/vendor") || strings.Contains(s.call("clean"), "/srv/apps/shop/tmp") {
		t.Fatalf("clean: %s", s.call("clean"))
	}
	if !strings.Contains(s.stdin["clean-page"], "is ready") {
		t.Fatal("placeholder page not put back")
	}
}

func TestFrameworkRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		fw    string
		extra map[string]any
	}{
		"unknown":       {"magento", nil},
		"laravel admin": {"laravel", map[string]any{"admin_user": "boss"}},
		"title with $":  {"drupal", map[string]any{"title": "$HOME"}},
		"user option":   {"joomla", map[string]any{"admin_user": "--root"}},
		"email shell":   {"drupal", map[string]any{"admin_email": "a$(id)@example.com"}},
		"db":            {"laravel", map[string]any{"database": "mysql"}},
		"no key":        {"drupal", map[string]any{"reveal_key": nil}},
		"extra field":   {"laravel", map[string]any{"command": "id"}},
		"bad app":       {"laravel", map[string]any{"name": "../x"}},
		"other app":     {"laravel", map[string]any{"name": "nope"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := oneClickSetup(t)
			if _, err := oneClickRun(s, oneClickOp(s, tc.fw, tc.extra)); err == nil {
				t.Fatal("not refused")
			}
			if len(s.steps) != 0 || len(s.sql.stmts) != 0 {
				t.Fatal("something ran")
			}
		})
	}
}

func TestFrameworkNeedsEmptyAppAndNewPHP(t *testing.T) {
	s := oneClickSetup(t)
	shopFile(t, s.f, "public/index.php", "<?php")
	if _, err := oneClickRun(s, oneClickOp(s, "laravel", nil)); err == nil || !strings.Contains(err.Error(), "empty app") {
		t.Fatalf("got %v", err)
	}
	_ = os.Remove(filepath.Join(s.f.root, appsDir, "shop", "public", "index.php"))
	shopFile(t, s.f, ".env", "X=1")
	if _, err := oneClickRun(s, oneClickOp(s, "laravel", nil)); err == nil || !strings.Contains(err.Error(), ".env") {
		t.Fatalf("got %v", err)
	}
	_ = os.Remove(filepath.Join(s.f.root, appsDir, "shop", ".env"))
	rec, _ := s.env.readApp("shop")
	rec.PHPVersion = "8.2"
	_ = s.env.saveApp(rec)
	if _, err := oneClickRun(s, oneClickOp(s, "joomla", nil)); err == nil || !strings.Contains(err.Error(), "PHP 8.3") {
		t.Fatalf("got %v", err)
	}
	rec.PHPVersion = "8.4"
	rec.Framework = &appFramework{Name: "laravel", Database: "x_db"}
	_ = s.env.saveApp(rec)
	if _, err := oneClickRun(s, oneClickOp(s, "symfony", nil)); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("got %v", err)
	}
	if _, err := s.env.gitApp("shop", false); err == nil {
		t.Fatal("Git allowed on a one-click app")
	}
	if len(s.sql.stmts) != 0 {
		t.Fatal("a database was made")
	}
}

func TestFrameworkApacheRules(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", SystemUser: "app-shop",
		Framework: &appFramework{Name: "joomla"}}
	a, _ := apacheVhost(stackApache, r, false)
	if !strings.Contains(a, `<LocationMatch "^/(?!(?:(?:administrator/|api/)?index\.php|administrator/components/com_joomlaupdate/extract\.php)(?:$|/)).*\.php(?:$|/)">`) {
		t.Fatalf("apache:\n%s", a)
	}
	// In front of Apache, Nginx denies but never runs PHP or rewrites to it.
	front := frontendConfig(r, false, false)
	if !strings.Contains(front, "deny all") || strings.Contains(front, "location /api/") {
		t.Fatalf("front:\n%s", front)
	}
	r.Framework = nil
	if fwNginxRules(r, true) != "" || fwApacheRules(r) != "" {
		t.Fatal("rules without a framework")
	}
}

// The deny rule lets only the entry points through.
func TestFrameworkPHPDenyPattern(t *testing.T) {
	for fw, cases := range map[string]map[string]bool{
		"laravel": {"/index.php": false, "/index.php/x": false, "/storage/shell.php": true, "/x.php/y": true, "/a/index.php": true},
		"drupal":  {"/index.php": false, "/update.php/selection": false, "/core/authorize.php": false, "/core/install.php": true, "/sites/default/files/a.php": true},
		"joomla":  {"/index.php/component": false, "/administrator/index.php": false, "/api/index.php/v1": false, "/configuration.php": true, "/images/x.php": true},
	} {
		// Go has no lookahead, so check the allow list the same way the deny rule uses it.
		if !strings.Contains(fwPHPDeny(appRecord{Framework: &appFramework{Name: fw}}), "(?!(?:"+fwPHPAllowed[fw]+")(?:$|/))") {
			t.Fatalf("%s: deny rule does not use the allow list", fw)
		}
		for uri, denied := range cases {
			if got := phpDenied(fw, uri); got != denied {
				t.Fatalf("%s %s: denied=%v", fw, uri, got)
			}
		}
	}
}

// phpDenied does what the lookahead regex does: a .php URI is denied unless it starts with an allowed entry point.
func phpDenied(fw, uri string) bool {
	if !regexp.MustCompile(`^/.*\.php(?:$|/)`).MatchString(uri) {
		return false
	}
	return !regexp.MustCompile(`^/(?:` + fwPHPAllowed[fw] + `)(?:$|/)`).MatchString(uri)
}

func phpScriptArgs(t *testing.T, script string) []string {
	t.Helper()
	m := regexp.MustCompile(`base64_decode\('([A-Za-z0-9+/=]+)'\)`).FindStringSubmatch(script)
	if m == nil || !strings.HasPrefix(script, "<?php\n") || !strings.Contains(script, "require $a[0];") {
		t.Fatalf("not a PHP start script: %q", script)
	}
	raw, _ := base64.StdEncoding.DecodeString(m[1])
	var args []string
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatal(err)
	}
	return args
}

func hasItem(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// A missing PHP extension is installed first, then PHP-FPM is reloaded, before anything else happens.
func TestFrameworkInstallsMissingExtensions(t *testing.T) {
	s := oneClickSetup(t)
	s.noMods = map[string]bool{"gd": true, "dom": true, "simplexml": true}
	if _, err := oneClickRun(s, oneClickOp(s, "drupal", nil)); err != nil {
		t.Fatal(err)
	}
	if len(s.pkgCalls) != 1 || s.pkgCalls[0] != "apt-get install -y --no-install-recommends php8.4-xml php8.4-gd" {
		t.Fatalf("package calls %v", s.pkgCalls)
	}
	all := strings.Join(s.f.calls, "\n")
	reload := strings.Index(all, "systemctl reload-or-restart php8.4-fpm")
	if reload < 0 || reload > strings.Index(all, "-install-create ") {
		t.Fatalf("PHP-FPM must reload before the install:\n%s", all)
	}
}

func TestFrameworkExtensionsStillMissingStopsEarly(t *testing.T) {
	s := oneClickSetup(t)
	s.noMods, s.pkgFixes = map[string]bool{"intl": true}, false
	_, err := oneClickRun(s, oneClickOp(s, "joomla", nil))
	if err == nil || !strings.Contains(err.Error(), "still missing after installing the packages: intl") {
		t.Fatalf("err %v", err)
	}
	if len(s.sql.stmts) > 0 || len(s.steps) > 0 {
		t.Fatalf("nothing may start: sql %v steps %v", s.sql.stmts, s.steps)
	}
}

// fwExtsOn runs the extension check with Rocky's or openSUSE's names.
func fwExtsOn(t *testing.T, suse bool, php, defaultPHP string, missing ...string) (*oneClickSys, error) {
	t.Helper()
	s := oneClickSetup(t)
	for _, m := range missing {
		s.noMods[m] = true
	}
	rec, err := s.env.readApp("shop")
	if err != nil {
		t.Fatal(err)
	}
	rec.PHPVersion = php
	oldR, oldS, oldPHP, oldEPEL := rhelLayout, suseLayout, rhelPHP, rhelNoEPEL
	defer func() { rhelLayout, suseLayout, rhelPHP, rhelNoEPEL = oldR, oldS, oldPHP, oldEPEL }()
	rhelLayout, suseLayout, rhelPHP, rhelNoEPEL = true, suse, defaultPHP, suse
	return s, s.env.fwEnsureExts(context.Background(), rec, "joomla")
}

func TestFrameworkExtensionsOnRocky(t *testing.T) {
	// Rocky's own PHP.
	s, err := fwExtsOn(t, false, "8.3", "8.3", "gd", "intl", "mysqli")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(s.f.calls, "\n")
	if !strings.Contains(all, "php -m") || !strings.Contains(all, "dnf install -y --setopt=install_weak_deps=False php-gd php-intl php-mysqlnd") ||
		!strings.Contains(all, "systemctl reload-or-restart php-fpm") {
		t.Fatalf("calls:\n%s", all)
	}
	// Another version from Remi, with gd from EPEL.
	s, err = fwExtsOn(t, false, "8.5", "8.3", "gd", "zip")
	if err != nil {
		t.Fatal(err)
	}
	all = strings.Join(s.f.calls, "\n")
	for _, want := range []string{"/opt/remi/php85/root/usr/bin/php -m", "dnf install -y epel-release",
		"dnf install -y --setopt=install_weak_deps=False php85-php-gd php85-php-pecl-zip", "systemctl reload-or-restart php85-php-fpm"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
}

func TestFrameworkExtensionsOnOpenSUSE(t *testing.T) {
	s, err := fwExtsOn(t, true, "8.4", "8.4", "dom", "gd", "intl")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(s.f.calls, "\n")
	for _, want := range []string{"zypper --non-interactive install --no-recommends php8-dom php8-xmlreader php8-xmlwriter php8-gd php8-intl",
		"systemctl reload-or-restart php-fpm"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "epel") || strings.Contains(all, "apt-get") {
		t.Fatalf("wrong package tool:\n%s", all)
	}
	// Nothing missing: no package tool, no reload.
	s, err = fwExtsOn(t, true, "8.4", "8.4")
	if err != nil || len(s.pkgCalls) > 0 || s.f.calls[len(s.f.calls)-1] != "php -m" {
		t.Fatalf("err %v calls %v", err, s.f.calls)
	}
}

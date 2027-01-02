// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

type wpSys struct {
	f        *fakeSys
	env      *AppEnv
	sql      *sqlLog
	stdin    []string // what went to systemd-run on stdin
	outputs  map[string]string
	tarBody  string
	badSum   string
	failStep string
	pub      *[32]byte
	priv     *[32]byte
}

func wpSetup(t *testing.T) *wpSys {
	t.Helper()
	f, env, _ := composerSys(t)
	s := &wpSys{f: f, env: env, sql: withSQL(f, env, true), outputs: map[string]string{}, tarBody: "fake wordpress tar"}
	s.pub, s.priv, _ = box.GenerateKey(rand.Reader)
	// The real phar is pinned; tests use their own bytes and pin by having the file already.
	sqlInput := env.RunInput
	env.RunInput = func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		if name == "systemd-run" {
			c := name + " " + strings.Join(args, " ")
			f.calls = append(f.calls, c)
			s.stdin = append(s.stdin, stdin)
			if s.failStep != "" && strings.Contains(c, s.failStep) {
				return "Error: nope " + strings.TrimSpace(stdin), errors.New("exit 1")
			}
			return "", nil
		}
		return sqlInput(ctx, stdin, name, args...)
	}
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemd-run" {
			c := name + " " + strings.Join(args, " ")
			if s.failStep != "" && strings.Contains(c, s.failStep) {
				f.calls = append(f.calls, c)
				return "", errors.New("exit 1")
			}
			for _, a := range args {
				if strings.HasPrefix(a, "StandardOutput=file:") || strings.HasPrefix(a, "StandardOutput=append:") {
					for key, body := range s.outputs {
						if strings.Contains(c, key) {
							_, p, _ := strings.Cut(a, ":")
							_ = os.WriteFile(p, []byte(body), 0o600)
						}
					}
				}
			}
		}
		return inner(ctx, name, args...)
	}
	env.Fetch = func(_ context.Context, url string, w io.Writer, _ int64) error {
		switch {
		case url == wpCLIURL:
			return errors.New("the test has the phar already")
		case url == wpVersionAPI:
			_, _ = io.WriteString(w, `{"offers":[{"version":"7.1.4"}]}`)
		case strings.HasSuffix(url, ".sha1"):
			if s.badSum != "" {
				_, _ = io.WriteString(w, s.badSum)
				return nil
			}
			sum := sha1.Sum([]byte(s.tarBody))
			_, _ = io.WriteString(w, hex.EncodeToString(sum[:])+"\n")
		case strings.HasSuffix(url, ".tar.gz"):
			_, _ = io.WriteString(w, s.tarBody)
		default:
			return fmt.Errorf("unexpected URL %s", url)
		}
		return nil
	}
	return s
}

func installOp(s *wpSys, extra map[string]any) *ops.Operation {
	p := map[string]any{"name": "shop", "title": "My Shop", "admin_user": "boss", "admin_email": "a@example.com",
		"database": "wp_shop", "reveal_key": base64.StdEncoding.EncodeToString(s.pub[:])}
	for k, v := range extra {
		if v == nil {
			delete(p, k)
		} else {
			p[k] = v
		}
	}
	b, _ := json.Marshal(p)
	return &ops.Operation{ID: "op_wp", Type: "app.wordpress.install", Payload: b}
}

func wpRun(t *testing.T, s *wpSys, op *ops.Operation) (map[string]any, error) {
	t.Helper()
	writePinnedPhar(t, filepath.Join(s.f.root, wpCLIPath))
	out, err := WordPressActions(s.env)["app.wordpress.install"](context.Background(), op)
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

// writePinnedPhar skips the phar download: the test build pins the hash of this content.
func writePinnedPhar(t *testing.T, p string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	sum := sha512.Sum512(wpCLITestContent)
	old := wpCLISHA512
	wpCLISHA512 = hex.EncodeToString(sum[:])
	t.Cleanup(func() { wpCLISHA512 = old })
	if err := os.WriteFile(p, wpCLITestContent, 0o644); err != nil {
		t.Fatal(err)
	}
}

var wpCLITestContent = []byte("pretend phar")

func TestWPCLIBadChecksum(t *testing.T) {
	s := wpSetup(t)
	s.env.Fetch = func(_ context.Context, url string, w io.Writer, _ int64) error {
		if url == wpCLIURL {
			_, _ = io.WriteString(w, "tampered")
		}
		return nil
	}
	if err := s.env.ensureWPCLI(context.Background()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("got %v", err)
	}
	if s.f.exists(wpCLIPath) {
		t.Fatal("a tampered WP-CLI was installed")
	}
}

func TestWordPressChecksumFailureStopsInstall(t *testing.T) {
	for name, bad := range map[string]string{
		"mismatch": strings.Repeat("a", 40),
		"html":     "<html><body>504 Gateway Time-out</body></html>",
		"empty":    " ",
	} {
		t.Run(name, func(t *testing.T) {
			s := wpSetup(t)
			s.badSum = bad
			if _, err := wpRun(t, s, installOp(s, nil)); err == nil || !strings.Contains(err.Error(), "checksum") {
				t.Fatalf("got %v", err)
			}
			for _, c := range s.f.calls {
				if strings.HasPrefix(c, "systemd-run") {
					t.Fatalf("something ran after a bad checksum: %s", c)
				}
			}
			if len(s.sql.stmts) != 0 {
				t.Fatal("a database was created after a bad checksum")
			}
			rec, _ := s.env.readApp("shop")
			if rec.WordPress != nil {
				t.Fatal("the record changed")
			}
		})
	}
}

func TestWordPressInstall(t *testing.T) {
	s := wpSetup(t)
	out, err := wpRun(t, s, installOp(s, nil))
	if err != nil {
		t.Fatal(err)
	}
	// The admin password comes back sealed, and opens with the one-time key.
	raw, _ := base64.StdEncoding.DecodeString(out["sealed_password"].(string))
	plain, ok := box.OpenAnonymous(nil, raw, s.pub, s.priv)
	if !ok || len(plain) != 32 {
		t.Fatal("password not sealed to the one-time key")
	}
	password := string(plain)

	var install, config, unpack string
	for _, c := range s.f.calls {
		if strings.Contains(c, "wp-install ") || strings.Contains(c, "-wp-install") {
			install = c
		}
		if strings.Contains(c, "-wp-config") {
			config = c
		}
		if strings.Contains(c, "-wp-unpack") {
			unpack = c
		}
		// No password anywhere in the command lines.
		if strings.Contains(c, password) {
			t.Fatalf("admin password in argv: %s", c)
		}
	}
	joined := strings.Join(s.f.calls, "\n")
	if strings.Contains(joined, "admin_password=") || strings.Contains(joined, "--allow-root") {
		t.Fatalf("password option or root flag on a command line:\n%s", joined)
	}
	for _, want := range []string{"-p User=app-shop", "-p NoNewPrivileges=yes", "-p ProtectSystem=strict", "--pipe",
		"/usr/bin/timeout --kill-after=10 300 /usr/bin/php8.4 " + wpCLIPath + " --path=/srv/apps/shop/public --no-color core install",
		"--title=My Shop", "--admin_user=boss", "--admin_email=a@example.com", "--prompt=admin_password", "--skip-email"} {
		if !strings.Contains(install, want) {
			t.Fatalf("install misses %q:\n%s", want, install)
		}
	}
	if !strings.Contains(unpack, "-p User=app-shop") || !strings.Contains(unpack, "StandardInput=file:") || !strings.Contains(unpack, "/usr/bin/tar -xzf -") {
		t.Fatalf("unpack: %s", unpack)
	}
	if !strings.Contains(config, "-p User=app-shop") || !strings.Contains(config, "UMask=0077") || !strings.Contains(config, "of=/srv/apps/shop/wp-config.php") {
		t.Fatalf("config: %s", config)
	}
	// stdin: the config (with both constants off) and the password line.
	if !strings.Contains(s.stdin[0], "DISABLE_WP_CRON', true") || !strings.Contains(s.stdin[0], "DISALLOW_FILE_EDIT', true") ||
		!strings.Contains(s.stdin[0], "define( 'AUTH_KEY', '") || !strings.Contains(s.stdin[0], "DB_NAME', 'wp_shop'") {
		t.Fatalf("config body:\n%s", s.stdin[0])
	}
	if s.stdin[1] != password+"\n" {
		t.Fatal("the password did not go on stdin")
	}

	// Cron through the jobs feature; rules saved on the record; the database made; no temp file.
	rec, _ := s.env.readApp("shop")
	if rec.WordPress == nil || rec.WordPress.Database != "wp_shop" || rec.Jobs == nil || rec.Jobs.Cron[0].ID != wpCronID || rec.Jobs.Cron[0].Command != wpCronCommand("shop") {
		t.Fatalf("record %+v", rec)
	}
	if !strings.Contains(s.f.read(t, wpCronScript("shop")), "/usr/bin/php8.4 "+wpCLIPath+" --path=/srv/apps/shop/public --no-color cron event run --due-now") {
		t.Fatal("cron script")
	}
	if !strings.Contains(strings.Join(s.sql.stmts, "\n"), "CREATE DATABASE `wp_shop`") {
		t.Fatal("no database")
	}
	nginx := s.f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(nginx, "wp-config\\.php") || !strings.Contains(nginx, "wp-content/uploads") {
		t.Fatalf("rules missing in the live config:\n%s", nginx)
	}
	if s.f.exists(filepath.Join("state", "wordpress", "shop.tar.gz")) {
		t.Fatal("download left behind")
	}
	// Salts are unique for every install.
	a, _ := wpConfig(rec, "wp_shop", "x")
	b, _ := wpConfig(rec, "wp_shop", "x")
	if a == b {
		t.Fatal("salts repeat")
	}
}

func TestWordPressFailedInstallIsUndoneAndHidesSecrets(t *testing.T) {
	s := wpSetup(t)
	s.failStep = "-wp-install"
	_, err := wpRun(t, s, installOp(s, nil))
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), s.stdin[1][:20]) {
		t.Fatalf("password in the error: %v", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Fatalf("error not scrubbed: %v", err)
	}
	rec, _ := s.env.readApp("shop")
	if rec.WordPress != nil {
		t.Fatal("record kept")
	}
	if !strings.Contains(strings.Join(s.sql.stmts, "\n"), "DROP DATABASE IF EXISTS `wp_shop`") {
		t.Fatal("database not removed")
	}
	if strings.Contains(s.f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "wp-content/uploads") {
		t.Fatal("web rules kept")
	}
	if !strings.Contains(strings.Join(s.f.calls, "\n"), "-wp-clean") {
		t.Fatal("unpacked files not removed")
	}
}

func TestWordPressRefuses(t *testing.T) {
	s := wpSetup(t)
	for name, x := range map[string]map[string]any{
		"title with $": {"title": "$HOME"},
		"title with %": {"title": "100%"},
		"user option":  {"admin_user": "--allow-root"},
		"email shell":  {"admin_email": "a$(id)@example.com"},
		"db":           {"database": "mysql"},
		"app":          {"name": "../x"},
	} {
		if _, err := wpRun(t, s, installOp(s, x)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	shopFile(t, s.f, "public/own.php", "<?php")
	if _, err := wpRun(t, s, installOp(s, nil)); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("non-empty app: %v", err)
	}
}

func TestWordPressWebRulesInEveryStack(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", SystemUser: "app-shop", WordPress: &appWordPress{Database: "wp_shop"}}
	for _, stack := range []string{stackNginx, stackApache, stackCombined} {
		e := &AppEnv{}
		joined := ""
		for _, f := range e.siteFiles(stack, r, false) {
			joined += f.content
		}
		for _, want := range []string{"xmlrpc\\.php", "wp-config\\.php", "wp-admin/install\\.php", "wp-content/uploads"} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s misses %s:\n%s", stack, want, joined)
			}
		}
		// Without the record field, nothing changes.
		r2 := r
		r2.WordPress = nil
		for _, f := range e.siteFiles(stack, r2, false) {
			if strings.Contains(f.content, "wp-content/uploads") || strings.Contains(f.content, "xmlrpc") {
				t.Errorf("%s has WordPress rules for a plain app", stack)
			}
		}
	}
	// Nginx: the rules must come before the PHP location, which would match first otherwise.
	c := siteConfig(r, false)
	if strings.Index(c, "wp-content/uploads") > strings.Index(c, `location ~ \.php$`) {
		t.Fatal("uploads rule comes after the PHP location")
	}
	// Combined stack: the Nginx side also has the rules, and Apache too.
	front := frontendConfig(r, false, false)
	if !strings.Contains(front, "wp-content/uploads") || !strings.Contains(exactVhost(stackCombined, r), "wp-content/uploads") {
		t.Fatal("combined stack")
	}
}

func TestWordPressStatusAndUpdate(t *testing.T) {
	s := wpSetup(t)
	writePinnedPhar(t, filepath.Join(s.f.root, wpCLIPath))
	h := WordPressActions(s.env)
	rec, _ := s.env.readApp("shop")
	rec.WordPress = &appWordPress{Database: "wp_shop"}
	_ = s.env.saveApp(rec)

	s.outputs = map[string]string{
		"-wp-version":      "7.1.4\n",
		"-wp-check-core":   `[{"version":"7.2","update_type":"minor"}]`,
		"-wp-list-plugins": "PHP Notice: junk\n" + `[{"name":"akismet","status":"active","version":"1.0","update_version":"2.0"}]`,
		"-wp-list-themes":  `[{"name":"twentyone","status":"active","version":"3","update_version":""}]`,
	}
	o, err := h["app.wordpress.status"](context.Background(), phpOp("app.wordpress.status", `{"name":"shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	m := o.(map[string]any)
	core := m["core"].(map[string]any)
	if core["version"] != "7.1.4" || core["update_version"] != "7.2" {
		t.Fatalf("core %v", core)
	}
	if m["plugins"].([]map[string]any)[0]["update_version"] != "2.0" {
		t.Fatalf("plugins %v", m["plugins"])
	}
	for _, c := range s.f.calls {
		if strings.Contains(c, "-wp-") && !strings.Contains(c, "-p User=app-shop") {
			t.Fatalf("not run as the app user: %s", c)
		}
	}

	if _, err := h["app.wordpress.update"](context.Background(), phpOp("app.wordpress.update", `{"name":"shop","action":"everything"}`)); err == nil {
		t.Fatal("unknown action accepted")
	}
	s.outputs["-wp-update-plugins"] = "Success: updated.\n"
	if _, err := h["app.wordpress.update"](context.Background(), phpOp("app.wordpress.update", `{"name":"shop","action":"plugins"}`)); err != nil {
		t.Fatal(err)
	}
	var run string
	for _, c := range s.f.calls {
		if strings.Contains(c, "-wp-update-plugins") {
			run = c
		}
	}
	for _, want := range []string{"-p User=app-shop", "plugin update --all --skip-plugins --skip-themes", "/usr/bin/timeout --kill-after=10 280"} {
		if !strings.Contains(run, want) {
			t.Fatalf("update misses %q:\n%s", want, run)
		}
	}

	// Refused for an app without WordPress.
	rec.WordPress = nil
	_ = s.env.saveApp(rec)
	if _, err := h["app.wordpress.status"](context.Background(), phpOp("app.wordpress.status", `{"name":"shop"}`)); err == nil {
		t.Fatal("no WordPress, but status worked")
	}
}

func TestWordPressLoginLimit(t *testing.T) {
	r := appRecord{Name: "my-shop", Domain: "shop.example.com", SystemUser: "app-my-shop", PHPVersion: "8.4", Runtime: "php", WordPress: &appWordPress{}}
	cfg := siteConfig(r, false)
	for _, want := range []string{"limit_req_zone $sn_login_my_shop zone=sn_login_my_shop:1m rate=60r/m;", "/wp-login.php $binary_remote_addr;", "limit_req zone=sn_login_my_shop burst=10 nodelay;", "limit_req_status 429;"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("missing %q in\n%s", want, cfg)
		}
	}
	if strings.Index(cfg, "limit_req_zone") > strings.Index(cfg, "server {") {
		t.Fatal("zone must be outside the server block")
	}
	r.WordPress = nil
	if strings.Contains(siteConfig(r, false), "limit_req") {
		t.Fatal("non-WordPress app got the limit")
	}
}

func TestWordPressLoginLimitWithVarnish(t *testing.T) {
	r := appRecord{Name: "shop", Domain: "shop.example.com", SystemUser: "app-shop", PHPVersion: "8.4", Runtime: "php", WordPress: &appWordPress{}}
	cfg := frontendConfig(r, false, false) + nginxBackend(r)
	if n := strings.Count(cfg, "limit_req_zone "); n != 1 {
		t.Fatalf("zone defined %d times, want 1", n)
	}
	if n := strings.Count(cfg, "limit_req zone=sn_login_shop"); n != 2 {
		t.Fatalf("limit used %d times, want 2 (visitor side and Varnish side)", n)
	}
}

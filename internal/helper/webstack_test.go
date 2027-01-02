// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func stackFake(t *testing.T) (*fakeSys, *AppEnv) {
	t.Helper()
	probeSettle = 0
	f, env := newFakeSys(t, true, true)
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := base(ctx, name, args...)
		if name == apacheBin && len(args) == 1 && args[0] == "-v" && err == nil {
			if f.apacheV != "" {
				return f.apacheV, nil
			}
			return "Server version: Apache/2.4.62 (Debian)\nServer built:   2024-07-17T18:57:09\n", nil
		}
		if name == "apt-get" && len(args) > 0 && args[0] == "install" && strings.Contains(strings.Join(args, " "), "apache2") {
			for _, d := range []string{apacheAvail, apacheEnable, apacheConfAvail, apacheConfEnable, "/etc/apache2/mods-enabled"} {
				_ = os.MkdirAll(filepath.Join(f.root, d), 0o755)
			}
			_ = os.WriteFile(filepath.Join(f.root, apacheBin), nil, 0o755)
			_ = os.Symlink("../sites-available/000-default.conf", filepath.Join(f.root, apacheEnable, apacheDistroSite))
		}
		return out, err
	}
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	return f, env
}

func stackOp(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_x", Type: typ, Payload: json.RawMessage(payload)}
}

func setStack(t *testing.T, env *AppEnv, s string) {
	t.Helper()
	if _, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"`+s+`"}`)); err != nil {
		t.Fatal(err)
	}
}

func contains(calls []string, want string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, want) {
			return true
		}
	}
	return false
}

func TestDefaultStackAndDamagedRecord(t *testing.T) {
	_, env := stackFake(t)
	if s, err := env.webStack(); err != nil || s != stackNginx {
		t.Fatalf("default stack %q, %v", s, err)
	}
	if err := os.WriteFile(env.webStackPath(), []byte(`{"stack":"iis"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.webStack(); err == nil {
		t.Fatal("a damaged record must be refused, not treated as the default")
	}
}

func TestPayloadsAreStrict(t *testing.T) {
	_, env := stackFake(t)
	h := StackActions(env)
	if _, err := h["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache","x":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	for _, typ := range []string{"web.stack.set", "web.stack.preview"} {
		if _, err := h[typ](context.Background(), stackOp(typ, `{"stack":"iis"}`)); err == nil {
			t.Fatal("unknown stack accepted")
		}
	}
	if _, err := h["web.stack.status"](context.Background(), stackOp("web.stack.status", `{"x":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestPreviewChangesNothing(t *testing.T) {
	f, env := stackFake(t)
	if err := os.WriteFile(filepath.Join(f.root, appsDir, "shop", "public", ".htaccess"), []byte("php_value memory_limit 1G\nOptions +FollowSymLinks\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	out, err := StackActions(env)["web.stack.preview"](context.Background(), stackOp("web.stack.preview", `{"stack":"apache"}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["changed"] != true || m["interruption"] != true || len(m["install"].([]string)) != 1 {
		t.Fatalf("preview: %v", m)
	}
	w := strings.Join(m["warnings"].([]string), " ")
	if !strings.Contains(w, "php_value") || !strings.Contains(w, "FollowSymLinks") {
		t.Fatalf("warnings: %s", w)
	}
	if len(f.calls) != 0 {
		t.Fatalf("preview ran commands: %v", f.calls)
	}
	if f.exists(apacheAvail) || f.exists(webStackRel(env)) {
		t.Fatal("preview wrote something")
	}
}

func webStackRel(env *AppEnv) string { return strings.TrimPrefix(env.webStackPath(), env.Root) }

func TestApacheStackConfig(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	v := f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
	for _, want := range []string{
		"<VirtualHost *:80>", `proxy:unix:/run/php/servernest-shop-84.sock|fcgi://servernest-shop/`,
		"AllowOverride " + apacheOverride, "X-Content-Type-Options nosniff", "Referrer-Policy", `LocationMatch "/\.(?!well-known/)"`,
		"Alias /.well-known/acme-challenge/", `/var/log/apache2/servernest-shop.access.log`, "ProxyFCGISetEnvIf \"true\" !PHP_ADMIN_VALUE",
	} {
		if !strings.Contains(v, want) {
			t.Errorf("Apache site is missing %q", want)
		}
	}
	if strings.Contains(v, "FollowSymLinks") || strings.Contains(v, "mod_php") {
		t.Error("the site must not allow FollowSymLinks or mod_php")
	}
	if f.exists(filepath.Join(nginxAvail, siteFile("shop"))) || f.exists(filepath.Join(nginxEnable, siteFile("shop"))) {
		t.Error("old Nginx site should be removed once Apache works")
	}
	if !strings.Contains(f.read(t, apachePortsFile), "Listen 80\nListen 443 https") {
		t.Error("ports.conf")
	}
	if !contains(f.calls, "apache2ctl configtest") || !contains(f.calls, "systemctl stop nginx") || !contains(f.calls, "systemctl restart apache2") {
		t.Errorf("calls: %v", f.calls)
	}
	if s, _ := env.webStack(); s != stackApache {
		t.Errorf("record says %q", s)
	}
	if !strings.HasPrefix(env.accessLogPath(stackApache, "shop"), env.path(apacheLogDir)) {
		t.Error("usage counts must follow the Apache log")
	}
}

func TestCombinedStackListensLocallyAndPassesClientIP(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackCombined)
	ports := f.read(t, apachePortsFile)
	if strings.TrimSpace(strings.Join(strings.Split(ports, "\n")[1:], "\n")) != "Listen "+apacheBackend {
		t.Fatalf("Apache must only listen on this server: %q", ports)
	}
	if v := f.read(t, filepath.Join(apacheAvail, siteFile("shop"))); !strings.Contains(v, "<VirtualHost "+apacheBackend+">") || strings.Contains(v, "Header always set X-Content") || strings.Contains(v, "Alias /.well-known") {
		t.Fatalf("backend vhost:\n%s", v)
	}
	if g := f.read(t, filepath.Join(apacheConfAvail, apacheConfName)); !strings.Contains(g, "RemoteIPHeader X-Real-IP") || !strings.Contains(g, "RemoteIPInternalProxy 127.0.0.1") {
		t.Fatalf("global conf: %s", g)
	}
	n := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	for _, want := range []string{"proxy_pass http://" + apacheBackend, "proxy_set_header X-Forwarded-For $remote_addr", "proxy_set_header X-Real-IP $remote_addr", "location ^~ /.well-known/acme-challenge/", "add_header X-Content-Type-Options"} {
		if !strings.Contains(n, want) {
			t.Errorf("frontend missing %q", want)
		}
	}
	if !contains(f.calls, "ss -H") || !contains(f.calls, "systemctl restart apache2") || !contains(f.calls, "systemctl reload-or-restart nginx") {
		t.Errorf("calls: %v", f.calls)
	}
}

func TestListeningOutsideFailsCombined(t *testing.T) {
	f, env := stackFake(t)
	base := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "ss" {
			return "LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"apache2\",pid=1,fd=4))", nil
		}
		return base(ctx, name, args...)
	}
	_, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"nginx-apache"}`))
	if err == nil || !strings.Contains(err.Error(), "must only listen") {
		t.Fatalf("got %v", err)
	}
	if s, _ := env.webStack(); s != stackNginx {
		t.Fatalf("record says %q", s)
	}
	if !strings.Contains(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "fastcgi_pass") {
		t.Fatal("Nginx site was not put back")
	}
}

func TestRollbackOnConfigTest(t *testing.T) {
	f, env := stackFake(t)
	before := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	f.fail = "apache2ctl configtest"
	_, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache"}`))
	if err == nil || !strings.Contains(err.Error(), "old setup was put back") {
		t.Fatalf("got %v", err)
	}
	if f.read(t, filepath.Join(nginxAvail, siteFile("shop"))) != before || f.exists(filepath.Join(apacheAvail, siteFile("shop"))) {
		t.Fatal("files were not put back")
	}
	if s, _ := env.webStack(); s != stackNginx {
		t.Fatalf("record says %q", s)
	}
	if !contains(f.calls, "systemctl reload-or-restart nginx") || !contains(f.calls, "systemctl disable apache2") {
		t.Fatalf("services were not put back: %v", f.calls)
	}
}

func TestRollbackOnBrokenSite(t *testing.T) {
	f, env := stackFake(t)
	rounds := 0
	env.Probe = func(context.Context, string) (int, error) {
		rounds++
		if rounds > 1 {
			return 502, nil
		}
		return 200, nil
	}
	_, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache"}`))
	if err == nil || !strings.Contains(err.Error(), "stopped working") {
		t.Fatalf("got %v", err)
	}
	if s, _ := env.webStack(); s != stackNginx {
		t.Fatalf("record says %q", s)
	}
	if !strings.Contains(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "fastcgi_pass") {
		t.Fatal("Nginx site was not put back")
	}
}

func TestBlockedByHandMadeApacheSite(t *testing.T) {
	f, env := stackFake(t)
	_ = os.MkdirAll(filepath.Join(f.root, apacheEnable), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, apacheBin), nil, 0o755)
	_ = os.WriteFile(filepath.Join(f.root, apacheEnable, "custom.conf"), []byte("x"), 0o644)
	_, err := StackActions(env)["web.stack.set"](context.Background(), stackOp("web.stack.set", `{"stack":"apache"}`))
	if err == nil || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("got %v", err)
	}
}

func TestNewAppOnApacheStack(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	f.calls = nil
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"blog","domain":"blog.example.com","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	if !f.exists(filepath.Join(apacheEnable, siteFile("blog"))) || f.exists(filepath.Join(nginxEnable, siteFile("blog"))) {
		t.Fatal("new app must only get an Apache site")
	}
	if !contains(f.calls, "apache2ctl configtest") || contains(f.calls, "nginx -t") {
		t.Fatalf("calls: %v", f.calls)
	}
	if _, err := AppActions(env)["app.delete"](context.Background(), appOp(`{"name":"blog"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(filepath.Join(apacheAvail, siteFile("blog"))) {
		t.Fatal("delete left the Apache site")
	}
}

func TestPHPSwitchOnCombinedStack(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackCombined)
	f.calls = nil
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
	if v := f.read(t, filepath.Join(apacheAvail, siteFile("shop"))); !strings.Contains(v, socketPath("shop", "8.2")) {
		t.Fatal("Apache must use the new version's socket")
	}
	if !contains(f.calls, "apache2ctl configtest") || !contains(f.calls, "systemctl reload apache2") || !contains(f.calls, "nginx -t") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestRollbackOnPHPSwitchFailure(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	before := f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
	f.fail = "apache2ctl configtest"
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err == nil {
		t.Fatal("must fail")
	}
	if f.read(t, filepath.Join(apacheAvail, siteFile("shop"))) != before {
		t.Fatal("old site not put back")
	}
}

func TestRenewalHookFollowsStack(t *testing.T) {
	f, env := stackFake(t)
	rec, _ := env.readApp("shop")
	rec.SSL = &appSSL{Redirect: true}
	if err := env.saveApp(rec); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(letsencrypt, "renewal", certName("shop")+".conf")
	_ = os.MkdirAll(filepath.Dir(filepath.Join(f.root, p)), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, p), []byte("[renewalparams]\nrenew_hook = systemctl reload nginx\n"), 0o644)
	setStack(t, env, stackApache)
	if !strings.Contains(f.read(t, p), "renew_hook = systemctl reload apache2") {
		t.Fatal("renewals would reload the wrong web server")
	}
}

func TestSSLOnApacheUsesApacheHook(t *testing.T) {
	f, env := stackFake(t)
	setStack(t, env, stackApache)
	f.calls = nil
	live := filepath.Join(f.root, letsencrypt, "live", certName("shop"))
	_ = os.MkdirAll(live, 0o755)
	_, err := SSLActions(env)["app.ssl.enable"](context.Background(), phpOp("app.ssl.enable", `{"name":"shop","www":true,"redirect":true,"hsts":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(f.calls, "certbot certonly") || !strings.Contains(strings.Join(f.calls, "\n"), "systemctl reload apache2") {
		t.Fatalf("calls: %v", f.calls)
	}
	v := f.read(t, filepath.Join(apacheAvail, siteFile("shop")))
	for _, want := range []string{"<VirtualHost *:443>", "Protocols h2 http/1.1", "Strict-Transport-Security", "ServerAlias www.shop.example.com", "R=permanent"} {
		if !strings.Contains(v, want) {
			t.Errorf("HTTPS site is missing %q", want)
		}
	}
}

func TestDefaultStackStaysNginxOnly(t *testing.T) {
	f, env := stackFake(t)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"new1","domain":"new1.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "apache") || strings.Contains(c, "a2en") {
			t.Fatalf("default stack touched Apache: %s", c)
		}
	}
	if f.exists(apacheAvail) || f.exists(webStackRel(env)) {
		t.Fatal("default stack created Apache files or a stack record")
	}
}

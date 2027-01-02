// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

type fakeSys struct {
	root     string
	users    map[string]bool
	calls    []string
	fail     string // command prefix that fails
	failAlso string
	apacheV  string // what "apache2 -v" prints in stackFake; "" is a current Apache
}

func newFakeSys(t *testing.T, nginx, php bool) (*fakeSys, *AppEnv) {
	t.Helper()
	f := &fakeSys{root: t.TempDir(), users: map[string]bool{}}
	fpmSocketWait = 0
	mk := func(p string) { _ = os.MkdirAll(filepath.Join(f.root, p), 0o755) }
	if nginx {
		mk("/usr/sbin")
		_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/nginx"), nil, 0o755)
		mk(nginxAvail)
		mk(nginxEnable)
	}
	if php {
		mk("/etc/php/8.2/fpm/pool.d")
		mk("/etc/php/8.4/fpm/pool.d")
	}
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		f.calls = append(f.calls, c)
		if (f.fail != "" && strings.HasPrefix(c, f.fail)) || (f.failAlso != "" && strings.HasPrefix(c, f.failAlso)) {
			return "error: test failure", errors.New("exit 1")
		}
		switch name {
		case "useradd":
			f.users[args[len(args)-1]] = true
		case "userdel":
			delete(f.users, args[0])
		case "apt-get":
			if args[0] == "install" {
				mk("/usr/sbin")
				_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/nginx"), nil, 0o755)
				mk(nginxAvail)
				mk(nginxEnable)
				mk("/etc/php/8.4/fpm/pool.d")
			}
		}
		return "", nil
	}
	env := &AppEnv{Run: run, Root: f.root, StateDir: filepath.Join(f.root, "state"),
		Lookup: func(n string) (int, int, error) {
			if f.users[n] {
				return os.Getuid(), os.Getgid(), nil
			}
			return 0, 0, errors.New("no such user")
		}}
	return f, env
}

func appOp(payload string) *ops.Operation {
	return &ops.Operation{ID: "op_x", Type: "app.create", Payload: json.RawMessage(payload)}
}

func (f *fakeSys) exists(p string) bool {
	_, err := os.Lstat(filepath.Join(f.root, p))
	return err == nil
}
func (f *fakeSys) read(t *testing.T, p string) string {
	b, err := os.ReadFile(filepath.Join(f.root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCreatePHPApp(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	h := AppActions(env)
	out, err := h["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["php_version"] != "8.4" || m["system_user"] != "app-shop" {
		t.Fatalf("out %v", m)
	}
	site := f.read(t, nginxAvail+"/servernest-shop.conf")
	for _, want := range []string{"server_name shop.example.com;", "root /srv/apps/shop/public;", "fastcgi_pass unix:/run/php/servernest-shop-84.sock;", `location ~ /\.(?!well-known/) { deny all; }`} {
		if !strings.Contains(site, want) {
			t.Errorf("site config misses %q", want)
		}
	}
	pool := f.read(t, "/etc/php/8.4/fpm/pool.d/servernest-shop.conf")
	for _, want := range []string{"user = app-shop", "listen.owner = www-data", "open_basedir] = /srv/apps/shop/:", "listen.mode = 0660"} {
		if !strings.Contains(pool, want) {
			t.Errorf("pool config misses %q", want)
		}
	}
	if !f.exists(nginxEnable + "/servernest-shop.conf") {
		t.Error("site not enabled")
	}
	if fi, _ := os.Stat(filepath.Join(f.root, "/srv/apps")); fi.Mode().Perm() != 0o711 {
		t.Errorf("/srv/apps mode %v", fi.Mode().Perm())
	}
	fi, _ := os.Stat(filepath.Join(f.root, "/srv/apps/shop"))
	if fi.Mode().Perm() != 0o750 {
		t.Errorf("home mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(f.root, "/srv/apps/shop/public/index.html")); fi.Mode().Perm() != 0o640 {
		t.Errorf("index mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(f.root, "/srv/apps/shop/tmp")); fi.Mode().Perm() != 0o700 {
		t.Errorf("tmp mode %v", fi.Mode().Perm())
	}
	// Config tests run before the reloads.
	order := strings.Join(f.calls, "|")
	if !(strings.Index(order, "php-fpm8.4 -t") < strings.Index(order, "nginx -t") &&
		strings.Index(order, "nginx -t") < strings.Index(order, "systemctl reload-or-restart nginx")) {
		t.Errorf("wrong order: %s", order)
	}
	if strings.Contains(order, "apt-get") {
		t.Error("nothing to install")
	}

	// Same name or domain again is refused.
	if _, err := h["app.create"](context.Background(), appOp(`{"name":"shop","domain":"other.example.com","runtime":"php"}`)); err == nil {
		t.Error("duplicate name allowed")
	}
	if _, err := h["app.create"](context.Background(), appOp(`{"name":"shop2","domain":"shop.example.com","runtime":"static"}`)); err == nil {
		t.Error("duplicate domain allowed")
	}

	// Delete removes everything.
	if _, err := h["app.delete"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"shop"}`)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/srv/apps/shop", nginxAvail + "/servernest-shop.conf", nginxEnable + "/servernest-shop.conf", "/etc/php/8.4/fpm/pool.d/servernest-shop.conf"} {
		if f.exists(p) {
			t.Errorf("%s still exists", p)
		}
	}
	if f.users["app-shop"] {
		t.Error("user still exists")
	}
}

func TestCreateInstallsStackOnce(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"blog","domain":"blog.example.org","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.calls[0], "apt-get install -y --no-install-recommends nginx php-fpm") {
		t.Fatalf("first call %q", f.calls[0])
	}
}

func TestStaticAppHasNoPHP(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"docs","domain":"docs.example.org","runtime":"static"}`)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.read(t, nginxAvail+"/servernest-docs.conf"), "fastcgi") {
		t.Error("static site must not pass to PHP")
	}
	for _, c := range f.calls {
		if strings.Contains(c, "php") || strings.HasPrefix(c, "apt-get") {
			t.Errorf("unexpected call %q", c)
		}
	}
}

func TestFailedConfigTestRollsBack(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	f.fail = "nginx -t"
	_, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`))
	if err == nil || !strings.Contains(err.Error(), "Nginx rejected") {
		t.Fatalf("err %v", err)
	}
	var left []string
	for _, p := range []string{"/srv/apps/shop", nginxAvail + "/servernest-shop.conf", nginxEnable + "/servernest-shop.conf", "/etc/php/8.4/fpm/pool.d/servernest-shop.conf", "state/apps/shop.json"} {
		if f.exists(p) {
			left = append(left, p)
		}
	}
	if len(left) > 0 || f.users["app-shop"] {
		t.Fatalf("left behind: %v users %v", left, f.users)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "systemctl reload-or-restart") {
			t.Errorf("must not reload after a failed test: %q", c)
		}
	}
}

func TestBadInputRefused(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	h := AppActions(env)
	for _, p := range []string{
		`{"name":"../etc","domain":"a.example.com","runtime":"php"}`,
		`{"name":"Shop","domain":"a.example.com","runtime":"php"}`,
		`{"name":"ab","domain":"a.example.com","runtime":"php"}`,
		`{"name":"shop","domain":"a.example.com; include /etc/passwd","runtime":"php"}`,
		`{"name":"shop","domain":"localhost","runtime":"php"}`,
		`{"name":"shop","domain":"192.168.1.1","runtime":"php"}`,
		`{"name":"shop","domain":"a.example.com","runtime":"node"}`,
		`{"name":"shop","domain":"a.example.com","runtime":"php","user":"root"}`,
	} {
		if _, err := h["app.create"](context.Background(), appOp(p)); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("nothing may run: %v", f.calls)
	}
	// Folders ServerNest didn't create are never removed.
	_ = os.MkdirAll(filepath.Join(f.root, "/srv/apps/legacy/public"), 0o755)
	out, err := h["app.delete"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"name":"legacy"}`)})
	if err != nil || out.(map[string]any)["removed"] != false {
		t.Errorf("unknown app: out %v err %v", out, err)
	}
	if !f.exists("/srv/apps/legacy/public") {
		t.Error("legacy folder touched")
	}
}

// allHelperHandlers merges every handler group the helper registers, like cmd/servernest-helper.
func allHelperHandlers(env *AppEnv) map[string]ops.Handler {
	all := Actions(env.Run, env.Root, time.Now)
	for _, group := range []map[string]ops.Handler{
		AppActions(env),
		DBSettingsActions(env),
		SlowQueryActions(env),
		DBDataActions(env),
		DBTransferActions(env),
		DatabaseActions(env),
		BackupActions(env),
		PHPActions(env),
		JobActions(env),
		DBUpdateActions(env),
		AppLogActions(env),
		ComposerActions(env),
		CacheActions(env),
		RedisActions(env),
		SSLActions(env),
		SFTPActions(env),
		StackActions(env),
		MigrateActions(env),
		WordPressActions(env),
		GitActions(env),
		WazuhActions(env),
		FirewallActions(env),
		Fail2banActions(env),
		AutoUpdateActions(env),
		SSHHardeningActions(env),
		ExternalDBActions(env),
		SelfHostedActions(env),
		ClamAVActions(env),
		ImunifyActions(env),
		SecurityActions(env),
		InstallerActions(env),
		StagingActions(env),
		SafeUpdateActions(env),
		ToolActions(env),
		MailActions(env),
		SecurityPatchActions(env),
		FileAlertActions(env),
		AgentUpdateActions(env),
		HistoryActions(env),
		RuntimeActions(env),
		CustomActions(env),
	} {
		for k, v := range group {
			all[k] = v
		}
	}
	return all
}

func TestEveryHelperTypeHasAHandler(t *testing.T) {
	_, env := newFakeSys(t, true, true)
	all := allHelperHandlers(env)
	var got []string
	for k := range all {
		got = append(got, k)
	}
	want := append([]string(nil), Types...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("handlers %v, Types %v", got, want)
	}
}

func TestCreateRefusesExistingSiteFile(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	dir := filepath.Join(f.root, nginxAvail)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "servernest-shop.conf")
	if err := os.WriteFile(p, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`))
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "mine" {
		t.Fatalf("file was changed: %q", b)
	}
}

func TestCreateFailureDoesNotBlameCleanUpForWebReload(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	f.fail, f.failAlso = "nginx -t", "systemctl reload nginx" // another site's file is broken
	_, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`))
	if err == nil {
		t.Fatal("create should fail")
	}
	if strings.Contains(err.Error(), "clean-up also failed") {
		t.Fatalf("misleading message: %v", err)
	}
}

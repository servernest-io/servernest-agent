// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func phpOp(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_p", Type: typ, Payload: json.RawMessage(payload)}
}

// phpSys wraps the fake system with apt and php behaviour for version tests.
func phpSys(t *testing.T) (*fakeSys, *AppEnv, map[string]string) {
	probeSettle = 0
	f, env := newFakeSys(t, true, true)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/etc/os-release"), []byte("ID=debian\nVERSION_CODENAME=trixie\n"), 0o644)
	mods := map[string]string{"8.2": "[PHP Modules]\nCore\nmbstring\npdo_mysql\n", "8.4": "[PHP Modules]\nCore\nmbstring\npdo_mysql\n", "8.5": "[PHP Modules]\nCore\nmbstring\npdo_mysql\n"}
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "apt-cache":
			if _, err := os.Stat(filepath.Join(f.root, surySources)); err == nil {
				return "Candidate: 8.5.1-1+0~20261020", nil
			}
			return "Candidate: (none)", nil
		case name == "apt-get" && args[0] == "install":
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			for _, a := range args {
				if v, ext, ok := strings.Cut(strings.TrimPrefix(a, "php"), "-"); ok && phpVerRe.MatchString(v) && ext != "fpm" {
					mods[v] += ext + "\n"
				}
				if strings.HasSuffix(a, "-fpm") {
					_ = os.MkdirAll(filepath.Join(f.root, "/etc/php", strings.TrimSuffix(strings.TrimPrefix(a, "php"), "-fpm"), "fpm/pool.d"), 0o755)
				}
			}
			return "", nil
		case strings.HasPrefix(name, "php") && len(args) == 1 && args[0] == "-m":
			return mods[strings.TrimPrefix(name, "php")], nil
		}
		return inner(ctx, name, args...)
	}
	return f, env, mods
}

func TestPHPInstallAddsPinnedRepo(t *testing.T) {
	f, env, _ := phpSys(t)
	out, err := PHPActions(env)["php.install"](context.Background(), phpOp("php.install", `{"version":"8.5"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := out.(map[string]any)["installed"].([]string); strings.Join(got, ",") != "8.2,8.4,8.5" {
		t.Fatalf("installed %v", got)
	}
	src := f.read(t, surySources)
	if !strings.Contains(src, "Signed-By: "+suryKeyring) || !strings.Contains(src, "Suites: trixie") || !strings.Contains(src, "https://packages.sury.org/php/") {
		t.Fatalf("sources file:\n%s", src)
	}
	if f.read(t, suryKeyring) != string(suryKey) || len(suryKey) < 1000 {
		t.Fatal("keyring is not the pinned key")
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "apt-get install -y --no-install-recommends php8.5-fpm php8.5-cli php8.5-mysql") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestPHPInstallUbuntuUsesPinnedPPA(t *testing.T) {
	f, env, _ := phpSys(t)
	_ = os.WriteFile(filepath.Join(f.root, "/etc/os-release"), []byte("ID=ubuntu\nVERSION_CODENAME=noble\n"), 0o644)
	if _, err := PHPActions(env)["php.install"](context.Background(), phpOp("php.install", `{"version":"8.5"}`)); err != nil {
		t.Fatal(err)
	}
	src := f.read(t, surySources)
	if !strings.Contains(src, "Signed-By: "+ondrejKeyring) || !strings.Contains(src, "Suites: noble") || !strings.Contains(src, "https://ppa.launchpadcontent.net/ondrej/php/ubuntu/") {
		t.Fatalf("sources file:\n%s", src)
	}
	if f.read(t, ondrejKeyring) != string(ondrejKey) || len(ondrejKey) < 1000 {
		t.Fatal("keyring is not the pinned key")
	}
}

func TestPHPInstallRefusesUnknownVersionAndUbuntu(t *testing.T) {
	f, env, _ := phpSys(t)
	h := PHPActions(env)
	for _, v := range []string{`"5.6"`, `"8.4; rm -rf /"`, `"../8.4"`} {
		if _, err := h["php.install"](context.Background(), phpOp("php.install", `{"version":`+v+`}`)); err == nil {
			t.Fatalf("version %s accepted", v)
		}
	}
	_ = os.WriteFile(filepath.Join(f.root, "/etc/os-release"), []byte("ID=ubuntu\nVERSION_CODENAME=focal\n"), 0o644)
	if _, err := h["php.install"](context.Background(), phpOp("php.install", `{"version":"8.5"}`)); err == nil || !strings.Contains(err.Error(), "not available for this system yet") {
		t.Fatalf("ubuntu 22.04: %v", err)
	}
	if f.exists(surySources) {
		t.Fatal("repo added on an unsupported system")
	}
}

// phpRepoOn makes the fake apt see the extra PHP repository.
func phpRepoOn(t *testing.T, f *fakeSys) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(filepath.Join(f.root, surySources)), 0o755)
	if err := os.WriteFile(filepath.Join(f.root, surySources), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func createShop(t *testing.T, env *AppEnv) {
	t.Helper()
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestSwitchPHPVersion(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	out, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["previous"] != "8.4" {
		t.Fatalf("out %v", out)
	}
	if f.exists(poolFile("8.4", "shop")) || !f.exists(poolFile("8.2", "shop")) {
		t.Fatal("pool not moved")
	}
	if !strings.Contains(f.read(t, poolFile("8.2", "shop")), "listen = /run/php/servernest-shop-82.sock") {
		t.Fatal("pool socket")
	}
	if !strings.Contains(f.read(t, filepath.Join(nginxAvail, siteFile("shop"))), "fastcgi_pass unix:/run/php/servernest-shop-82.sock;") {
		t.Fatal("site not pointed at new socket")
	}
	rec, _ := env.readApp("shop")
	if rec.PHPVersion != "8.2" {
		t.Fatalf("record %v", rec)
	}
	// Same version again: nothing to do.
	out, err = PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`))
	if err != nil || out.(map[string]any)["changed"] != false {
		t.Fatalf("no-op: %v %v", out, err)
	}
}

func TestSwitchRollsBackWhenSiteBreaks(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	calls := 0
	env.Probe = func(context.Context, string) (int, error) {
		calls++
		if calls <= 2 { // before the switch, then an old worker still answering
			return 200, nil
		}
		return 502, nil
	}
	_, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`))
	if err == nil || !strings.Contains(err.Error(), "switched back to PHP 8.4") {
		t.Fatalf("err %v", err)
	}
	if f.read(t, filepath.Join(nginxAvail, siteFile("shop"))) != site {
		t.Fatal("site config not restored")
	}
	if f.exists(poolFile("8.2", "shop")) || !f.exists(poolFile("8.4", "shop")) {
		t.Fatal("pools not restored")
	}
	if rec, _ := env.readApp("shop"); rec.PHPVersion != "8.4" {
		t.Fatal("record changed")
	}
}

func TestSwitchKeepsGoingWhenSiteWasAlreadyBroken(t *testing.T) {
	_, env, _ := phpSys(t)
	createShop(t, env)
	env.Probe = func(context.Context, string) (int, error) { return 0, errors.New("refused") }
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestSwitchDownIgnoresNewBuiltins(t *testing.T) {
	_, env, mods := phpSys(t)
	createShop(t, env)
	mods["8.4"] += "lexbor\nuri\n" // as on PHP 8.5
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestSwitchRefusesMissingExtensions(t *testing.T) {
	f, env, mods := phpSys(t)
	createShop(t, env)
	mods["8.4"] += "redis\n"
	_, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`))
	if err == nil || !strings.Contains(err.Error(), "redis") {
		t.Fatalf("err %v", err)
	}
	if f.exists(poolFile("8.2", "shop")) {
		t.Fatal("pool written")
	}
}

func TestSwitchFailsCleanlyWhenFPMRejectsPool(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	f.fail = "php-fpm8.2 -t"
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err == nil {
		t.Fatal("expected error")
	}
	if f.exists(poolFile("8.2", "shop")) || !f.exists(poolFile("8.4", "shop")) {
		t.Fatal("pools changed")
	}
}

func TestSwitchRefusesNotInstalledAndStaticAndUnknown(t *testing.T) {
	_, env, _ := phpSys(t)
	createShop(t, env)
	h := PHPActions(env)
	if _, err := h["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.3"}`)); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("not installed: %v", err)
	}
	if _, err := h["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"nope","version":"8.2"}`)); err == nil {
		t.Fatal("unknown app accepted")
	}
	if _, err := h["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2","extra":1}`)); err == nil {
		t.Fatal("extra field accepted")
	}
}

// A change to a version that lacks an extension: refused unless asked for, then installed.
func TestPHPChangeInstallsRequestedExtensions(t *testing.T) {
	f, env, mods := phpSys(t)
	h := PHPActions(env)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/php/8.4/fpm/pool.d"), 0o755)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/php/8.2/fpm/pool.d"), 0o755)
	mods["8.4"] = "[PHP Modules]\nmbstring\nredis\nigbinary\n"
	mods["8.2"] = "[PHP Modules]\nmbstring\n"
	phpRepoOn(t, f)
	createShop(t, env)

	run := func(payload string) (any, error) {
		return h["app.php.set"](context.Background(), phpOp("app.php.set", payload))
	}

	if _, err := run(`{"name":"shop","version":"8.2"}`); err == nil || !strings.Contains(err.Error(), "igbinary, redis") {
		t.Fatalf("not asked to install, want refusal naming them: %v", err)
	}
	if _, err := run(`{"name":"shop","version":"8.2","install_extensions":["redis; rm -rf /"]}`); err == nil {
		t.Fatal("a name outside the list must be refused")
	}
	if contains(f.calls, "apt-get install -y --no-install-recommends php8.2-igbinary php8.2-redis") {
		t.Fatal("installed without being asked")
	}

	// Installing makes them appear; the change then goes through.
	out, err := h["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2","install_extensions":["igbinary","redis"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["php_version"] != "8.2" {
		t.Fatalf("version: %v", out)
	}
	if !contains(f.calls, "apt-get install -y --no-install-recommends php8.2-igbinary php8.2-redis") {
		t.Fatalf("packages: %v", f.calls)
	}
}

// When a package doesn't exist for the version the change stops before touching the app.
func TestPHPChangeStopsWhenPackageMissing(t *testing.T) {
	f, env, mods := phpSys(t)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/php/8.4/fpm/pool.d"), 0o755)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/php/8.2/fpm/pool.d"), 0o755)
	mods["8.4"] = "[PHP Modules]\nmbstring\nredis\n"
	mods["8.2"] = "[PHP Modules]\nmbstring\n"
	createShop(t, env)
	// No PHP repository set up in this test, so apt finds no candidate for php8.2-redis.
	_, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2","install_extensions":["redis"]}`))
	if err == nil || !strings.Contains(err.Error(), "no package for: redis (php8.2-redis)") || !strings.Contains(err.Error(), "stays on PHP 8.4") {
		t.Fatalf("got %v", err)
	}
	rec, _ := env.readApp("shop")
	if rec.PHPVersion != "8.4" {
		t.Fatalf("version moved to %s", rec.PHPVersion)
	}
}

func TestPHPCheckReportsWhatIsMissing(t *testing.T) {
	f, env, mods := phpSys(t)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/php/8.4/fpm/pool.d"), 0o755)
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/php/8.2/fpm/pool.d"), 0o755)
	mods["8.4"] = "[PHP Modules]\nmbstring\nredis\nweird_custom\n"
	mods["8.2"] = "[PHP Modules]\nmbstring\n"
	phpRepoOn(t, f)
	createShop(t, env)
	out, err := PHPActions(env)["app.php.check"](context.Background(), phpOp("app.php.check", `{"name":"shop","version":"8.2"}`))
	if err != nil {
		t.Fatal(err)
	}
	sts := out.(map[string]any)["missing"].([]phpExtStatus)
	if len(sts) != 2 || sts[0].Module != "redis" || !sts[0].Available || sts[0].Package != "php8.2-redis" {
		t.Fatalf("redis: %+v", sts)
	}
	if sts[1].Module != "weird_custom" || sts[1].Available || sts[1].Package != "" {
		t.Fatalf("unknown module must be reported as not installable: %+v", sts)
	}
}

func TestPHPExtListMatchesLaravelConfig(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "apps", "api", "config", "servernest.php"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, rerr := os.Stat(filepath.Join("..", "..", "RELEASE")); rerr == nil {
				t.Skip("monorepo apps/api config is not included in the standalone agent export")
			}
		}
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)'php_extensions' => \[(.*?)\]`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("php_extensions not found in the config")
	}
	found := map[string]bool{}
	for _, q := range regexp.MustCompile(`'([a-z0-9_ ]+)'`).FindAllSubmatch(m[1], -1) {
		found[string(q[1])] = true
	}
	for k := range phpExtPackages {
		if !found[k] {
			t.Errorf("%q is in the agent but not in the API config", k)
		}
	}
	if len(found) != len(phpExtPackages) {
		t.Errorf("API config lists %d, agent %d", len(found), len(phpExtPackages))
	}
	ok := regexp.MustCompile(`^[a-z0-9]+$`)
	for _, s := range phpExtPackages {
		if !ok.MatchString(s) {
			t.Errorf("bad package suffix %q", s)
		}
	}
}

// PHP 7.x has a separate JSON package; PHP 8 does not.
func TestPHPBasePackages(t *testing.T) {
	if got := strings.Join(phpBasePackages("7.4"), " "); !strings.Contains(got, "php7.4-fpm") || !strings.Contains(got, "php7.4-json") {
		t.Fatalf("7.4: %s", got)
	}
	if got := strings.Join(phpBasePackages("8.4"), " "); strings.Contains(got, "json") {
		t.Fatalf("8.4 has no json package: %s", got)
	}
}

// Every option in a pool file must exist in the oldest version offered, and
// the socket and package names must work for it.
func TestPHP7PoolConfig(t *testing.T) {
	for _, v := range []string{"7.0", "7.4"} {
		c := poolConfig(appRecord{Name: "shop", SystemUser: "app-shop", PHPVersion: v})
		if !strings.Contains(c, "listen = "+socketPath("shop", v)) {
			t.Fatalf("socket for %s:\n%s", v, c)
		}
		// Options by name, all present since PHP 5.6 or earlier.
		known := []string{"user", "group", "listen", "listen.owner", "listen.group", "listen.mode", "pm", "pm.max_children",
			"pm.process_idle_timeout", "pm.max_requests", "chdir", "security.limit_extensions", "request_terminate_timeout"}
		for _, l := range strings.Split(c, "\n") {
			if l == "" || strings.HasPrefix(l, ";") || strings.HasPrefix(l, "[") || strings.HasPrefix(l, "php_admin_") {
				continue
			}
			k, _, _ := strings.Cut(l, " = ")
			if !slices.Contains(known, k) {
				t.Errorf("pool option %q not checked against PHP %s", k, v)
			}
		}
	}
}

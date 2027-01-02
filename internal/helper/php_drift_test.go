// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// handPool writes a pool someone made by hand for a version, as on the storyloop server (servernest.io#337).
func handPool(t *testing.T, f *fakeSys, ver, file, sock string) {
	t.Helper()
	p := filepath.Join(f.root, "/etc/php", ver, "fpm/pool.d", file)
	if err := os.WriteFile(p, []byte("[shop-hand]\nuser = app-shop\nlisten = "+sock+"\npm = ondemand\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// pointSite edits ServerNest's site file by hand so PHP goes to another socket.
func pointSite(t *testing.T, f *fakeSys, sock string) {
	t.Helper()
	p := filepath.Join(nginxAvail, siteFile("shop"))
	site := strings.ReplaceAll(f.read(t, p), "unix:"+socketPath("shop", "8.4")+";", "unix:"+sock+";")
	if err := os.WriteFile(filepath.Join(f.root, p), []byte(site), 0o644); err != nil {
		t.Fatal(err)
	}
}

func editFile(t *testing.T, f *fakeSys, p string, edit func(string) string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, p), []byte(edit(f.read(t, p))), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPHPDriftDetection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, f *fakeSys)
		state   string
		version string
		reasons []string
	}{
		{name: "fresh app", setup: func(*testing.T, *fakeSys) {}, state: "same"},
		{name: "hand-made pool on another version, site pointed at it", setup: func(t *testing.T, f *fakeSys) {
			handPool(t, f, "8.2", "shop-php82.conf", "/run/php/shop.php8.2-fpm.sock")
			pointSite(t, f, "/run/php/shop.php8.2-fpm.sock")
		}, state: "changed", version: "8.2", reasons: []string{driftSiteSocket}},
		{name: "ServerNest pool removed and site pointed at a hand-made pool", setup: func(t *testing.T, f *fakeSys) {
			handPool(t, f, "8.2", "shop-php82.conf", "/run/php/shop-hand.sock")
			pointSite(t, f, "/run/php/shop-hand.sock")
			_ = os.Remove(filepath.Join(f.root, poolFile("8.4", "shop")))
		}, state: "changed", version: "8.2", reasons: []string{driftSiteSocket, driftPoolMissing}},
		{name: "site pointed at the distro pool, version from its pool file", setup: func(t *testing.T, f *fakeSys) {
			handPool(t, f, "8.2", "www.conf", "/run/php/php-fpm-default.sock")
			pointSite(t, f, "/run/php/php-fpm-default.sock")
		}, state: "changed", version: "8.2", reasons: []string{driftSiteSocket}},
		{name: "socket nobody serves, version from its name", setup: func(t *testing.T, f *fakeSys) {
			pointSite(t, f, "/run/php/php8.2-fpm.sock")
		}, state: "changed", version: "8.2", reasons: []string{driftSiteSocket}},
		{name: "socket of a version that isn't installed: unknown", setup: func(t *testing.T, f *fakeSys) {
			pointSite(t, f, "/run/php/php7.4-fpm.sock")
		}, state: "changed", version: "", reasons: []string{driftSiteSocket}},
		{name: "pool file edited", setup: func(t *testing.T, f *fakeSys) {
			editFile(t, f, poolFile("8.4", "shop"), func(s string) string {
				return strings.Replace(s, "pm.max_children = 5", "pm.max_children = 320", 1)
			})
		}, state: "changed", version: "8.4", reasons: []string{driftPoolEdited}},
		{name: "pool file got an extra setting", setup: func(t *testing.T, f *fakeSys) {
			editFile(t, f, poolFile("8.4", "shop"), func(s string) string { return s + "php_admin_value[memory_limit] = -1\n" })
		}, state: "changed", version: "8.4", reasons: []string{driftPoolEdited}},
		{name: "pool file listens elsewhere", setup: func(t *testing.T, f *fakeSys) {
			editFile(t, f, poolFile("8.4", "shop"), func(s string) string {
				return strings.Replace(s, socketPath("shop", "8.4"), "/run/php/other.sock", 1)
			})
		}, state: "changed", version: "8.4", reasons: []string{driftPoolEdited}},
		{name: "pool file missing", setup: func(t *testing.T, f *fakeSys) {
			_ = os.Remove(filepath.Join(f.root, poolFile("8.4", "shop")))
		}, state: "changed", version: "8.4", reasons: []string{driftPoolMissing}},
		// Not hand changes.
		{name: "comments and blank lines in the pool don't count", setup: func(t *testing.T, f *fakeSys) {
			editFile(t, f, poolFile("8.4", "shop"), func(s string) string { return s + "\n; a note\n# another\n" })
		}, state: "same"},
		{name: "a setting a newer agent would add doesn't count", setup: func(t *testing.T, f *fakeSys) {
			editFile(t, f, poolFile("8.4", "shop"), func(s string) string { return strings.Replace(s, "pm.max_requests = 500\n", "", 1) })
		}, state: "same"},
		{name: "a commented-out socket line doesn't count", setup: func(t *testing.T, f *fakeSys) {
			editFile(t, f, filepath.Join(nginxAvail, siteFile("shop")), func(s string) string {
				return s + "\n# fastcgi_pass unix:/run/php/php8.2-fpm.sock;\n"
			})
		}, state: "same"},
		{name: "a symlinked pool file is not followed and not called missing", setup: func(t *testing.T, f *fakeSys) {
			p := filepath.Join(f.root, poolFile("8.4", "shop"))
			_ = os.Rename(p, p+".real")
			_ = os.Symlink(p+".real", p)
		}, state: "same"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, env, _ := phpSys(t)
			createShop(t, env)
			tc.setup(t, f)
			rec, err := env.readApp("shop")
			if err != nil {
				t.Fatal(err)
			}
			d := env.phpDrift(stackNginx, rec)
			if d == nil || d.State != tc.state || d.Version != tc.version || !slices.Equal(d.Reasons, tc.reasons) {
				t.Fatalf("got %+v, want %s %q %v", d, tc.state, tc.version, tc.reasons)
			}
		})
	}
}

func TestPHPDriftSkipsOtherApps(t *testing.T) {
	_, env, _ := phpSys(t)
	for _, r := range []appRecord{{Name: "static", Runtime: "static"}, {Name: "bad", Runtime: "php", PHPVersion: "8.4; x"}} {
		if d := env.phpDrift(stackNginx, r); d != nil {
			t.Fatalf("%s: %+v", r.Name, d)
		}
	}
}

func TestPHPDriftApacheSockets(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	rec, _ := env.readApp("shop")
	p := filepath.Join(f.root, apacheAvail, siteFile("shop"))
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	vhost := `<VirtualHost *:8089>
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:` + socketPath("shop", "8.4") + `|fcgi://servernest-shop/"
    </FilesMatch>
</VirtualHost>
`
	_ = os.WriteFile(p, []byte(vhost), 0o644)
	if d := env.phpDrift(stackApache, rec); d.State != "same" {
		t.Fatalf("apache, untouched: %+v", d)
	}
	handPool(t, f, "8.2", "shop-php82.conf", "/run/php/shop.php8.2-fpm.sock")
	_ = os.WriteFile(p, []byte(strings.Replace(vhost, socketPath("shop", "8.4"), "/run/php/shop.php8.2-fpm.sock", 1)), 0o644)
	if d := env.phpDrift(stackApache, rec); d.State != "changed" || d.Version != "8.2" {
		t.Fatalf("apache, pointed elsewhere: %+v", d)
	}
	// Nginx in front of Apache: both files are read; Nginx alone doesn't read Apache's.
	if d := env.phpDrift(stackCombined, rec); d.State != "changed" {
		t.Fatalf("combined: %+v", d)
	}
	if d := env.phpDrift(stackNginx, rec); d.State != "same" {
		t.Fatalf("nginx only: %+v", d)
	}
}

// A finding is reported only when seen twice in a row, so ServerNest's own switch never shows;
// "no change" is reported at once.
func TestStatsReportPHPDriftAfterTwoSamples(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	s := &Stats{Env: env, Out: filepath.Join(f.root, "stats.json"), Now: func() time.Time { return now }}
	sample := func() *PHPDrift {
		t.Helper()
		now = now.Add(time.Minute)
		return s.Sample(context.Background())[0].PHPDrift
	}
	if d := sample(); d == nil || d.State != "same" {
		t.Fatalf("clean: %+v", d)
	}
	pointSite(t, f, "/run/php/php8.2-fpm.sock")
	if d := sample(); d == nil || d.State != "same" {
		t.Fatalf("first sighting must not be reported yet: %+v", d)
	}
	if d := sample(); d == nil || d.State != "changed" || d.Version != "8.2" {
		t.Fatalf("second sighting: %+v", d)
	}
	// Another hand change: the last reported finding stays until the new one is confirmed.
	pointSite(t, f, "/run/php/php8.2-fpm.sock") // no-op: same socket
	editFile(t, f, filepath.Join(nginxAvail, siteFile("shop")), func(s string) string {
		return strings.ReplaceAll(s, "/run/php/php8.2-fpm.sock", "/run/php/php7.4-fpm.sock")
	})
	if d := sample(); d == nil || d.Version != "8.2" {
		t.Fatalf("unconfirmed new finding: %+v", d)
	}
	if d := sample(); d == nil || d.Version != "" {
		t.Fatalf("confirmed new finding: %+v", d)
	}
	// Put back: reported at once.
	editFile(t, f, filepath.Join(nginxAvail, siteFile("shop")), func(s string) string {
		return strings.ReplaceAll(s, "/run/php/php7.4-fpm.sock", socketPath("shop", "8.4"))
	})
	if d := sample(); d == nil || d.State != "same" {
		t.Fatalf("put back: %+v", d)
	}
	// After a restart nothing is sent until a finding is confirmed, so the API keeps what it has.
	pointSite(t, f, "/run/php/php8.2-fpm.sock")
	s2 := &Stats{Env: env, Out: s.Out, Now: s.Now}
	if d := s2.Sample(context.Background())[0].PHPDrift; d != nil {
		t.Fatalf("after restart: %+v", d)
	}
}

// ServerNest's own switch is never a hand change, before or after.
func TestPHPDriftNoneAfterServerNestSwitch(t *testing.T) {
	_, env, _ := phpSys(t)
	createShop(t, env)
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
	rec, _ := env.readApp("shop")
	if d := env.phpDrift(stackNginx, rec); d.State != "same" {
		t.Fatalf("after switch: %+v", d)
	}
	if _, err := PHPActions(env)["app.php.settings"](context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err != nil {
		t.Fatal(err)
	}
	rec, _ = env.readApp("shop")
	if d := env.phpDrift(stackNginx, rec); d.State != "same" {
		t.Fatalf("after settings: %+v", d)
	}
}

// "Use PHP x again" is a settings save with the current settings: it writes ServerNest's pool and
// site config back, also when the pool file was removed by hand.
func TestPHPSettingsPutBackAHandChange(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	handPool(t, f, "8.2", "shop-php82.conf", "/run/php/shop.php8.2-fpm.sock")
	pointSite(t, f, "/run/php/shop.php8.2-fpm.sock")
	_ = os.Remove(filepath.Join(f.root, poolFile("8.4", "shop")))
	if _, err := PHPActions(env)["app.php.settings"](context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err != nil {
		t.Fatal(err)
	}
	rec, _ := env.readApp("shop")
	if d := env.phpDrift(stackNginx, rec); d.State != "same" {
		t.Fatalf("after putting back: %+v", d)
	}
	// The hand-made pool is never ServerNest's to delete.
	if !f.exists("/etc/php/8.2/fpm/pool.d/shop-php82.conf") {
		t.Fatal("hand-made pool was removed")
	}
}

// When PHP-FPM rejects the rewritten pool, a pool that was missing stays missing (nothing half-done).
func TestPHPSettingsMissingPoolRollBack(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	_ = os.Remove(filepath.Join(f.root, poolFile("8.4", "shop")))
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == phpFpmBin("8.4") {
			return "ERROR: bad pool", os.ErrInvalid
		}
		return inner(ctx, name, args...)
	}
	if _, err := PHPActions(env)["app.php.settings"](context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err == nil {
		t.Fatal("rejected pool accepted")
	}
	if f.exists(poolFile("8.4", "shop")) {
		t.Fatal("a rejected pool was left behind")
	}
}

func FuzzPoolValues(f *testing.F) {
	f.Add([]byte(poolConfig(appRecord{Name: "shop", SystemUser: "app-shop", Runtime: "php", PHPVersion: "8.4"})))
	f.Add([]byte("[www]\nlisten=/run/php/x.sock\n;x\n=\n[\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m := poolValues(b)
		if poolEdited(b, string(b)) {
			t.Fatalf("a pool differs from itself: %v", m)
		}
	})
}

func FuzzSiteSocketLine(f *testing.F) {
	f.Add("        fastcgi_pass unix:/run/php/servernest-shop-84.sock;")
	f.Add(`SetHandler "proxy:unix:/run/php/a.sock|fcgi://x/"`)
	f.Fuzz(func(t *testing.T, l string) {
		for _, m := range [][]string{nginxSockRe.FindStringSubmatch(l), apacheSockRe.FindStringSubmatch(l)} {
			if m != nil && (!strings.HasPrefix(m[1], "/") || strings.ContainsAny(m[1], " \t\n;|\"")) {
				t.Fatalf("bad socket %q from %q", m[1], l)
			}
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

const goodSettings = `{"memory_limit_mb":512,"upload_max_mb":100,"post_max_mb":120,"max_execution_time":120,"max_input_vars":3000,"display_errors":false,"timezone":"Europe/Tirane","opcache":true}`

func TestPHPSettingsApplied(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	// Defaults are written for new apps.
	pool := f.read(t, poolFile("8.4", "shop"))
	for _, want := range []string{"php_admin_value[memory_limit] = 256M", "php_admin_flag[display_errors] = off", "php_admin_value[date.timezone] = UTC"} {
		if !strings.Contains(pool, want) {
			t.Fatalf("default pool misses %q", want)
		}
	}
	if _, err := PHPActions(env)["app.php.settings"](context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err != nil {
		t.Fatal(err)
	}
	pool = f.read(t, poolFile("8.4", "shop"))
	for _, want := range []string{"php_admin_value[memory_limit] = 512M", "php_admin_value[upload_max_filesize] = 100M", "php_admin_value[post_max_size] = 120M",
		"php_admin_value[max_execution_time] = 120", "php_admin_value[max_input_vars] = 3000", "php_admin_value[date.timezone] = Europe/Tirane",
		"php_admin_flag[opcache.enable] = on", "request_terminate_timeout = 150s", "user = app-shop", "open_basedir"} {
		if !strings.Contains(pool, want) {
			t.Fatalf("pool misses %q:\n%s", want, pool)
		}
	}
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	if !strings.Contains(site, "client_max_body_size 120m;") || !strings.Contains(site, "fastcgi_read_timeout 150s;") {
		t.Fatalf("site:\n%s", site)
	}
	rec, _ := env.readApp("shop")
	if rec.PHP == nil || rec.PHP.MemoryMB != 512 {
		t.Fatalf("record %+v", rec.PHP)
	}
	// Settings survive a PHP version switch.
	if _, err := PHPActions(env)["app.php.set"](context.Background(), phpOp("app.php.set", `{"name":"shop","version":"8.2"}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read(t, poolFile("8.2", "shop")), "php_admin_value[memory_limit] = 512M") {
		t.Fatal("settings lost on switch")
	}
}

func TestPHPSettingsRefusesBadValues(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	before := f.read(t, poolFile("8.4", "shop"))
	h := PHPActions(env)["app.php.settings"]
	bad := []string{
		strings.Replace(goodSettings, `"memory_limit_mb":512`, `"memory_limit_mb":99999`, 1),
		strings.Replace(goodSettings, `"post_max_mb":120`, `"post_max_mb":50`, 1),
		strings.Replace(goodSettings, `"Europe/Tirane"`, `"UTC\nphp_admin_value[open_basedir] = /"`, 1),
		strings.Replace(goodSettings, `"Europe/Tirane"`, `"../../etc/passwd"`, 1),
		strings.Replace(goodSettings, `"Europe/Tirane"`, `"Mars/Base"`, 1),
		strings.Replace(goodSettings, `"opcache":true`, `"opcache":true,"auto_prepend_file":"/tmp/x"`, 1),
		strings.Replace(goodSettings, `,"opcache":true`, ``, 1),
		strings.Replace(goodSettings, `"max_execution_time":120`, `"max_execution_time":"120; rm"`, 1),
	}
	for _, s := range bad {
		if _, err := h(context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+s+`}`)); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	if f.read(t, poolFile("8.4", "shop")) != before {
		t.Fatal("pool changed")
	}
}

func TestPHPSettingsRollBack(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	pool := f.read(t, poolFile("8.4", "shop"))
	site := f.read(t, filepath.Join(nginxAvail, siteFile("shop")))
	h := PHPActions(env)["app.php.settings"]
	f.fail = "php-fpm8.4 -t"
	if _, err := h(context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err == nil {
		t.Fatal("expected error")
	}
	f.fail = ""
	n := 0
	env.Probe = func(context.Context, string) (int, error) {
		n++
		if n == 1 {
			return 200, nil
		}
		return 500, nil
	}
	if _, err := h(context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err == nil || !strings.Contains(err.Error(), "old ones were put back") {
		t.Fatalf("err %v", err)
	}
	if f.read(t, poolFile("8.4", "shop")) != pool || f.read(t, filepath.Join(nginxAvail, siteFile("shop"))) != site {
		t.Fatal("not restored")
	}
	if rec, _ := env.readApp("shop"); rec.PHP != nil {
		t.Fatal("record changed")
	}
}

func TestPHPWorkers(t *testing.T) {
	s := DefaultPHPSettings()
	s.Workers = 12
	if !strings.Contains(poolConfig(appRecord{Name: "shop", SystemUser: "app-shop", PHPVersion: "8.4", PHP: &s}), "pm.max_children = 12\n") {
		t.Fatal("pool does not use the setting")
	}
	if !strings.Contains(poolConfig(appRecord{Name: "shop", SystemUser: "app-shop", PHPVersion: "8.4"}), "pm.max_children = 5\n") {
		t.Fatal("default changed")
	}
	s.Workers = 65
	if s.Validate() == nil {
		t.Fatal("65 workers accepted")
	}
}

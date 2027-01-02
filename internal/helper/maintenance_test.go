// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"strings"
	"testing"
)

func TestMaintenanceOnAndOff(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	h := MigrateActions(env)["app.maintenance.set"]
	before := f.read(t, poolFile("8.4", "shop"))
	if strings.Contains(before, "auto_prepend_file") {
		t.Fatal("a new app must not be in maintenance")
	}

	if _, err := h(context.Background(), phpOp("app.maintenance.set", `{"app":"shop","on":true}`)); err != nil {
		t.Fatal(err)
	}
	pool := f.read(t, poolFile("8.4", "shop"))
	for _, want := range []string{"php_admin_value[auto_prepend_file] = " + maintenanceFile, "/usr/share/php/:" + maintenanceFile + "\n"} {
		if !strings.Contains(pool, want) {
			t.Fatalf("pool misses %q:\n%s", want, pool)
		}
	}
	if page := f.read(t, maintenanceFile); !strings.Contains(page, "http_response_code(503)") || !strings.Contains(page, "exit;") {
		t.Fatalf("maintenance page:\n%s", page)
	}
	if rec, _ := env.readApp("shop"); !rec.Maintenance {
		t.Fatal("record not marked")
	}
	// Other pool changes keep it on (the flag lives in the record).
	if _, err := PHPActions(env)["app.php.settings"](context.Background(), phpOp("app.php.settings", `{"name":"shop","settings":`+goodSettings+`}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read(t, poolFile("8.4", "shop")), "auto_prepend_file") {
		t.Fatal("a settings change turned maintenance off")
	}

	if _, err := h(context.Background(), phpOp("app.maintenance.set", `{"app":"shop","on":false}`)); err != nil {
		t.Fatal(err)
	}
	if pool := f.read(t, poolFile("8.4", "shop")); strings.Contains(pool, "auto_prepend_file") || strings.Contains(pool, maintenanceFile) {
		t.Fatalf("still in maintenance:\n%s", pool)
	}
	if rec, _ := env.readApp("shop"); rec.Maintenance {
		t.Fatal("record still marked")
	}
}

func TestMaintenanceRollBackAndRefusals(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	h := MigrateActions(env)["app.maintenance.set"]
	pool := f.read(t, poolFile("8.4", "shop"))
	f.fail = "php-fpm8.4 -t"
	if _, err := h(context.Background(), phpOp("app.maintenance.set", `{"app":"shop","on":true}`)); err == nil {
		t.Fatal("expected an error when PHP-FPM rejects the pool")
	}
	f.fail = ""
	if f.read(t, poolFile("8.4", "shop")) != pool {
		t.Fatal("pool not restored")
	}
	if rec, _ := env.readApp("shop"); rec.Maintenance {
		t.Fatal("record changed after a failure")
	}
	for name, payload := range map[string]string{
		"unknown app": `{"app":"nosuch","on":true}`,
		"bad name":    `{"app":"../x","on":true}`,
		"extra field": `{"app":"shop","on":true,"file":"/etc/passwd"}`,
	} {
		if _, err := h(context.Background(), phpOp("app.maintenance.set", payload)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

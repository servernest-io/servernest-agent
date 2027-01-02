// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGracefulPHPReloadsWritesEachVersionOnce(t *testing.T) {
	f, env := newFakeSys(t, true, true) // PHP 8.2 and 8.4
	if err := GracefulPHPReloads(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"8.2", "8.4"} {
		got := f.read(t, "/etc/php/"+v+"/fpm/pool.d/"+fpmGlobalName)
		if !strings.Contains(got, "[global]\nprocess_control_timeout = 10s\n") || !strings.HasPrefix(got, "; Managed by ServerNest.") {
			t.Fatalf("PHP %s file: %q", v, got)
		}
		order := strings.Join(f.calls, "|")
		test, reload := strings.Index(order, "php-fpm"+v+" -t"), strings.Index(order, "systemctl try-reload-or-restart php"+v+"-fpm")
		if test < 0 || reload < test {
			t.Fatalf("PHP %s: config test must come before the reload: %s", v, order)
		}
	}
	// Nothing to do the second time: no test, no reload.
	f.calls = nil
	if err := GracefulPHPReloads(context.Background(), env); err != nil || len(f.calls) != 0 {
		t.Fatalf("second run: err=%v calls=%v", err, f.calls)
	}
	// The main php-fpm.conf is never written.
	if f.exists("/etc/php/8.4/fpm/php-fpm.conf") {
		t.Fatal("main config written")
	}
}

func TestGracefulPHPReloadsFixesAChangedFile(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	p := filepath.Join(f.root, "/etc/php/8.4/fpm/pool.d", fpmGlobalName)
	_ = os.WriteFile(p, []byte("[global]\nprocess_control_timeout = 0\n"), 0o644)
	if err := GracefulPHPReloads(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "/etc/php/8.4/fpm/pool.d/"+fpmGlobalName) != fpmGlobalConf {
		t.Fatal("file not corrected")
	}
}

func TestGracefulPHPReloadsPutsBackOnRejectedConfig(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	old := "[global]\n; the admin's own\n"
	_ = os.WriteFile(filepath.Join(f.root, "/etc/php/8.2/fpm/pool.d", fpmGlobalName), []byte(old), 0o644)
	f.fail = "php-fpm8.2 -t"
	err := GracefulPHPReloads(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "PHP 8.2") {
		t.Fatalf("want an error for PHP 8.2, got %v", err)
	}
	if f.read(t, "/etc/php/8.2/fpm/pool.d/"+fpmGlobalName) != old {
		t.Fatal("old file not put back")
	}
	if contains(f.calls, "systemctl try-reload-or-restart php8.2-fpm") {
		t.Fatal("reloaded a rejected config")
	}
	// The other version is still set up.
	if f.read(t, "/etc/php/8.4/fpm/pool.d/"+fpmGlobalName) != fpmGlobalConf {
		t.Fatal("PHP 8.4 skipped")
	}

	// A new file is removed again when the config test fails.
	f2, env2 := newFakeSys(t, true, true)
	f2.fail = "php-fpm8.4 -t"
	if err := GracefulPHPReloads(context.Background(), env2); err == nil {
		t.Fatal("want an error")
	}
	if f2.exists("/etc/php/8.4/fpm/pool.d/" + fpmGlobalName) {
		t.Fatal("rejected file left behind")
	}
}

func TestGracefulPHPReloadsNoPHP(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	if err := GracefulPHPReloads(context.Background(), env); err != nil || len(f.calls) != 0 {
		t.Fatalf("err=%v calls=%v", err, f.calls)
	}
}

func TestFPMGlobalFilePerSystem(t *testing.T) {
	if got := fpmGlobalFile("8.4"); got != "/etc/php/8.4/fpm/pool.d/"+fpmGlobalName {
		t.Fatalf("Debian: %s", got)
	}
	rhelLayout = true
	t.Cleanup(func() { rhelLayout, suseLayout, rhelPHP = false, false, "8.3" })
	if got := fpmGlobalFile("8.3"); got != "/etc/php-fpm.d/"+fpmGlobalName {
		t.Fatalf("Rocky: %s", got)
	}
	if got := fpmGlobalFile("8.5"); got != "/etc/opt/remi/php85/php-fpm.d/"+fpmGlobalName {
		t.Fatalf("Remi: %s", got)
	}
	suseLayout, rhelPHP = true, susePHP
	if got := fpmGlobalFile("8.4"); got != "/etc/php8/fpm/php-fpm.d/"+fpmGlobalName {
		t.Fatalf("openSUSE: %s", got)
	}
}

func TestCreateSetsGracefulReloadAndWaitsForSocket(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	if _, err := AppActions(env)["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.com","runtime":"php"}`)); err != nil {
		t.Fatal(err)
	}
	if f.read(t, "/etc/php/8.4/fpm/pool.d/"+fpmGlobalName) != fpmGlobalConf {
		t.Fatal("stack check did not set graceful reloads")
	}
	// The socket shows up: no waiting.
	sock := filepath.Join(f.root, socketPath("shop", "8.4"))
	_ = os.MkdirAll(filepath.Dir(sock), 0o755)
	_ = os.WriteFile(sock, nil, 0o600)
	if !env.waitPoolSocket(context.Background(), "shop", "8.4") {
		t.Fatal("socket not found")
	}
	if env.waitPoolSocket(context.Background(), "other", "8.4") {
		t.Fatal("missing socket reported as there")
	}
}

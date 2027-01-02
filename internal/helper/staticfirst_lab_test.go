// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labdistro

package helper

// Lab-only proof for servernest.io#282: on a fresh Red Hat-family system a static site is
// the first app and is served, then a PHP app installs PHP-FPM and runs PHP. It changes
// the system, so it only builds with -tags labdistro and only runs with SN_LAB_STATIC_FIRST=1,
// in a throwaway systemd container on the test server, never on a customer server:
//
//	CGO_ENABLED=0 go test -c -tags labdistro -o distrotry ./internal/helper
//	SN_LAB_STATIC_FIRST=1 ./distrotry -test.run TestLabStaticFirstApp -test.v

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLabStaticFirstApp(t *testing.T) {
	if os.Getenv("SN_LAB_STATIC_FIRST") != "1" {
		t.Skip("lab only")
	}
	if HasZypper("/") {
		UseSUSELayout()
	} else if !HasAPT("/") {
		UseRHELLayout()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, RunEnv: SystemExecEnv, RunLarge: SystemExecLarge,
		StateDir: t.TempDir(), Lookup: LookupUser}
	t.Logf("layout: rhel=%v EL major=%s native PHP=%q, PHP-FPM before: %v", rhelLayout, rhelMajor, rhelPHP, env.installedPHP())
	if len(env.installedPHP()) > 0 {
		t.Fatal("PHP-FPM is already installed: use a fresh system")
	}
	// No kept-alive connections: an old Nginx worker would keep answering them after a reload.
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	// expect waits until host answers 200 with want in the page: until the reload takes
	// effect, the system's own default site answers with its test page.
	expect := func(host, want string) {
		t.Helper()
		var body string
		for i := 0; i < 30; i++ { // a reload returns before the new workers answer
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/", nil)
			req.Host = host
			resp, err := client.Do(req)
			if err == nil {
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
				_ = resp.Body.Close()
				body = string(b)
				if resp.StatusCode == http.StatusOK && strings.Contains(body, want) {
					return
				}
				body = resp.Status + ": " + body
			} else {
				body = err.Error()
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("%s does not answer with %q: %s", host, want, labClip(body))
	}
	create := func(name, domain, runtime string) map[string]any {
		t.Helper()
		out, err := AppActions(env)["app.create"](ctx, phpOp("app.create", `{"name":"`+name+`","domain":"`+domain+`","runtime":"`+runtime+`"}`))
		if err != nil {
			t.Fatalf("app.create %s (%s): %v", name, runtime, err)
		}
		return out.(map[string]any)
	}

	create("docs", "docs.lab.test", "static")
	expect("docs.lab.test", "docs.lab.test is ready")
	t.Logf("ok   static first app is served, PHP-FPM installed: %v", env.installedPHP())

	out := create("shop", "shop.lab.test", "php")
	v, _ := out["php_version"].(string)
	index := filepath.Join(appsDir, "shop", "public", "index.php")
	if err := os.WriteFile(index, []byte("<?php echo 'php-ok-' . PHP_VERSION;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	expect("shop.lab.test", "php-ok-"+v)
	if st, _ := env.Run(ctx, "systemctl", "is-active", phpFpmService(v)); strings.TrimSpace(st) != "active" {
		t.Fatalf("%s is %q", phpFpmService(v), strings.TrimSpace(st))
	}
	expect("docs.lab.test", "docs.lab.test is ready")
	t.Logf("ok   PHP app runs PHP %s through %s; the static app still answers", v, phpFpmService(v))
}

func labClip(s string) string {
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

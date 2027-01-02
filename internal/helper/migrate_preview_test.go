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

func TestPreviewHostAndProxyChecks(t *testing.T) {
	for _, tc := range []struct {
		host string
		ok   bool
	}{
		{"k3f9x2ab01.preview.servernest.io", true},
		{"k3f9x2ab01.preview.staging.servernest.io", true},
		{"k3f9x2ab0.preview.servernest.io", false},   // nine characters
		{"K3F9X2AB01.preview.servernest.io", false},  // upper case
		{"k3f9x2ab01.preview.servernest.io.", false}, // trailing dot
		{"k3f9x2ab01.servernest.io", false},
		{"k3f9x2ab01.preview.servernest.io'; die();", false},
		{"k3f9x2ab01.preview.servernest.io\n", false},
		{"", false},
	} {
		if got := previewHostRe.MatchString(tc.host); got != tc.ok {
			t.Errorf("host %q: %v, want %v", tc.host, got, tc.ok)
		}
	}
	for _, tc := range []struct {
		name string
		ips  []string
		ok   bool
	}{
		{"one v4", []string{"203.0.113.10"}, true},
		{"v4 and v6", []string{"203.0.113.10", "2606:4700:4700::1111"}, true},
		{"mapped v4", []string{"::ffff:203.0.113.10"}, true},
		{"none", nil, false},
		{"five", []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5"}, false},
		{"loopback", []string{"127.0.0.1"}, false},
		{"private", []string{"10.0.0.5"}, false},
		{"cgnat", []string{"100.64.1.1"}, false},
		{"link-local", []string{"169.254.169.254"}, false},
		{"v6 private", []string{"fd00::1"}, false},
		{"zone", []string{"fe80::1%eth0"}, false},
		{"text", []string{"203.0.113.10'"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := previewProxyIPs(tc.ips)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
			if tc.ok && tc.name == "mapped v4" && out[0] != "203.0.113.10" {
				t.Fatalf("mapped address not unmapped: %v", out)
			}
		})
	}
}

func TestPreviewPluginText(t *testing.T) {
	php := previewPluginPHP("k3f9x2ab01.preview.servernest.io", []string{"203.0.113.10", "2606:4700:4700::1111"})
	for _, want := range []string{
		"in_array( $_SERVER['REMOTE_ADDR'] ?? '', array( '203.0.113.10', '2606:4700:4700::1111' ), true )",
		"$_SERVER['HTTP_HOST']   = 'k3f9x2ab01.preview.servernest.io';",
		"return 'https://k3f9x2ab01.preview.servernest.io';",
		"define( 'DONOTCACHEPAGE', true );",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("plugin misses %q:\n%s", want, php)
		}
	}
	if !strings.HasPrefix(php, "<?php\n") {
		t.Error("the plugin must start with <?php")
	}
}

func TestMigratePreviewSet(t *testing.T) {
	rf, _, home := safeSetup(t)
	env := rf.env
	run := func(payload map[string]any) (map[string]any, error) {
		out, err := MigrateActions(env)["migrate.preview.set"](context.Background(), stageOp(payload))
		if err != nil {
			return nil, err
		}
		return out.(map[string]any), nil
	}
	on := map[string]any{"app": "myapp", "host": "k3f9x2ab01.preview.servernest.io", "proxy_ips": []string{"203.0.113.10"}, "on": true}
	plugin := filepath.Join(appsDir, "myapp", previewPluginRel())

	// Not WordPress: nothing is written.
	out, err := run(on)
	if err != nil || out["wordpress"] != false || out["plugin"] != false {
		t.Fatalf("non-WordPress: %v %v", out, err)
	}
	if callsWith(rf.f.calls, "/usr/bin/dd of="+plugin) != "" {
		t.Fatal("a plugin was written into an app without WordPress")
	}

	if err := os.WriteFile(filepath.Join(home, "wp-config.php"), []byte(testWPConfig), 0o640); err != nil {
		t.Fatal(err)
	}
	if out, err = run(on); err != nil || out["plugin"] != true {
		t.Fatalf("on: %v %v", out, err)
	}
	if callsWith(rf.f.calls, "systemd-run", "User=app-myapp", "/usr/bin/dd of="+plugin) == "" {
		t.Fatalf("the plugin must be written by the app's own user: %v", rf.f.calls)
	}
	off := map[string]any{"app": "myapp", "host": "", "proxy_ips": []string{}, "on": false}
	if out, err = run(off); err != nil || out["plugin"] != false {
		t.Fatalf("off: %v %v", out, err)
	}
	if callsWith(rf.f.calls, "systemd-run", "User=app-myapp", "/usr/bin/rm -f -- "+plugin) == "" {
		t.Fatalf("the plugin must be removed by the app's own user: %v", rf.f.calls)
	}

	// Refusals: each would put something unchecked into a PHP file, or touch another app.
	for name, bad := range map[string]map[string]any{
		"bad host":      {"app": "myapp", "host": "x.preview.servernest.io", "proxy_ips": []string{"203.0.113.10"}, "on": true},
		"quote in host": {"app": "myapp", "host": "k3f9x2ab01.preview.servernest.io'", "proxy_ips": []string{"203.0.113.10"}, "on": true},
		"private proxy": {"app": "myapp", "host": "k3f9x2ab01.preview.servernest.io", "proxy_ips": []string{"192.168.1.1"}, "on": true},
		"no proxy":      {"app": "myapp", "host": "k3f9x2ab01.preview.servernest.io", "proxy_ips": []string{}, "on": true},
		"bad app":       {"app": "../etc", "host": "k3f9x2ab01.preview.servernest.io", "proxy_ips": []string{"203.0.113.10"}, "on": true},
		"unknown app":   {"app": "nosuchapp", "host": "k3f9x2ab01.preview.servernest.io", "proxy_ips": []string{"203.0.113.10"}, "on": true},
		"extra field":   {"app": "myapp", "host": "k3f9x2ab01.preview.servernest.io", "proxy_ips": []string{"203.0.113.10"}, "on": true, "path": "/etc"},
	} {
		if _, err := run(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzPreviewProxyIPs(f *testing.F) {
	f.Add("203.0.113.10", "2606:4700:4700::1111")
	f.Add("127.0.0.1", "::ffff:10.0.0.1")
	f.Fuzz(func(t *testing.T, a, b string) {
		out, err := previewProxyIPs([]string{a, b})
		if err != nil {
			return
		}
		for _, s := range out {
			if strings.ContainsAny(s, "'\\\n ") {
				t.Fatalf("unsafe address accepted: %q", s)
			}
		}
	})
}

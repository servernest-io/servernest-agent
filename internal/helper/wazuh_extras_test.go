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

func TestWazuhExtraPaths(t *testing.T) {
	for _, tc := range []struct {
		path      string
		log, want bool
	}{
		{"/srv/myapp", false, true},
		{"/var/log/myapp/app.log", true, true},
		{"/var/log/myapp/*.log", true, true},
		{"/var/log/*/app.log", true, false}, // "*" only in the last part
		{"/srv/*", false, false},
		{"/", false, false},
		{"relative/path", false, false},
		{"/srv/../etc", false, false},
		{"/srv/./x", false, false},
		{"/0..0", false, false}, // fuzz find: ".." inside a name is refused too
		{"/var/log/app..log", true, false},
		{"/srv//x", false, false},
		{"/srv/x</directories><command>", false, false},
		{"/srv/a&b", false, false},
		{"/srv/a b", false, false},
		{"/srv/a\nb", false, false},
		{"/proc/1", false, false},
		{"/sys", false, false},
		{"/var/ossec/etc", false, false},
		{"/var/ossecx", false, true},
		{"/" + strings.Repeat("a", 201), false, false},
	} {
		if got := wazuhExtraPathOK(tc.path, tc.log); got != tc.want {
			t.Errorf("%q (log %v) = %v, want %v", tc.path, tc.log, got, tc.want)
		}
	}
}

// Log paths are an allowlist (servernest.io#518): only /var/log/ and app .log files under
// /srv/apps/<app>/. Each secret below passed the old text blocklist.
func TestWazuhExtraLogPathAllowlist(t *testing.T) {
	refused := []string{
		"/etc/postfix/servernest-relay-auth",
		"/etc/servernest-migrate/keys/x",
		"/etc/servernest-sftp/keys/x",
		"/etc/letsencrypt/live/a/privkey.pem",
		"/etc/letsencrypt/live/*/privkey.pem",
		"/etc/ssl/private/k.pem",
		"/etc/mysql/debian.cnf",
		"/srv/apps/a/.env",
		"/srv/apps/a/shared/.env",
		"/srv/apps/a/.env.log",
		"/srv/apps/a/.ssh/x.log",
		"/srv/apps/a/storage/logs/laravel.log.1", // must end in .log
		"/srv/apps/a/*",
		"/srv/apps/x.log", // no app folder
		"/srv/other/a/x.log",
		"/var/log", // a folder, not a log under it
		"/var/log/.env",
		"/var/logs/x.log",
		"/var/lib/servernest/x.log",
		"/root/x.log",
		"/home/bob/.ssh/x.log",
		"/opt/myapp/app.log",
		"/var/log/../../etc/shadow",
		"/var/log/*/a.log",
	}
	for _, p := range refused {
		if wazuhExtraPathOK(p, true) {
			t.Errorf("log path %q must be refused", p)
		}
	}
	for _, p := range []string{
		"/var/log/nginx/access.log",
		"/var/log/myapp/*.log",
		"/var/log/syslog",
		"/srv/apps/a/storage/logs/laravel.log",
		"/srv/apps/a/storage/logs/*.log",
		"/srv/apps/a/app.log",
	} {
		if !wazuhExtraPathOK(p, true) {
			t.Errorf("log path %q must be allowed", p)
		}
	}
	// The check behind the op refuses them too, with a plain reason.
	err := wazuhGroupExtras{Logs: []wazuhLogExtra{{Path: "/etc/ssl/private/k.pem", Format: "syslog"}}}.check()
	if err == nil || !strings.Contains(err.Error(), "/var/log/") {
		t.Fatalf("check() = %v, want a refusal naming /var/log/", err)
	}
}

func extrasOp(t *testing.T, v any) *ops.Operation {
	t.Helper()
	b, _ := json.Marshal(v)
	return &ops.Operation{Payload: b}
}

func TestWazuhGroupExtrasAreAddedAfterTheGroupsOwnSettings(t *testing.T) {
	e := connectServer(t, &fakeConnectAPI{})
	e.Lookup = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	if err := e.wazuhGroupsSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.path(filepath.Join(wazuhSharedDir, "linux-server", "agent.conf")))
	_, err := e.wazuhGroupExtrasSet(context.Background(), extrasOp(t, map[string]any{"group": "linux-web",
		"logs": []map[string]string{{"path": "/var/log/myapp/*.log", "format": "json"}}, "watch": []string{"/srv/myapp"}, "ignore": []string{"/srv/myapp/cache"}}))
	if err != nil {
		t.Fatal(err)
	}
	web, _ := os.ReadFile(e.path(filepath.Join(wazuhSharedDir, "linux-web", "agent.conf")))
	var base string
	for _, g := range wazuhGroups {
		if g.Name == "linux-web" {
			base = g.Conf
		}
	}
	got := string(web)
	if !strings.HasPrefix(got, base) {
		t.Fatal("the group's own settings changed")
	}
	for _, want := range []string{`<directories realtime="yes" report_changes="no">/srv/myapp</directories>`, "<ignore>/srv/myapp/cache</ignore>",
		"<log_format>json</log_format>\n    <location>/var/log/myapp/*.log</location>"} {
		if !strings.Contains(got[len(base):], want) {
			t.Errorf("missing %q in:\n%s", want, got[len(base):])
		}
	}
	if after, _ := os.ReadFile(e.path(filepath.Join(wazuhSharedDir, "linux-server", "agent.conf"))); string(after) != string(before) {
		t.Fatal("another group changed")
	}
	if fi, _ := os.Stat(e.path(wazuhExtrasConf)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("the additions are not stored root-only")
	}
	if st := e.wazuhExtrasLoad()["linux-web"]; len(st.Watch) != 1 || len(st.Logs) != 1 {
		t.Fatalf("status = %v", st)
	}
	// Emptying them gives back the group's own settings exactly.
	if _, err := e.wazuhGroupExtrasSet(context.Background(), extrasOp(t, map[string]any{"group": "linux-web"})); err != nil {
		t.Fatal(err)
	}
	if web, _ := os.ReadFile(e.path(filepath.Join(wazuhSharedDir, "linux-web", "agent.conf"))); string(web) != base {
		t.Fatalf("not back to the group's own settings:\n%s", web)
	}
}

func TestWazuhGroupExtrasRefusedByWazuhAreUndone(t *testing.T) {
	e := connectServer(t, &fakeConnectAPI{})
	e.Lookup = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	if err := e.wazuhGroupsSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := e.path(filepath.Join(wazuhSharedDir, "linux-db", "agent.conf"))
	before, _ := os.ReadFile(f)
	run := e.Run
	e.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == wazuhVerifyAgentConf {
			return "ERROR: bad", os.ErrInvalid
		}
		return run(ctx, name, args...)
	}
	if _, err := e.wazuhGroupExtrasSet(context.Background(), extrasOp(t, map[string]any{"group": "linux-db", "watch": []string{"/srv/db"}})); err == nil {
		t.Fatal("a refused file was reported as done")
	}
	if after, _ := os.ReadFile(f); string(after) != string(before) {
		t.Fatal("the old settings were not put back")
	}
	if _, ok := e.wazuhExtrasLoad()["linux-db"]; ok {
		t.Fatal("the refused additions were kept")
	}
}

func TestWazuhGroupExtrasRefusals(t *testing.T) {
	e := connectServer(t, &fakeConnectAPI{})
	many := make([]string, wazuhExtrasMax+1)
	for i := range many {
		many[i] = "/srv/a" + strings.Repeat("x", i)
	}
	for name, p := range map[string]any{
		"windows group":  map[string]any{"group": "windows-server", "watch": []string{"/srv/a"}},
		"unknown group":  map[string]any{"group": "linux-x", "watch": []string{"/srv/a"}},
		"unknown field":  map[string]any{"group": "linux-web", "command": "id"},
		"xml in a path":  map[string]any{"group": "linux-web", "watch": []string{"/srv/a<b>"}},
		"bad format":     map[string]any{"group": "linux-web", "logs": []map[string]string{{"path": "/var/log/a.log", "format": "command"}}},
		"too many":       map[string]any{"group": "linux-web", "watch": many},
		"log field":      map[string]any{"group": "linux-web", "logs": []map[string]string{{"path": "/var/log/a.log", "format": "json", "frequency": "1"}}},
		"root as folder": map[string]any{"group": "linux-web", "ignore": []string{"/"}},
	} {
		if _, err := e.wazuhGroupExtrasSet(context.Background(), extrasOp(t, p)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A hand-edited file with a bad value is ignored, not written into Wazuh.
	mustWrite(t, e.path(wazuhExtrasConf), `{"linux-web":{"logs":[],"watch":["/srv/a</directories>"],"ignore":[]}}`)
	if len(e.wazuhExtrasLoad()) != 0 {
		t.Fatal("a bad saved value was used")
	}
}

func FuzzWazuhExtraPath(f *testing.F) {
	for _, s := range []string{"/srv/a", "/var/log/*.log", "/a/../b", "/a<b", "/a\"b", "/srv/apps/a/.env", "/srv/apps/a/logs/x.log"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, log := range []bool{false, true} {
			if wazuhExtraPathOK(s, log) && (strings.ContainsAny(s, "<>&\"' \t\r\n") || strings.Contains(s, "..") || !strings.HasPrefix(s, "/")) {
				t.Fatalf("unsafe path accepted: %q", s)
			}
		}
		// A log path is only ever under /var/log/ or an app's .log under /srv/apps/ (servernest.io#518).
		if wazuhExtraPathOK(s, true) && !strings.HasPrefix(s, "/var/log/") && !(strings.HasPrefix(s, "/srv/apps/") && strings.HasSuffix(s, ".log")) {
			t.Fatalf("log path outside the allowlist accepted: %q", s)
		}
		if wazuhExtraPathOK(s, true) && strings.Contains(s, "/.") {
			t.Fatalf("hidden file or folder accepted as a log: %q", s)
		}
	})
}

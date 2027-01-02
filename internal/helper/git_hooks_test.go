// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAfterCommandsRunAfterGoingLive(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	m := g.deploy(t, `{"name":"shop","commands":"echo building","shared":[],"web_dir":"public","after_commands":"readlink ../../../current > after.txt\necho API_TOKEN=s3cr3t"}`)
	if m["state"] != "deployed" || m["after_failed"] != nil {
		t.Fatalf("%v", m)
	}
	rel := m["release"].(string)
	// Ran in the new release, after it went live.
	if b, err := os.ReadFile(g.home("releases/" + rel + "/code/after.txt")); err != nil || strings.TrimSpace(string(b)) != "releases/"+rel {
		t.Fatalf("after.txt: %q %v", b, err)
	}
	calls := strings.Join(g.f.calls, "\n")
	if !strings.Contains(calls, "SERVERNEST_STEP=after") || !strings.Contains(calls, "--kill-after=30 180 ") || strings.Contains(calls, "readlink") {
		t.Fatalf("after hook not sandboxed as expected: %s", calls)
	}
	for _, c := range g.f.calls {
		if strings.HasPrefix(c, "systemd-run") && !strings.Contains(c, "User=app-shop") {
			t.Fatalf("a hook ran as another user: %s", c)
		}
	}
	// Failing after-deploy commands leave the new release live and say so, with a scrubbed log.
	g.commit(t, map[string]string{"public/index.html": "v2"})
	m = g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","after_commands":"echo PASSWORD=hunter2\nfalse\necho unreachable"}`)
	if m["state"] != "deployed" || m["after_failed"] != true || !strings.Contains(m["warning"].(string), "after-deploy commands failed") {
		t.Fatalf("%v", m)
	}
	if g.readSite(t, "index.html") != "v2" {
		t.Fatal("new release should stay live")
	}
	log := strings.Join(toStrings(m["log"]), "\n")
	if strings.Contains(log, "hunter2") || strings.Contains(log, "unreachable") {
		t.Fatalf("log: %s", log)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestHookLimits(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	many := strings.Repeat("true\\n", gitMaxCmdLines)
	for _, payload := range []string{
		`{"name":"shop","commands":"` + many + `","shared":[],"web_dir":"public"}`,
		`{"name":"shop","commands":"","after_commands":"` + many + `","shared":[],"web_dir":"public"}`,
		`{"name":"shop","commands":"","after_commands":"a\u0000b","shared":[],"web_dir":"public"}`,
		`{"name":"shop","commands":"","health_path":"up","shared":[],"web_dir":"public"}`,
		`{"name":"shop","commands":"","health_path":"//evil.example/x","shared":[],"web_dir":"public"}`,
		`{"name":"shop","commands":"","shared":[],"web_dir":"public","sudo":true}`,
	} {
		if _, err := g.op(t, "app.git.deploy", payload); err == nil {
			t.Errorf("accepted: %.80s", payload)
		}
	}
}

func TestValidHealthPath(t *testing.T) {
	for _, ok := range []string{"", "/", "/up", "/health/check", "/api/ping?full=1", "/status.json"} {
		if err := validHealthPath(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"up", "//evil.com", "/a b", "/x\r\nHost: evil", "/../etc", "/a/..", "http://x/", "/a#frag", "/" + strings.Repeat("a", 300)} {
		if validHealthPath(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHealthCheckKeepsOldRelease(t *testing.T) {
	pause := checkPause
	checkPause = 0
	t.Cleanup(func() { checkPause = pause })
	g := gitSysFor(t)
	var asked []string
	g.env.Health = func(_ context.Context, domain, p string) (int, error) {
		asked = append(asked, domain+p)
		if b, _ := os.ReadFile(g.home("public/index.html")); string(b) == "v2" {
			return 503, nil
		}
		return 200, nil
	}
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	first := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","health_path":"/up"}`)
	if first["state"] != "deployed" || len(asked) != 1 || !strings.HasSuffix(asked[0], "/up") {
		t.Fatalf("%v %v", first, asked)
	}
	g.commit(t, map[string]string{"public/index.html": "v2"})
	m := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","health_path":"/up","after_commands":"touch ran"}`)
	if m["state"] != "failed" || m["step"] != "health" || !strings.Contains(m["message"].(string), "answered 503") {
		t.Fatalf("%v", m)
	}
	if g.readSite(t, "index.html") != "v1" {
		t.Fatal("old release must stay live")
	}
	if l, _ := os.Readlink(g.home("current")); l != "releases/"+first["release"].(string) {
		t.Fatalf("current: %q", l)
	}
	if rs, _ := filepath.Glob(g.home("releases/*")); len(rs) != 1 {
		t.Fatalf("the failed release should be removed: %v", rs)
	}
	if strings.Contains(strings.Join(g.f.calls, "\n"), "SERVERNEST_STEP=after") {
		t.Fatal("after-deploy commands must not run when the health check fails")
	}
	rec, _ := g.env.readApp("shop")
	if rec.Git.Current != first["release"] {
		t.Fatalf("record: %v", rec.Git.Current)
	}
}

func TestHealthCheckOnFirstDeployPutsFolderBack(t *testing.T) {
	pause := checkPause
	checkPause = 0
	t.Cleanup(func() { checkPause = pause })
	g := gitSysFor(t)
	g.env.Health = func(context.Context, string, string) (int, error) { return 0, errors.New("refused") }
	before, err := os.ReadFile(g.home("public/index.html"))
	if err != nil {
		t.Fatal(err)
	}
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	m := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","health_path":"/up"}`)
	if m["state"] != "failed" || m["step"] != "health" || !strings.Contains(m["message"].(string), "got no answer") {
		t.Fatalf("%v", m)
	}
	if fi, err := os.Lstat(g.home("public")); err != nil || !fi.IsDir() {
		t.Fatal("public folder not put back")
	}
	if after, _ := os.ReadFile(g.home("public/index.html")); string(after) != string(before) {
		t.Fatal("the old site's files changed")
	}
	if _, err := os.Lstat(g.home("current")); err == nil {
		t.Fatal("current link left behind")
	}
	// The next deploy works normally.
	g.env.Health = func(context.Context, string, string) (int, error) { return 204, nil }
	if m := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","health_path":"/up"}`); m["state"] != "deployed" {
		t.Fatalf("%v", m)
	}
}

func testHostKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

func TestSelfManagedGitLabConnect(t *testing.T) {
	g := gitSysFor(t)
	key := testHostKeyLine(t)
	addrs := map[string][]string{"gitlab.example.com": {"203.0.113.10"}, "gitlab.inside.example": {"10.0.0.5"}, "meta.example.com": {"169.254.169.254"}, "mixed.example.com": {"203.0.113.11", "127.0.0.1"}}
	g.env.Resolve = func(_ context.Context, h string) ([]string, error) {
		if a, ok := addrs[h]; ok {
			return a, nil
		}
		return nil, errors.New("nx")
	}
	var scanned []string
	inner := g.env.Run
	g.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "ssh-keyscan" {
			scanned = append(scanned, args[len(args)-1])
			return "# 203.0.113.10:22 SSH-2.0\n203.0.113.10 " + key + "\n203.0.113.10 ssh-dss AAAAjunk\ngarbage line here\n", nil
		}
		return inner(ctx, name, args...)
	}
	for _, h := range []string{"gitlab.inside.example", "meta.example.com", "mixed.example.com", "missing.example.com"} {
		if _, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@`+h+`:team/shop.git","branch":"main","host":"`+h+`"}`); err == nil {
			t.Errorf("%s accepted", h)
		}
	}
	for _, p := range []string{
		`{"name":"shop","repo":"git@gitlab.example.com:team/shop.git","branch":"main","host":"10.0.0.5"}`,
		`{"name":"shop","repo":"git@github.com:team/shop.git","branch":"main","host":"gitlab.example.com"}`,
		`{"name":"shop","repo":"git@gitlab.example.com:team/shop.git","branch":"main","host":"github.com"}`,
	} {
		if _, err := g.op(t, "app.git.connect", p); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if len(scanned) != 0 {
		t.Fatalf("scanned a refused host: %v", scanned)
	}
	m, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@gitlab.example.com:team/web/shop.git","branch":"main","host":"gitlab.example.com"}`)
	if err != nil {
		t.Fatal(err)
	}
	fps := m["host_keys"].([]any)
	if len(fps) != 1 || !strings.HasPrefix(fps[0].(string), "ssh-ed25519 SHA256:") || len(scanned) != 1 || scanned[0] != "203.0.113.10" {
		t.Fatalf("%v %v", m, scanned)
	}
	hosts := g.env.gitAppHostsPath("shop")
	fi, err := os.Stat(hosts)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("hosts file: %v %v", fi, err)
	}
	b, _ := os.ReadFile(hosts)
	if !strings.Contains(string(b), "gitlab.example.com "+key) || strings.Contains(string(b), "ssh-dss") {
		t.Fatalf("hosts: %s", b)
	}
	rec, _ := g.env.readApp("shop")
	env, err := g.env.gitEnv(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	sshCmd := strings.Join(env, "\n")
	if !strings.Contains(sshCmd, "HostName='203.0.113.10'") || !strings.Contains(sshCmd, "HostKeyAlias='gitlab.example.com'") || !strings.Contains(sshCmd, hosts) || strings.Contains(sshCmd, g.env.gitHostsPath()) {
		t.Fatalf("ssh: %s", sshCmd)
	}
	// Connecting again keeps the stored keys: a changed key is never accepted silently.
	if _, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@gitlab.example.com:team/web/shop.git","branch":"dev","host":"gitlab.example.com"}`); err != nil || len(scanned) != 1 {
		t.Fatalf("rescanned: %v %v", scanned, err)
	}
	// The name now points somewhere private: no git command is started.
	addrs["gitlab.example.com"] = []string{"192.168.1.5"}
	rec, _ = g.env.readApp("shop")
	if _, err := g.env.gitEnv(context.Background(), rec); err == nil {
		t.Fatal("private address accepted later")
	}
	// Switching to gitlab.com drops the stored keys and uses the pinned ones.
	if _, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@gitlab.com:team/shop.git","branch":"main"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(hosts); err == nil {
		t.Fatal("old host keys kept")
	}
	rec, _ = g.env.readApp("shop")
	env, _ = g.env.gitEnv(context.Background(), rec)
	if !strings.Contains(strings.Join(env, " "), g.env.gitHostsPath()) || strings.Contains(strings.Join(env, " "), "HostName") {
		t.Fatalf("%v", env)
	}
}

func TestGitBlockedIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1", "224.0.0.1"} {
		if !gitBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"203.0.113.10", "140.82.112.3", "2a01:4f8::1"} {
		if gitBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s blocked", s)
		}
	}
	for _, h := range []string{"gitlab.example.com", "git.company.co.uk"} {
		if validGitHost(h) != nil {
			t.Errorf("%s refused", h)
		}
	}
	for _, h := range []string{"10.0.0.1", "localhost", "gitlab", "gitlab.com", "x.local", "a..b.com", "-a.com", "GITLAB.EXAMPLE.COM", "a.com:2222", "a.com/x", "metadata.google.internal"} {
		if validGitHost(h) == nil {
			t.Errorf("%s accepted", h)
		}
	}
}

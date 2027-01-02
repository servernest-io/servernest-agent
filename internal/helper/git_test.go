// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"servernest.io/agent/internal/ops"
)

func TestValidGitRepo(t *testing.T) {
	for _, good := range []string{"git@github.com:you/shop.git", "git@github.com:you/shop", "git@bitbucket.org:team/site.git", "git@gitlab.com:team/sub/site.git"} {
		if err := validGitRepo(good, ""); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"https://github.com/you/shop.git", "git@evil.com:you/shop.git", "git@github.com:-oProxyCommand=x/shop",
		"-oProxyCommand=touch", "git@github.com:you/../shop", "git@github.com:you/shop;rm -rf /", "git@github.com:you/shop\nx", "ssh://git@github.com/you/shop", "git@github.com:you/$(id)", "git@gitlab.com:solo", "git@gitlab.example.com:team/site"} {
		if err := validGitRepo(bad, ""); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestValidGitBranch(t *testing.T) {
	for _, good := range []string{"main", "release/1.2", "feature-x_9"} {
		if err := validGitBranch(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "-delete", "a..b", "a b", "a/", "/a", "a//b", "a.lock", ".hidden", "x/.y", "a~1", "a^", "a:b", "a?", "a*", "a[", "a\\b", "@", "a@{b", "a\n", "a.", "$(id)"} {
		if err := validGitBranch(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestParseSharedPaths(t *testing.T) {
	got, err := parseSharedPaths([]string{".env", "storage/", "config/x.ini"})
	if err != nil || len(got) != 3 || got[0].Target != "../../../shared/.env" || !got[1].Dir || got[2].Target != "../../../../shared/config/x.ini" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range [][]string{{"../x"}, {"/etc/passwd"}, {"a/../b"}, {"-rf"}, {"a/-b"}, {".git/config"}, {"a\\b"}, {""}, {"a", "a"}, {"x/y", "x/"}, {"a b"}, {"a;b"}} {
		if _, err := parseSharedPaths(bad); err == nil {
			t.Errorf("%v should be refused", bad)
		}
	}
	if _, err := parseSharedPaths(make([]string, gitMaxShared+1)); err == nil {
		t.Error("too many paths should be refused")
	}
	if d, err := cleanWebDir(""); err != nil || d != "public" {
		t.Fatalf("default web dir: %q %v", d, err)
	}
	if _, err := cleanWebDir("../public"); err == nil {
		t.Fatal("web dir with .. should be refused")
	}
}

func TestPinnedHostKeysAreKnownOnes(t *testing.T) {
	want := map[string]string{ // GitHub's published fingerprints (api.github.com/meta); Bitbucket's from its documentation
		"github.com ssh-ed25519":         "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
		"github.com ecdsa-sha2-nistp256": "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
		"github.com ssh-rsa":             "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
		"bitbucket.org ssh-ed25519":      "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM",
		"gitlab.com ssh-ed25519":         "SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8", // docs.gitlab.com, SSH host keys
		"gitlab.com ecdsa-sha2-nistp256": "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw",
		"gitlab.com ssh-rsa":             "SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ",
	}
	hosts := map[string]bool{}
	for _, line := range strings.Split(gitKnownHosts, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		hosts[f[0]] = true
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f[1] + " " + f[2]))
		if err != nil {
			t.Fatalf("%s: %v", line[:30], err)
		}
		if fp, ok := want[f[0]+" "+f[1]]; ok && ssh.FingerprintSHA256(key) != fp {
			t.Errorf("%s %s has fingerprint %s", f[0], f[1], ssh.FingerprintSHA256(key))
		}
	}
	if len(hosts) != 3 || !hosts["github.com"] || !hosts["bitbucket.org"] || !hosts["gitlab.com"] {
		t.Fatalf("hosts: %v", hosts)
	}
}

func TestGitScrub(t *testing.T) {
	for _, tc := range [][2]string{
		{"DB_PASSWORD=hunter2", "DB_PASSWORD=***"},
		{"export API_TOKEN: abc", "export API_TOKEN=***"},
		{"https://user:pw@example.com/x", "https://***@example.com/x"},
		{"token ghp_abcdefghijklmnop1234", "token ***"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", "[private key hidden]"},
	} {
		if got := gitScrub(tc[0]); got != tc[1] {
			t.Errorf("%q: got %q", tc[0], got)
		}
	}
	long := strings.Repeat("x\n", gitMaxLogLines+100)
	if l := gitCleanLog(long); len(l) != gitMaxLogLines {
		t.Fatalf("log not capped: %d", len(l))
	}
}

func TestLimitedPipeStops(t *testing.T) {
	l := &limitedPipe{r: strings.NewReader(strings.Repeat("a", 100)), left: 10}
	if _, err := io.ReadAll(l); !errors.Is(err, errGitArchiveTooBig) {
		t.Fatalf("got %v", err)
	}
}

// ---- deploys, with real git, tar and bash but no root and no systemd ----

type gitSys struct {
	f       *fakeSys
	env     *AppEnv
	repo    string // the "remote" repository
	journal string
}

func stripSetpriv(name string, args []string) (string, []string) {
	if name != "setpriv" {
		return name, args
	}
	for i, a := range args {
		if a == "--" {
			return args[i+1], args[i+2:]
		}
	}
	panic("no -- in setpriv")
}

func gitTestCmd(g *gitSys, name string, args []string, env []string) (string, []string, []string) {
	name, args = stripSetpriv(name, args)
	if name == "prlimit" {
		name, args = args[1], args[2:] // drop --fsize
	}
	if name != "git" {
		return name, args, env
	}
	out := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "git@github.com:you/shop.git":
			a = "file://" + g.repo
		case "protocol.ssh.allow=always":
			a = "protocol.file.allow=always"
		}
		out = append(out, a)
	}
	var e2 []string
	for _, kv := range env {
		if !strings.HasPrefix(kv, "GIT_ALLOW_PROTOCOL=") && !strings.HasPrefix(kv, "GIT_SSH_COMMAND=") {
			e2 = append(e2, kv)
		}
	}
	return name, out, e2
}

func (g *gitSys) runEnv(ctx context.Context, env []string, name string, args ...string) (string, error) {
	n, a, e := gitTestCmd(g, name, args, env)
	cmd := exec.CommandContext(ctx, n, a...)
	cmd.Env = append([]string{"LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=/tmp"}, e...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (g *gitSys) stream(ctx context.Context, stdin io.Reader, stdout io.Writer, env []string, name string, args ...string) (string, error) {
	n, a, e := gitTestCmd(g, name, args, env)
	cmd := exec.CommandContext(ctx, n, a...)
	cmd.Env = append([]string{"LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=/tmp"}, e...)
	cmd.Stdin, cmd.Stdout = stdin, stdout
	var er bytes.Buffer
	cmd.Stderr = &er
	err := cmd.Run()
	return er.String(), err
}

func gitSysFor(t *testing.T) *gitSys {
	t.Helper()
	f, env, _ := phpSys(t)
	createShop(t, env)
	g := &gitSys{f: f, env: env, repo: filepath.Join(t.TempDir(), "remote.git")}
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		switch name {
		case "systemd-run":
			c := name + " " + strings.Join(args, " ")
			f.calls = append(f.calls, c)
			var wd, input string
			for i, a := range args {
				if a == "-p" {
					if v, ok := strings.CutPrefix(args[i+1], "WorkingDirectory="); ok {
						wd = v
					}
					if v, ok := strings.CutPrefix(args[i+1], "StandardInput=file:"); ok {
						input = v
					}
				}
			}
			var cmdArgs []string
			for i, a := range args {
				if a == "/usr/bin/timeout" {
					cmdArgs = args[i+3:]
					break
				}
			}
			cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
			cmd.Dir = filepath.Join(f.root, wd)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(f.root, "/srv/apps/shop")}
			b, err := os.ReadFile(input)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stdin = bytes.NewReader(b)
			out, err := cmd.CombinedOutput()
			g.journal = string(out)
			return "", err
		case "journalctl":
			return g.journal, nil
		}
		return inner(ctx, name, args...)
	}
	env.RunEnv = g.runEnv
	env.Stream = g.stream
	return g
}

func (g *gitSys) git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e.x", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e.x")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// makeRemote creates the remote, with files from the map committed on main.
func (g *gitSys) makeRemote(t *testing.T, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(g.repo, 0o755); err != nil {
		t.Fatal(err)
	}
	g.git(t, g.repo, "init", "-q", "-b", "main")
	g.commit(t, files)
}

func (g *gitSys) commit(t *testing.T, files map[string]string) string {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(g.repo, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(body, "symlink:") {
			_ = os.RemoveAll(p)
			if err := os.Symlink(strings.TrimPrefix(body, "symlink:"), p); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g.git(t, g.repo, "add", "-A")
	g.git(t, g.repo, "commit", "-q", "-m", "x", "--allow-empty")
	return g.git(t, g.repo, "rev-parse", "HEAD")
}

func (g *gitSys) connect(t *testing.T) {
	t.Helper()
	_, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@github.com:you/shop.git","branch":"main"}`)
	if err != nil {
		t.Fatal(err)
	}
}

func (g *gitSys) op(t *testing.T, typ, payload string) (map[string]any, error) {
	t.Helper()
	h := GitActions(g.env)[typ]
	out, err := h(context.Background(), &ops.Operation{ID: "op", Type: typ, Payload: json.RawMessage(payload)})
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(out)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m, nil
}

func (g *gitSys) deploy(t *testing.T, payload string) map[string]any {
	t.Helper()
	m, err := g.op(t, "app.git.deploy", payload)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (g *gitSys) home(rel string) string { return filepath.Join(g.f.root, "/srv/apps/shop", rel) }

func (g *gitSys) readSite(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(g.home(filepath.Join("public", rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestConnectKeepsPrivateKeyRootOnly(t *testing.T) {
	g := gitSysFor(t)
	m, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@github.com:you/shop.git","branch":"main"}`)
	if err != nil {
		t.Fatal(err)
	}
	pub := m["public_key"].(string)
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || strings.Contains(pub, "PRIVATE") {
		t.Fatalf("public key: %q", pub)
	}
	key := filepath.Join(g.env.StateDir, "git/shop/id_ed25519")
	fi, err := os.Stat(key)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", fi.Mode(), err)
	}
	if _, err := os.Stat(g.home("id_ed25519")); err == nil {
		t.Fatal("key must not be in the app's folder")
	}
	// A second connect keeps the same key; new_key makes another.
	m2, _ := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@github.com:you/shop.git","branch":"dev"}`)
	if m2["public_key"] != pub {
		t.Fatal("key changed without asking")
	}
	m3, _ := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@github.com:you/shop.git","branch":"dev","new_key":true}`)
	if m3["public_key"] == pub {
		t.Fatal("new_key did not make a new key")
	}
}

func TestConnectRefusesHostile(t *testing.T) {
	g := gitSysFor(t)
	for _, p := range []string{
		`{"name":"shop","repo":"--upload-pack=x","branch":"main"}`,
		`{"name":"shop","repo":"git@github.com:you/shop.git","branch":"-b"}`,
		`{"name":"../etc","repo":"git@github.com:you/shop.git","branch":"main"}`,
	} {
		if _, err := g.op(t, "app.git.connect", p); err == nil {
			t.Errorf("should refuse %s", p)
		}
	}
}

func TestDeployFullCycle(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.php": "v1", "storage/.keep": "", "public/seed.txt": "s"})
	g.connect(t)

	m := g.deploy(t, `{"name":"shop","commands":"echo built > built.txt\necho DB_PASSWORD=abc","shared":[".env","storage/","public/seed.txt"],"web_dir":"public"}`)
	if m["state"] != "deployed" {
		t.Fatalf("%v", m)
	}
	rel := m["release"].(string)
	if got := g.readSite(t, "index.php"); got != "v1" {
		t.Fatalf("site: %q", got)
	}
	if !gitCommitRe.MatchString(m["commit"].(string)) {
		t.Fatal("no commit")
	}
	if l, _ := os.Readlink(g.home("public")); l != "current/web" {
		t.Fatalf("public: %q", l)
	}
	if l, _ := os.Readlink(g.home("current")); l != "releases/"+rel {
		t.Fatalf("current: %q", l)
	}
	if _, err := os.Stat(g.home("releases/" + rel + "/code/built.txt")); err != nil {
		t.Fatal("build did not run in the release")
	}
	// Placeholder index is moved aside, never destroyed.
	matches, _ := filepath.Glob(g.home("public.before-git-*"))
	if len(matches) != 1 {
		t.Fatalf("aside: %v", matches)
	}
	// Shared paths linked and seeded.
	if l, _ := os.Readlink(g.home("releases/" + rel + "/code/.env")); l != "../../../shared/.env" {
		t.Fatalf(".env link: %q", l)
	}
	if b, _ := os.ReadFile(g.home("shared/public/seed.txt")); string(b) != "s" {
		t.Fatal("seed not moved to shared")
	}
	// Log is scrubbed.
	log, _ := json.Marshal(m["log"])
	if strings.Contains(string(log), "abc") || !strings.Contains(string(log), "DB_PASSWORD=***") {
		t.Fatalf("log: %s", log)
	}
	// A repeated webhook with no new commit is a no-op; force builds anyway.
	again := g.deploy(t, `{"name":"shop","commands":"","shared":[".env"],"web_dir":"public"}`)
	if again["state"] != "unchanged" || again["release"] != rel {
		t.Fatalf("%v", again)
	}
	forced := g.deploy(t, `{"name":"shop","commands":"","shared":[".env"],"web_dir":"public","force":true}`)
	if forced["state"] != "deployed" || forced["release"] == rel {
		t.Fatalf("%v", forced)
	}
	if !strings.Contains(strings.Join(g.f.calls, "\n"), "systemctl reload-or-restart php8.4-fpm") {
		t.Fatalf("PHP-FPM not reloaded: %v", g.f.calls)
	}
	// Build was sandboxed as the app's user, commands not on the command line.
	sd := g.f.calls[slicesIndex(g.f.calls, "systemd-run")]
	if !strings.Contains(sd, "User=app-shop") || strings.Contains(sd, "built.txt") || strings.Contains(sd, "NoNewPrivileges=yes") == false {
		t.Fatalf("%s", sd)
	}
}

func slicesIndex(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	panic("not found: " + prefix)
}

func TestFailedBuildLeavesCurrentLive(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	first := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public"}`)
	if first["state"] != "deployed" {
		t.Fatalf("%v", first)
	}
	g.commit(t, map[string]string{"public/index.html": "v2"})
	m := g.deploy(t, `{"name":"shop","commands":"echo about to fail\nfalse\necho unreachable","shared":[],"web_dir":"public"}`)
	if m["state"] != "failed" || m["step"] != "build" {
		t.Fatalf("%v", m)
	}
	if got := g.readSite(t, "index.html"); got != "v1" {
		t.Fatalf("site changed after failed build: %q", got)
	}
	if strings.Contains(g.journal, "unreachable") {
		t.Fatal("commands kept running after a failure")
	}
	if l := m["log"].([]any); len(l) == 0 {
		t.Fatal("failed build must keep its log")
	}
	// The failed release is gone.
	rs, _ := filepath.Glob(g.home("releases/*"))
	if len(rs) != 1 {
		t.Fatalf("releases: %v", rs)
	}
	if l, _ := os.Readlink(g.home("current")); l != "releases/"+first["release"].(string) {
		t.Fatalf("current moved: %q", l)
	}
}

func TestDeployRefusesHostileRepoContent(t *testing.T) {
	g := gitSysFor(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "target"), []byte("private"), 0o644); err != nil {
		t.Fatal(err)
	}
	g.makeRemote(t, map[string]string{"public/index.html": "ok", "storage": "symlink:" + outside, "webl": "symlink:" + outside})
	g.connect(t)
	// A shared path running through a link in the repository.
	m := g.deploy(t, `{"name":"shop","commands":"","shared":["storage/data"],"web_dir":"public"}`)
	if m["state"] != "failed" || m["step"] != "shared" {
		t.Fatalf("%v", m)
	}
	if _, err := os.Lstat(filepath.Join(outside, "data")); err == nil {
		t.Fatal("wrote through the repository's link")
	}
	// The web folder may not be a link.
	m2 := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"webl"}`)
	if m2["state"] != "failed" || m2["step"] != "web" {
		t.Fatalf("%v", m2)
	}
	// A shared path that is itself a link in the repository is refused too, and nothing is followed.
	m3 := g.deploy(t, `{"name":"shop","commands":"","shared":["storage/"],"web_dir":"public","force":true}`)
	if m3["state"] != "failed" || m3["step"] != "shared" {
		t.Fatalf("%v", m3)
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "target")); string(b) != "private" {
		t.Fatal("outside file was touched")
	}
}

func TestDeployRefusesBadShared(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.html": "ok"})
	g.connect(t)
	for _, p := range []string{
		`{"name":"shop","commands":"","shared":["../../etc"],"web_dir":"public"}`,
		`{"name":"shop","commands":"","shared":["/etc/passwd"],"web_dir":"public"}`,
		`{"name":"shop","commands":"","shared":[],"web_dir":"../.."}`,
	} {
		if _, err := g.op(t, "app.git.deploy", p); err == nil {
			t.Errorf("should refuse %s", p)
		}
	}
}

func TestExistingFilesNeedConfirmation(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.html": "new"})
	g.connect(t)
	if err := os.WriteFile(g.home("public/wp-login.php"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := g.op(t, "app.git.deploy", `{"name":"shop","commands":"","shared":[],"web_dir":"public"}`); err == nil || !strings.Contains(err.Error(), "Confirm") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(g.home("public/wp-login.php")); string(b) != "mine" {
		t.Fatal("file was touched without confirmation")
	}
	m := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","confirm_existing":true}`)
	if m["state"] != "deployed" {
		t.Fatalf("%v", m)
	}
	matches, _ := filepath.Glob(g.home("public.before-git-*/wp-login.php"))
	if len(matches) != 1 {
		t.Fatalf("not moved aside: %v", matches)
	}
}

func TestPruneKeepsFiveAndRollback(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	var ids []string
	for i := 1; i <= 7; i++ {
		g.commit(t, map[string]string{"public/index.html": "v" + strings.Repeat("x", i)})
		m := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public"}`)
		if m["state"] != "deployed" {
			t.Fatalf("%v", m)
		}
		ids = append(ids, m["release"].(string))
	}
	rs, _ := filepath.Glob(g.home("releases/*"))
	if len(rs) != 5 {
		t.Fatalf("releases: %d", len(rs))
	}
	// Roll back: older release goes live, the commit map still knows it.
	prev := ids[5]
	m, err := g.op(t, "app.git.rollback", `{"name":"shop","release":"`+prev+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if m["release"] != prev || m["commit"] == "" {
		t.Fatalf("%v", m)
	}
	if got := g.readSite(t, "index.html"); got != "v"+strings.Repeat("x", 6) {
		t.Fatalf("rolled back site: %q", got)
	}
	if _, err := g.op(t, "app.git.rollback", `{"name":"shop","release":"20200101000000-00000000"}`); err == nil {
		t.Fatal("rollback to a release that doesn't exist should fail")
	}
	if _, err := g.op(t, "app.git.rollback", `{"name":"shop","release":"../../etc"}`); err == nil {
		t.Fatal("bad release id should fail")
	}
	s, err := g.op(t, "app.git.status", `{"name":"shop"}`)
	if err != nil || s["current"] != prev || len(s["releases"].([]any)) != 5 || s["connected"] != true {
		t.Fatalf("%v %v", s, err)
	}
}

func TestWordPressAndComposerRefuse(t *testing.T) {
	g := gitSysFor(t)
	rec, _ := g.env.readApp("shop")
	rec.WordPress = &appWordPress{}
	_ = g.env.saveApp(rec)
	if _, err := g.op(t, "app.git.connect", `{"name":"shop","repo":"git@github.com:you/shop.git","branch":"main"}`); err == nil || !strings.Contains(err.Error(), "WordPress") {
		t.Fatalf("got %v", err)
	}
	rec.WordPress = nil
	rec.Git = &appGit{Repo: "git@github.com:you/shop.git", Branch: "main"}
	_ = g.env.saveApp(rec)
	_ = os.MkdirAll(filepath.Join(g.f.root, "/usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(g.f.root, "/usr/bin/php8.4"), nil, 0o755)
	h := ComposerActions(g.env)["app.composer.run"]
	if _, err := h(context.Background(), &ops.Operation{ID: "o", Type: "app.composer.run", Payload: json.RawMessage(`{"name":"shop","action":"install"}`)}); err == nil || !strings.Contains(err.Error(), "Git") {
		t.Fatalf("composer: %v", err)
	}
}

func TestDeployThatBreaksTheSiteRollsBack(t *testing.T) {
	pause := checkPause
	checkPause = 0
	t.Cleanup(func() { checkPause = pause })
	g := gitSysFor(t)
	g.env.Page = func(context.Context, string) (int, []byte, error) {
		if b, _ := os.ReadFile(g.home("public/index.html")); string(b) == "v2" {
			return 500, []byte("<b>Fatal error</b>: boom"), nil
		}
		return 200, []byte("ok"), nil
	}
	g.makeRemote(t, map[string]string{"public/index.html": "v1"})
	g.connect(t)
	first := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public"}`)
	if first["state"] != "deployed" || first["check"] != nil {
		t.Fatalf("a first deploy has nothing to go back to: %v", first)
	}
	g.commit(t, map[string]string{"public/index.html": "v2"})
	m := g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public"}`)
	if m["state"] != "rolled_back" || m["rolled_back_to"] != first["release"] || m["check"].(map[string]any)["problem"] != "php_fatal" {
		t.Fatalf("%v", m)
	}
	if got := g.readSite(t, "index.html"); got != "v1" {
		t.Fatalf("site: %q", got)
	}
	// Without automatic undo the broken release stays live and the check says so.
	g.commit(t, map[string]string{"public/index.html": "v2", "x.txt": "x"})
	m = g.deploy(t, `{"name":"shop","commands":"","shared":[],"web_dir":"public","auto_undo":false}`)
	if m["state"] != "deployed" || m["check"].(map[string]any)["ok"] != false || g.readSite(t, "index.html") != "v2" {
		t.Fatalf("%v", m)
	}
}

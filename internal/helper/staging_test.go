// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"servernest.io/agent/internal/ops"
)

const testWPConfig = `<?php
define( 'DB_NAME', 'mydb' );
define( 'DB_USER', 'mydb' );
define( 'DB_PASSWORD', 'live-pass' );
define( 'DB_HOST', 'localhost' );
$servernest_scheme = 'https';
define( 'WP_HOME', $servernest_scheme . '://myapp.example.com' );
define( 'WP_SITEURL', $servernest_scheme . '://myapp.example.com' );
$table_prefix = 'wp_';
`

type stageSys struct {
	rf      *restoreFake
	pf      *pageFake
	env     *AppEnv
	live    string // the live app's folder
	stg     string // the staging app's folder
	mu      sync.Mutex
	streams []string
	onCopy  func(call string) // runs for each command of a copy
}

func (s *stageSys) streamCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.streams...)
}

// stageSetup: the live WordPress app "myapp" (database mydb) and a new app "myapp-stg" (database myapp_stg).
func stageSetup(t *testing.T) *stageSys {
	t.Helper()
	rf, pf, home := safeSetup(t)
	env := rf.env
	s := &stageSys{rf: rf, pf: pf, env: env, live: home}
	newApp(t, env, "myapp-stg")
	s.stg = filepath.Join(rf.f.root, appsDir, "myapp-stg")
	_ = os.MkdirAll(filepath.Join(s.stg, ".servernest"), 0o700)
	_ = os.WriteFile(filepath.Join(s.stg, ".servernest", "database-myapp_stg.env"), []byte("DB_USERNAME=myapp_stg\nDB_PASSWORD=stg-pass-123\n"), 0o600)
	b, _ := json.Marshal(dbRecord{Name: "myapp_stg", App: "myapp-stg"})
	_ = os.WriteFile(env.dbRecordPath("myapp_stg"), b, 0o600)
	mk := func(rel, content string) {
		p := filepath.Join(home, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		_ = os.WriteFile(p, []byte(content), 0o640)
	}
	mk("public/wp-includes/version.php", "<?php $wp_version = '6.8';")
	mk("wp-config.php", testWPConfig)
	mk(".env.local", "SECRET=1")
	env.Stream = func(_ context.Context, in io.Reader, _ io.Writer, _ []string, name string, args ...string) (string, error) {
		s.mu.Lock()
		s.streams = append(s.streams, name+" "+strings.Join(args, " "))
		hook := s.onCopy
		s.mu.Unlock()
		if hook != nil {
			hook(name + " " + strings.Join(args, " "))
		}
		if in != nil {
			_, _ = io.Copy(io.Discard, in)
		}
		return "", nil
	}
	// WP-CLI runs under systemd-run: give each run an empty result file.
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemd-run" {
			for _, a := range args {
				if p, ok := strings.CutPrefix(a, "StandardOutput=file:"); ok {
					_ = os.WriteFile(p, nil, 0o600)
				}
			}
		}
		return inner(ctx, name, args...)
	}
	writePinnedPhar(t, filepath.Join(rf.f.root, wpCLIPath))
	return s
}

func stageOp(payload map[string]any) *ops.Operation {
	b, _ := json.Marshal(payload)
	return &ops.Operation{ID: "op_stage", Payload: b}
}

func (s *stageSys) copy(t *testing.T, payload map[string]any) (map[string]any, error) {
	t.Helper()
	out, err := StagingActions(s.env)["app.stage"](context.Background(), stageOp(payload))
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func (s *stageSys) push(t *testing.T, payload map[string]any) (map[string]any, error) {
	t.Helper()
	out, err := StagingActions(s.env)["app.stage.push"](context.Background(), stageOp(payload))
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

var stageFull = map[string]any{"live": "myapp", "staging": "myapp-stg", "database": "mydb", "staging_database": "myapp_stg"}

func callsWith(calls []string, parts ...string) string {
	for _, c := range calls {
		ok := true
		for _, p := range parts {
			if !strings.Contains(c, p) {
				ok = false
				break
			}
		}
		if ok {
			return c
		}
	}
	return ""
}

func TestStageValidation(t *testing.T) {
	s := stageSetup(t)
	newApp(t, s.env, "other")
	other, _ := json.Marshal(dbRecord{Name: "theirs", App: "other"})
	_ = os.WriteFile(s.env.dbRecordPath("theirs"), other, 0o600)
	for name, p := range map[string]map[string]any{
		"bad name":           {"live": "../x", "staging": "myapp-stg", "database": "", "staging_database": ""},
		"same app":           {"live": "myapp", "staging": "myapp", "database": "", "staging_database": ""},
		"unknown app":        {"live": "myapp", "staging": "nope-app", "database": "", "staging_database": ""},
		"other app's db":     {"live": "myapp", "staging": "myapp-stg", "database": "theirs", "staging_database": "myapp_stg"},
		"db not of staging":  {"live": "myapp", "staging": "myapp-stg", "database": "mydb", "staging_database": "theirs"},
		"one db only":        {"live": "myapp", "staging": "myapp-stg", "database": "mydb", "staging_database": ""},
		"wordpress no db":    {"live": "myapp", "staging": "myapp-stg", "database": "", "staging_database": ""},
		"extra field":        {"live": "myapp", "staging": "myapp-stg", "database": "mydb", "staging_database": "myapp_stg", "cmd": "x"},
		"same database name": {"live": "myapp", "staging": "myapp-stg", "database": "mydb", "staging_database": "mydb"},
	} {
		if _, err := s.copy(t, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A push needs the staging link made by app.stage.
	if _, err := s.push(t, map[string]any{"live": "myapp", "staging": "myapp-stg", "files": true, "uploads": false, "database": "", "staging_database": ""}); err == nil ||
		!strings.Contains(err.Error(), "not the staging copy") {
		t.Fatalf("push without link: %v", err)
	}
	// An app that is not new and empty can't become a staging copy.
	_ = os.WriteFile(filepath.Join(s.rf.f.root, appsDir, "other", "public", "index.php"), []byte("x"), 0o640)
	if _, err := s.copy(t, map[string]any{"live": "myapp", "staging": "other", "database": "", "staging_database": ""}); err == nil {
		t.Fatal("a used app became a staging copy")
	}
	// Git apps are refused.
	rec, _ := s.env.readApp("myapp")
	rec.Git = &appGit{}
	_ = s.env.saveApp(rec)
	if _, err := s.copy(t, stageFull); err == nil || !strings.Contains(err.Error(), "Git") {
		t.Fatalf("git app: %v", err)
	}
}

func TestStageCopyWordPress(t *testing.T) {
	s := stageSetup(t)
	out, err := s.copy(t, stageFull)
	if err != nil {
		t.Fatal(err)
	}
	if out["config"] != "wordpress" || out["mail_blocked"] != true || out["database_pointed"] != true || out["database"] != true {
		t.Fatalf("out: %v", out)
	}
	rec, _ := s.env.readApp("myapp-stg")
	if rec.StagingOf != "myapp" {
		t.Fatalf("staging link: %+v", rec)
	}
	conf := s.rf.f.read(t, filepath.Join(nginxAvail, siteFile("myapp-stg")))
	if !strings.Contains(conf, `add_header X-Robots-Tag "noindex, nofollow" always;`) {
		t.Errorf("staging site is not noindex:\n%s", conf)
	}
	if strings.Contains(s.rf.f.read(t, filepath.Join(nginxAvail, siteFile("myapp"))), "X-Robots-Tag") {
		t.Error("the live site must stay indexable")
	}
	// Files: read as one app user, written as the other, without config files or server-owned folders.
	tar := callsWith(s.streamCalls(), "setpriv", "tar -c")
	for _, want := range []string{"--no-new-privs", "--exclude=./wp-config.php", "--exclude=./.env.local", "--exclude=./.servernest", "--exclude=./sessions",
		"-C " + filepath.Join(appsDir, "myapp") + " -f - ."} {
		if !strings.Contains(tar, want) {
			t.Errorf("tar -c %q misses %q", tar, want)
		}
	}
	if x := callsWith(s.streamCalls(), "setpriv", "tar -x -C "+filepath.Join(appsDir, "myapp-stg")); x == "" {
		t.Errorf("no tar -x into staging: %v", s.streamCalls())
	}
	// Config and the email block are written by the staging app's user, through systemd.
	calls := s.rf.f.calls
	for _, want := range [][]string{
		{"systemd-run", "User=app-myapp-stg", "/usr/bin/dd of=" + filepath.Join(appsDir, "myapp-stg", "wp-config.php")},
		{"systemd-run", "User=app-myapp-stg", "/usr/bin/dd of=" + filepath.Join(appsDir, "myapp-stg", stageMailPluginRel())},
		{"systemd-run", "User=app-myapp-stg", "search-replace //myapp.example.com //myapp-stg.example.com"},
	} {
		if callsWith(calls, want...) == "" {
			t.Errorf("missing call with %v", want)
		}
	}
	for _, c := range calls {
		if strings.Contains(c, "stg-pass-123") || strings.Contains(c, "live-pass") {
			t.Fatalf("a password in argv: %s", c)
		}
	}
	// The database: dumped by root, loaded as the staging database's own login.
	last := s.rf.stdin[len(s.rf.stdin)-1]
	if !strings.Contains(last, "--user=myapp_stg") || !strings.Contains(last, "-- current") {
		t.Errorf("load: %q", last)
	}
	if env := s.rf.envs[len(s.rf.envs)-1]; len(env) != 1 || env[0] != "MYSQL_PWD=stg-pass-123" {
		t.Errorf("password must go in the environment: %v", env)
	}
	if _, err := os.Stat(filepath.Join(s.env.StateDir, "staging", "myapp-stg")); err == nil {
		t.Error("the dump must be removed")
	}
	// A second run (try again) is allowed; another live app is not.
	if _, err := s.copy(t, stageFull); err != nil {
		t.Fatalf("again: %v", err)
	}
	newApp(t, s.env, "second")
	if _, err := s.copy(t, map[string]any{"live": "second", "staging": "myapp-stg", "database": "", "staging_database": ""}); err == nil {
		t.Fatal("a staging copy was given a second live app")
	}
	if _, err := s.copy(t, map[string]any{"live": "myapp-stg", "staging": "second", "database": "", "staging_database": ""}); err == nil {
		t.Fatal("a staging copy got its own staging copy")
	}
}

func TestStagePushAndUndo(t *testing.T) {
	s := stageSetup(t)
	if _, err := s.copy(t, stageFull); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(s.stg, "public", "wp-content", "uploads"), 0o750)
	_ = os.MkdirAll(filepath.Join(s.stg, "public", "wp-content", "cache"), 0o750)
	_ = os.WriteFile(filepath.Join(s.stg, ".env"), []byte("X=1"), 0o600)
	before := len(s.streamCalls())
	out, err := s.push(t, map[string]any{"live": "myapp", "staging": "myapp-stg", "files": true, "uploads": true, "database": "mydb", "staging_database": "myapp_stg"})
	if err != nil {
		t.Fatal(err)
	}
	o := out["safety"].(updateOutcome)
	if o.Result != "works" || o.Point == nil || o.Point.Kind != "staging" || o.Point.Databases[0] != "mydb" {
		t.Fatalf("outcome: %+v", o)
	}
	streams := s.streamCalls()[before:]
	tar := callsWith(streams, "tar -c", "-C "+filepath.Join(appsDir, "myapp-stg")+" -f - .")
	for _, want := range []string{"--exclude=./wp-config.php", "--exclude=./.env", "--exclude=./" + filepath.ToSlash(stageMailPluginRel()),
		"--exclude=./public/wp-content/uploads", "--exclude=./public/wp-content/cache", "--exclude=./.servernest"} {
		if !strings.Contains(tar, want) {
			t.Errorf("push tar %q misses %q", tar, want)
		}
	}
	if callsWith(streams, "tar -x -C "+filepath.Join(appsDir, "myapp")+" --overwrite") == "" {
		t.Errorf("no copy into live: %v", streams)
	}
	// Uploads: added only, never overwriting live's files.
	if callsWith(streams, "-f - ./public/wp-content/uploads") == "" || callsWith(streams, "tar -x -C "+filepath.Join(appsDir, "myapp")+" --skip-old-files") == "" {
		t.Errorf("uploads: %v", streams)
	}
	// The database went into live as live's own login, then the address was changed back.
	last := s.rf.stdin[len(s.rf.stdin)-1]
	if !strings.Contains(last, "--user=mydb") {
		t.Errorf("push load: %q", last)
	}
	if callsWith(s.rf.f.calls, "User=app-myapp ", "search-replace //myapp-stg.example.com //myapp.example.com") == "" {
		t.Error("the live address was not put back")
	}

	// A push that breaks live is undone automatically.
	s.mu.Lock()
	s.onCopy = func(c string) {
		if strings.Contains(c, "tar -x") { // the receiving side runs on the test's goroutine
			s.pf.status, s.pf.body = 500, "There has been a critical error on this website."
		}
	}
	s.mu.Unlock()
	out, err = s.push(t, map[string]any{"live": "myapp", "staging": "myapp-stg", "files": true, "uploads": false, "database": "", "staging_database": ""})
	if err != nil {
		t.Fatal(err)
	}
	if o := out["safety"].(updateOutcome); o.Result != "undone" || o.Point != nil {
		t.Fatalf("broken push: %+v", o)
	}
}

func TestStagePushRemovesMailBlockFromLive(t *testing.T) {
	s := stageSetup(t)
	if _, err := s.copy(t, stageFull); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.live, stageMailPluginRel())
	_ = os.MkdirAll(filepath.Dir(p), 0o750)
	_ = os.WriteFile(p, []byte(stageMailPHP), 0o640)
	if _, err := s.push(t, map[string]any{"live": "myapp", "staging": "myapp-stg", "files": true, "uploads": false, "database": "", "staging_database": ""}); err != nil {
		t.Fatal(err)
	}
	if callsWith(s.rf.f.calls, "User=app-myapp ", "/usr/bin/rm -f -- "+filepath.Join(appsDir, "myapp", stageMailPluginRel())) == "" {
		t.Error("the email block must never stay on live")
	}
}

func TestStageWPConfig(t *testing.T) {
	got, err := stageWPConfig(testWPConfig, "myapp.example.com", "staging.example.com", "myapp_stg", "pw-123")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"define( 'DB_NAME', 'myapp_stg' )", "define( 'DB_USER', 'myapp_stg' )", "define( 'DB_PASSWORD', 'pw-123' )",
		"'://staging.example.com' );", "$table_prefix = 'wp_';"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "live-pass") || strings.Contains(got, "myapp.example.com") {
		t.Errorf("live values left:\n%s", got)
	}
	if _, err := stageWPConfig("<?php define('DB_NAME', getenv('X'));", "a.com", "b.com", "myapp_stg", "pw"); err == nil {
		t.Error("an unusual wp-config.php must be refused, not guessed")
	}
	if _, err := stageWPConfig(testWPConfig, "a.com", "b.com", "myapp_stg", "p'w"); err == nil {
		t.Error("a password that could break out of its quotes was accepted")
	}
	if got := replaceDomain("x://a.com/y //a.com.au //a.com", "a.com", "b.com"); got != "x://b.com/y //a.com.au //b.com" {
		t.Errorf("replaceDomain: %q", got)
	}
}

func TestStageEnv(t *testing.T) {
	src := "APP_URL=https://myapp.example.com\nDB_DATABASE=mydb\nDB_USERNAME=mydb\nDB_PASSWORD=old\nMAIL_MAILER=smtp\n"
	got, pointed := stageEnv(src, "mydb", "myapp_stg", "new-pw", "myapp.example.com", "stg.example.com", true)
	want := "APP_URL=https://stg.example.com\nDB_DATABASE=myapp_stg\nDB_USERNAME=myapp_stg\nDB_PASSWORD=new-pw\nMAIL_MAILER=log\n"
	if got != want || !pointed {
		t.Errorf("laravel: %q %v", got, pointed)
	}
	// Another database is left alone; Laravel mail is turned to the log even without the line.
	got, pointed = stageEnv("DB_DATABASE=elsewhere\nDB_PASSWORD=x", "mydb", "myapp_stg", "pw", "a.com", "b.com", true)
	if pointed || got != "DB_DATABASE=elsewhere\nDB_PASSWORD=x\nMAIL_MAILER=log\n" {
		t.Errorf("other db: %q %v", got, pointed)
	}
	got, pointed = stageEnv(`DATABASE_URL="mysql://mydb:old@localhost:3306/mydb?charset=utf8mb4"`, "mydb", "myapp_stg", "pw", "a.com", "b.com", false)
	if !pointed || got != `DATABASE_URL="mysql://myapp_stg:pw@localhost:3306/myapp_stg?charset=utf8mb4"` {
		t.Errorf("symfony: %q", got)
	}
}

func TestStageRelinkAndUploads(t *testing.T) {
	s := stageSetup(t)
	_ = os.MkdirAll(filepath.Join(s.stg, "storage", "app", "public"), 0o750)
	_ = os.Symlink(filepath.Join(appsDir, "myapp", "storage", "app", "public"), filepath.Join(s.stg, "public", "storage"))
	_ = os.Symlink("/etc/passwd", filepath.Join(s.stg, "public", "passwd"))
	_ = os.Symlink(filepath.Join(appsDir, "myapp", "x$y"), filepath.Join(s.stg, "public", "odd"))
	rec, _ := s.env.readApp("myapp-stg")
	n, err := s.env.stageRelink(context.Background(), &fwJob{e: s.env, rec: rec}, "myapp", "myapp-stg")
	if err != nil || n != 1 {
		t.Fatalf("relink: %d %v", n, err)
	}
	if callsWith(s.rf.f.calls, "User=app-myapp-stg", "/usr/bin/ln -sfn -- "+filepath.Join(appsDir, "myapp-stg", "storage", "app", "public")+" "+filepath.Join(appsDir, "myapp-stg", "public", "storage")) == "" {
		t.Error("public/storage was not pointed at staging")
	}
	for rel, want := range map[string]bool{"public/wp-content/uploads": true, "web/sites/default/files": true, "storage/app": true,
		"storage/logs": false, "public/wp-content/cache": false, "files": false} {
		if isUploadFolder(rel) != want {
			t.Errorf("isUploadFolder(%s) != %v", rel, want)
		}
	}
}

func TestStagingHeaderOnApache(t *testing.T) {
	r := appRecord{Name: "a-stg", Domain: "a.example.com", Runtime: "php", PHPVersion: "8.4", StagingOf: "a"}
	if !strings.Contains(exactVhost(stackApache, r), `Header always set X-Robots-Tag "noindex, nofollow"`) {
		t.Error("Apache staging site is not noindex")
	}
	r.StagingOf = ""
	if strings.Contains(exactVhost(stackApache, r), "X-Robots-Tag") || strings.Contains(siteConfig(r, false), "X-Robots-Tag") {
		t.Error("a normal site must stay indexable")
	}
}

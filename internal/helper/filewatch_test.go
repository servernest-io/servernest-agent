// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// fileWatchEnv has two apps, "shop" and "blog", with a few files already there.
func fileWatchEnv(t *testing.T) (*AppEnv, string) {
	t.Helper()
	_, env := newFakeSys(t, true, true)
	_ = os.MkdirAll(filepath.Join(env.StateDir, "apps"), 0o700)
	for _, a := range []string{"shop", "blog"} {
		b, _ := json.Marshal(appRecord{Name: a, SystemUser: appUser(a)})
		_ = os.WriteFile(filepath.Join(env.StateDir, "apps", a+".json"), b, 0o600)
		for _, d := range []string{"wp-content/uploads/2026", "wp-content/plugins/x", "node_modules/m"} {
			_ = os.MkdirAll(env.path(filepath.Join(appsDir, a, d)), 0o755)
		}
		_ = os.WriteFile(env.path(filepath.Join(appsDir, a, "index.php")), []byte("<?php echo 1;"), 0o644)
	}
	return env, env.path(appsDir)
}

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rules(alerts []FileAlert) []string {
	var out []string
	for _, a := range alerts {
		out = append(out, a.App+" "+a.Rule+" "+a.Path)
	}
	slices.Sort(out)
	return out
}

func TestFileWatchFindsTheSignsOfAHack(t *testing.T) {
	env, apps := fileWatchEnv(t)
	out := filepath.Join(t.TempDir(), "file-alerts.json")
	w := &FileWatcher{Env: env, Out: out, GID: os.Getgid(), Now: time.Now, Changes: &ChangeWindows{}}
	// The first walk only notes the time: what is already there is not news.
	if err := w.Tick(); err != nil || len(w.alerts) != 0 {
		t.Fatalf("first walk: %v %+v", err, w.alerts)
	}
	time.Sleep(20 * time.Millisecond)
	write(t, filepath.Join(apps, "shop/wp-content/uploads/2026/x.php"), "<?php system($_GET[1]);")
	write(t, filepath.Join(apps, "shop/wp-content/uploads/2026/photo.jpg"), "jpg")
	write(t, filepath.Join(apps, "shop/wp-content/uploads/2026/index.php"), "<?php // Silence is golden.")
	write(t, filepath.Join(apps, "shop/wp-content/uploads/2026/run.sh"), "#!/bin/sh")
	write(t, filepath.Join(apps, "shop/wp-config.php"), "<?php define('DB', 1);")
	write(t, filepath.Join(apps, "shop/.htaccess"), "RewriteEngine On")
	write(t, filepath.Join(apps, "shop/wp-content/plugins/x/a.php"), "<?php")
	write(t, filepath.Join(apps, "shop/wp-content/plugins/x/b.php"), "<?php")
	write(t, filepath.Join(apps, "shop/node_modules/m/evil.php"), "<?php") // skipped folder
	write(t, filepath.Join(apps, "shop/wp-content/plugins/x/readme.txt"), "text")
	_ = os.Symlink("/etc/passwd", filepath.Join(apps, "shop/wp-content/uploads/2026/link.php")) // never followed
	if err := w.Tick(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"shop code_changed wp-content/plugins/x/a.php",
		"shop config_changed .htaccess",
		"shop config_changed wp-config.php",
		"shop upload_code wp-content/uploads/2026/run.sh",
		"shop upload_code wp-content/uploads/2026/x.php",
	}
	if got := rules(w.alerts); !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	for _, a := range w.alerts {
		if a.Rule == FileRuleCodeChanged && a.Count != 2 {
			t.Errorf("code_changed counts 2 files: %+v", a)
		}
		if a.ID == "" || a.Found == "" || a.At == "" {
			t.Errorf("incomplete: %+v", a)
		}
	}
	// The agent's file: only its group can read it; the agent sends recent ones.
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("out file: %v %v", err, st)
	}
	if got := ReadFileAlerts(out, time.Now(), 15*time.Minute); len(got) != 5 {
		t.Fatalf("agent read %d", len(got))
	}
	if got := ReadFileAlerts(out, time.Now().Add(time.Hour), 15*time.Minute); len(got) != 0 {
		t.Fatalf("old alerts resent: %d", len(got))
	}
	// Nothing new: no new alerts, the old ones are kept (not repeated).
	if err := w.Tick(); err != nil || len(w.alerts) != 5 {
		t.Fatalf("second walk: %v %d", err, len(w.alerts))
	}
	// A restarted helper keeps what it found, so it doesn't report it again.
	w2 := &FileWatcher{Env: env, Now: time.Now, Changes: &ChangeWindows{}}
	if err := w2.Tick(); err != nil || len(w2.alerts) != 5 {
		t.Fatalf("after restart: %v %d", err, len(w2.alerts))
	}
}

func TestFileWatchIgnoresServerNestsOwnChanges(t *testing.T) {
	env, apps := fileWatchEnv(t)
	c := &ChangeWindows{}
	w := &FileWatcher{Env: env, Now: time.Now, Changes: c}
	_ = w.Tick()
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	write(t, filepath.Join(apps, "shop/wp-content/plugins/x/new.php"), "<?php") // a deploy writes code
	write(t, filepath.Join(apps, "shop/.htaccess"), "deploy")
	c.Add(start, time.Now())
	if err := w.Tick(); err != nil || len(w.alerts) != 0 {
		t.Fatalf("deploy reported: %v %+v", err, w.alerts)
	}
	// Long after the change: a new file is reported again.
	c2 := &ChangeWindows{}
	c2.Add(time.Now().Add(-time.Hour), time.Now().Add(-50*time.Minute))
	w.Changes = c2
	time.Sleep(20 * time.Millisecond)
	write(t, filepath.Join(apps, "blog/wp-content/uploads/2026/shell.phtml"), "<?php")
	if err := w.Tick(); err != nil || !slices.Equal(rules(w.alerts), []string{"blog upload_code wp-content/uploads/2026/shell.phtml"}) {
		t.Fatalf("%v %q", err, rules(w.alerts))
	}
}

func TestFileWatchSettings(t *testing.T) {
	env, apps := fileWatchEnv(t)
	set := FileAlertActions(env)["filealerts.set"]
	op := func(p string) *ops.Operation {
		return &ops.Operation{Type: "filealerts.set", Payload: json.RawMessage(p)}
	}
	if _, err := set(context.Background(), op(`{"enabled":true,"off":["../x"]}`)); err == nil {
		t.Fatal("bad app name accepted")
	}
	if _, err := set(context.Background(), op(`{"enabled":true,"off":["blog","gone"],"extra":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	res, err := set(context.Background(), op(`{"enabled":true,"off":["blog","gone"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); !slices.Equal(m["off"].([]string), []string{"blog"}) || m["changed"] != true {
		t.Fatalf("%+v", m)
	}
	if got := env.fileWatchedApps(); !slices.Equal(got, []string{"shop"}) {
		t.Fatalf("watched %v", got)
	}
	w := &FileWatcher{Env: env, Now: time.Now, Changes: &ChangeWindows{}}
	_ = w.Tick()
	time.Sleep(20 * time.Millisecond)
	write(t, filepath.Join(apps, "blog/wp-content/uploads/2026/x.php"), "<?php")
	if err := w.Tick(); err != nil || len(w.alerts) != 0 {
		t.Fatalf("app turned off still reported: %+v", w.alerts)
	}
	// Removed apps leave the "off" list.
	_ = os.Remove(filepath.Join(env.StateDir, "apps", "blog.json"))
	env.fileAlertPrune()
	if s := env.fileAlertSaved(); len(s.Off) != 0 || !s.Enabled {
		t.Fatalf("after prune: %+v", s)
	}
	// Off for the whole server: nothing is watched.
	if _, err := set(context.Background(), op(`{"enabled":false,"off":[]}`)); err != nil || env.fileWatchedApps() != nil {
		t.Fatalf("off: %v %v", err, env.fileWatchedApps())
	}
	st, _ := FileAlertActions(env)["filealerts.status"](context.Background(), &ops.Operation{Type: "filealerts.status", Payload: json.RawMessage(`{}`)})
	if st.(map[string]any)["enabled"] != false {
		t.Fatalf("status %+v", st)
	}
}

func TestFileWatchReportsMalware(t *testing.T) {
	env, _ := fileWatchEnv(t)
	_ = os.MkdirAll(env.clamDir(), 0o700)
	r := clamResult{At: "2026-11-16T03:00:00Z", OK: true, Apps: []clamAppResult{{Name: "shop", Infected: []clamInfected{
		{Path: "/srv/apps/shop/wp-content/uploads/a.php", Signature: "Php.Webshell-1"},
		{Path: "/srv/apps/other/x.php", Signature: "Php.Webshell-1"}, // not an app here
	}}}}
	b, _ := json.Marshal(r)
	_ = os.WriteFile(env.clamResultFile(), b, 0o600)
	write(t, env.path("/srv/apps/shop/wp-content/uploads/a.php"), "<?php evil();")
	w := &FileWatcher{Env: env, Now: time.Now, Changes: &ChangeWindows{}}
	_ = w.Tick()
	_ = w.Tick()
	got := rules(w.alerts)
	if !slices.Equal(got, []string{"shop malware wp-content/uploads/a.php"}) || w.alerts[0].Signature != "Php.Webshell-1" {
		t.Fatalf("%q %+v", got, w.alerts)
	}
	_ = w.Tick()
	if len(w.alerts) != 1 {
		t.Fatalf("malware repeated: %d", len(w.alerts))
	}
}

// An old nightly finding keeps its own time when a newer changed-file check is clean, and a
// finding for a file that is gone is not reported (a 9-day-old EICAR test file, 2026-11-17).
func TestFileWatchMalwareKeepsItsScanTimeAndSkipsRemovedFiles(t *testing.T) {
	env, _ := fileWatchEnv(t)
	_ = os.MkdirAll(env.clamDir(), 0o700)
	r := clamResult{At: "2026-11-09T01:30:06Z", OK: true, Apps: []clamAppResult{{Name: "shop", Infected: []clamInfected{
		{Path: "/srv/apps/shop/public/eicar-test.txt", Signature: "Eicar-Test-Signature"},
		{Path: "/srv/apps/shop/old.php", Signature: "Php.Webshell-1"},
	}}}}
	b, _ := json.Marshal(r)
	_ = os.WriteFile(env.clamResultFile(), b, 0o600)
	write(t, env.path("/srv/apps/shop/old.php"), "<?php evil();")
	w := &FileWatcher{Env: env, Now: time.Now, Changes: &ChangeWindows{}}
	got := w.malwareAlerts([]string{"shop"}, time.Now())
	if len(got) != 1 || got[0].Path != fileRel("old.php") || got[0].At != "2026-11-09T01:30:06Z" {
		t.Fatalf("%+v", got)
	}
}

func TestFileAlertPathsAreSafe(t *testing.T) {
	if got := fileRel("/a/b\nFAKE.php"); strings.ContainsAny(got, "\n\r") {
		t.Fatalf("newline kept: %q", got)
	}
	if got := fileRel(strings.Repeat("x", 500)); len(got) > fileAlertPathMax+3 {
		t.Fatalf("too long: %d", len(got))
	}
	for p, up := range map[string]bool{"/wp-content/uploads/a.php": true, "/public/storage/a.php": true, "/sites/default/files/x.php": true,
		"/pub/media/x.php": true, "/app/Models/User.php": false, "/uploads.php": false} {
		if isUploadPath(p) != up {
			t.Errorf("%s: want %v", p, up)
		}
	}
}

func TestChangeWindowsQuiet(t *testing.T) {
	var none *ChangeWindows
	if none.Quiet(time.Now()) {
		t.Fatal("nil is never quiet")
	}
	c := &ChangeWindows{}
	t0 := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
	c.Add(t0, t0.Add(30*time.Second))
	for d, want := range map[time.Duration]bool{-time.Minute: false, 0: true, 80 * time.Second: true, 2 * time.Minute: false} {
		if c.Quiet(t0.Add(d)) != want {
			t.Errorf("%v: want %v", d, want)
		}
	}
	// A day later the old window is forgotten.
	c.Add(t0.Add(25*time.Hour), t0.Add(25*time.Hour+time.Second))
	if c.Quiet(t0) {
		t.Fatal("old window kept")
	}
}

func TestHarmlessIndex(t *testing.T) {
	dir := t.TempDir()
	for body, ok := range map[string]bool{
		"<?php // Silence is golden.": true, "<?php\n/* nothing */\n": true, "<?php # x\n?>": true, "": true,
		"<?php echo 1;": false, "<?php // x\neval($_POST[1]);": false, "<?php /* x */ system('id');": false,
	} {
		p := filepath.Join(dir, "index.php")
		_ = os.WriteFile(p, []byte(body), 0o644)
		st, _ := os.Stat(p)
		if harmlessIndex(p, st) != ok {
			t.Errorf("%q: want %v", body, ok)
		}
	}
}

func TestHarmlessIndexNeverWaitsOrFollows(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "index.php")
	_ = os.WriteFile(reg, []byte("<?php // ok"), 0o644)
	st, _ := os.Stat(reg)
	fifo := filepath.Join(dir, "fifo", "index.php")
	_ = os.MkdirAll(filepath.Dir(fifo), 0o755)
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skip(err)
	}
	done := make(chan bool)
	go func() { done <- harmlessIndex(fifo, st) }() // swapped for a pipe after the walk
	select {
	case got := <-done:
		if got {
			t.Fatal("a pipe counted as harmless")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waited on a pipe")
	}
	link := filepath.Join(dir, "link", "index.php")
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	_ = os.Symlink(reg, link)
	if harmlessIndex(link, st) {
		t.Fatal("followed a link")
	}
}

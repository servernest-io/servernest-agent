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
	"time"

	"servernest.io/agent/internal/ops"
)

type pageFake struct {
	status int
	body   string
	calls  int
}

func safeSetup(t *testing.T) (*restoreFake, *pageFake, string) {
	t.Helper()
	pause := checkPause
	checkPause = 0
	t.Cleanup(func() { checkPause = pause })
	rf := restoreSetup(t)
	pf := &pageFake{status: 200, body: "<html>Hello</html>"}
	rf.env.Page = func(_ context.Context, domain string) (int, []byte, error) {
		pf.calls++
		if domain != "myapp.example.com" {
			t.Errorf("checked %q, want the app's own domain", domain)
		}
		return pf.status, []byte(pf.body), nil
	}
	home := filepath.Join(rf.f.root, appsDir, "myapp")
	mk := func(rel, content string) {
		p := filepath.Join(home, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	mk("public/wp-content/uploads/2026/a.jpg", "upload-a")
	mk("public/wp-content/cache/page.html", "cached-new")
	mk("public/wp-content/plugins/p/p.php", "plugin-v1")
	mk("sessions/sess_1", "session")
	if err := os.Symlink("/etc/passwd", filepath.Join(home, "public", "link")); err != nil {
		t.Fatal(err)
	}
	return rf, pf, home
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}

func TestMatchKeep(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "artisan"), []byte("x"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, "sub", "bin"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "sub", "bin", "console"), []byte("x"), 0o600)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, tc := range []struct {
		rel               string
		match, fresh, skp bool
	}{
		{"tmp", true, false, false},
		{".servernest", true, false, true},
		{"public/tmp", false, false, false},
		{"public/wp-content/uploads", true, false, false},
		{"public/wp-content/cache", true, true, false},
		{"public/wp-content/plugins", false, false, false},
		{"web/sites/default/files", true, false, false},
		{"storage/app", true, false, false},
		{"storage/framework/views", true, true, false},
		{"other/storage/app", false, false, false}, // no artisan next to it
		{"sub/var/cache", true, true, false},
		{"var/cache", false, false, false},
		{"public/node_modules", true, false, false},
	} {
		m, f, s := matchKeep(root, tc.rel)
		if m != tc.match || f != tc.fresh || s != tc.skp {
			t.Errorf("%s: got %v %v %v, want %v %v %v", tc.rel, m, f, s, tc.match, tc.fresh, tc.skp)
		}
	}
}

func TestJudgePage(t *testing.T) {
	for _, tc := range []struct {
		status  int
		body    string
		problem string
	}{
		{200, "<html>ok</html>", ""},
		{301, "", ""},
		{500, "", "server_error"},
		{200, "<b>Fatal error</b>: Uncaught Error: Call to undefined function", "php_fatal"},
		{500, "There has been a critical error on this website.", "wp_critical"},
		{503, "Briefly unavailable for scheduled maintenance. Check back in a minute.", "maintenance"},
		{500, "Error establishing a database connection", "db_connection"},
	} {
		c := judgePage(tc.status, []byte(tc.body), nil)
		if c.Problem != tc.problem || c.OK != (tc.problem == "") {
			t.Errorf("%d %q: got %+v", tc.status, tc.body, c)
		}
	}
	if c := judgePage(0, nil, os.ErrDeadlineExceeded); c.OK || c.Problem != "no_answer" {
		t.Errorf("no answer: %+v", c)
	}
	ok := siteCheck{OK: true, Status: 200}
	if c := compareCheck(ok, siteCheck{OK: true, Status: 404}); c.OK || c.Problem != "error_page" {
		t.Errorf("200 to 404 must count as broken: %+v", c)
	}
	if c := compareCheck(siteCheck{OK: true, Status: 401}, siteCheck{OK: true, Status: 401}); !c.OK {
		t.Errorf("a site behind a password stays fine: %+v", c)
	}
}

func TestUpdateThatBreaksTheSiteIsUndone(t *testing.T) {
	rf, pf, home := safeSetup(t)
	env := rf.env
	rec, _ := env.readApp("myapp")
	su, err := env.beginSafeUpdate(context.Background(), rec, "wordpress", "plugins")
	if err != nil {
		t.Fatal(err)
	}
	pdir := env.pointDir("myapp")
	// Stored root-only, with the uploads, sessions and caches left out and no link followed.
	for p, want := range map[string]os.FileMode{filepath.Dir(pdir): 0o700, filepath.Join(pdir, "db", "mydb.sql"): 0o600, filepath.Join(pdir, "point.json"): 0o600} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v, want %o", p, fi, err, want)
		}
	}
	for _, rel := range []string{"public/wp-content/uploads", "public/wp-content/cache", "sessions", ".servernest"} {
		if _, err := os.Lstat(filepath.Join(pdir, "files", rel)); err == nil {
			t.Errorf("%s must not be in the restore point", rel)
		}
	}
	if fi, err := os.Lstat(filepath.Join(pdir, "files", "public", "link")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("a link must be copied as a link: %v %v", fi, err)
	}
	if su.point.Databases[0] != "mydb" || !su.point.Before.OK {
		t.Fatalf("point: %+v", su.point)
	}

	// The "update": new plugin code, a new file, a new upload while it ran, and the site breaks.
	_ = os.WriteFile(filepath.Join(home, "public", "wp-content", "plugins", "p", "p.php"), []byte("plugin-v2"), 0o640)
	_ = os.WriteFile(filepath.Join(home, "public", "new.php"), []byte("new"), 0o640)
	_ = os.WriteFile(filepath.Join(home, "public", "wp-content", "uploads", "2026", "b.jpg"), []byte("upload-b"), 0o640)
	pf.status, pf.body = 500, "There has been a critical error on this website."

	o := env.finishUpdate(context.Background(), rec, su.point, nil, true)
	if o.Result != "undone" || o.After.Problem != "wp_critical" || o.Point != nil || o.DatabaseCopyEnd == nil {
		t.Fatalf("outcome: %+v", o)
	}
	if got := read(t, filepath.Join(home, "public", "wp-content", "plugins", "p", "p.php")); got != "plugin-v1" {
		t.Errorf("plugin not put back: %q", got)
	}
	if _, err := os.Stat(filepath.Join(home, "public", "new.php")); err == nil {
		t.Error("a file the update added must go")
	}
	for rel, want := range map[string]string{"public/wp-content/uploads/2026/a.jpg": "upload-a", "public/wp-content/uploads/2026/b.jpg": "upload-b",
		"sessions/sess_1": "session", ".servernest/database-mydb.env": "DB_USERNAME=mydb\nDB_PASSWORD=s3cret-now\n"} {
		if got := read(t, filepath.Join(home, rel)); got != want {
			t.Errorf("%s: %q, want %q", rel, got, want)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(home, "public", "wp-content", "cache")); err != nil || len(ents) != 0 {
		t.Errorf("the cache must start empty: %v %v", ents, err)
	}
	if l, err := os.Readlink(filepath.Join(home, "public", "link")); err != nil || l != "/etc/passwd" {
		t.Errorf("link: %q %v", l, err)
	}
	// The database was loaded from the point as the app's own login.
	last := rf.stdin[len(rf.stdin)-1]
	if !strings.Contains(last, "--user=mydb") || !strings.Contains(last, "-- current") {
		t.Errorf("database load: %q", last)
	}
	if _, err := os.Stat(pdir); err == nil {
		t.Error("the point is used up after an undo")
	}
}

func TestGoodUpdateIsLeftAlone(t *testing.T) {
	rf, _, home := safeSetup(t)
	rec, _ := rf.env.readApp("myapp")
	su, err := rf.env.beginSafeUpdate(context.Background(), rec, "composer", "update")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, "public", "index.php"), []byte("new"), 0o640)
	o := rf.env.finishUpdate(context.Background(), rec, su.point, nil, true)
	if o.Result != "works" || o.Point == nil {
		t.Fatalf("outcome: %+v", o)
	}
	if read(t, filepath.Join(home, "public", "index.php")) != "new" {
		t.Error("a good update must stay")
	}
}

func TestManualUndoAndIDChecks(t *testing.T) {
	rf, pf, home := safeSetup(t)
	rec, _ := rf.env.readApp("myapp")
	su, err := rf.env.beginSafeUpdate(context.Background(), rec, "composer", "update")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, "public", "index.php"), []byte("broken"), 0o640)
	pf.status = 500
	// Composer finished in the background; the check comes as its own operation, here without auto undo.
	op := func(typ string, p map[string]any) (any, error) {
		b, _ := json.Marshal(p)
		return SafeUpdateActions(rf.env)[typ](context.Background(), &ops.Operation{ID: "op_u", Payload: b})
	}
	out, err := op("app.update.check", map[string]any{"name": "myapp", "id": su.point.ID, "auto_undo": false})
	if err != nil || out.(updateOutcome).Result != "broken" || out.(updateOutcome).Point == nil {
		t.Fatalf("check: %+v %v", out, err)
	}
	for _, bad := range []map[string]any{
		{"name": "myapp", "id": "../../etc"},
		{"name": "../myapp", "id": su.point.ID},
		{"name": "myapp", "id": "20990101T000000-00000000"},
		{"name": "myapp", "id": su.point.ID, "extra": true},
	} {
		if _, err := op("app.update.undo", bad); err == nil {
			t.Errorf("%v must be refused", bad)
		}
	}
	pf.status = 200
	out, err = op("app.update.undo", map[string]any{"name": "myapp", "id": su.point.ID})
	if err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(home, "public", "index.php")) != "old" {
		t.Error("files not put back")
	}
	if out.(map[string]any)["result"] != "undone" {
		t.Errorf("out: %v", out)
	}
	if _, err := op("app.update.undo", map[string]any{"name": "myapp", "id": su.point.ID}); err == nil {
		t.Error("a used point can't be used twice")
	}
}

func TestFailedUndoPutsEverythingBack(t *testing.T) {
	rf, pf, home := safeSetup(t)
	rec, _ := rf.env.readApp("myapp")
	su, err := rf.env.beginSafeUpdate(context.Background(), rec, "wordpress", "core")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, "public", "index.php"), []byte("broken"), 0o640)
	pf.status = 500
	rf.failDB = "-- current" // loading the point's dump fails
	o := rf.env.finishUpdate(context.Background(), rec, su.point, nil, true)
	if o.Result != "undo_failed" || !strings.Contains(o.UndoError, "put back") || o.Point == nil {
		t.Fatalf("outcome: %+v", o)
	}
	if read(t, filepath.Join(home, "public", "index.php")) != "broken" {
		t.Error("the state before the undo must come back")
	}
	if read(t, filepath.Join(home, "public", "wp-content", "uploads", "2026", "a.jpg")) != "upload-a" {
		t.Error("uploads must come back")
	}
	// The point is whole again, so the undo can be tried once more.
	if read(t, filepath.Join(rf.env.pointDir("myapp"), "files", "public", "index.php")) != "old" {
		t.Error("the point's files must be given back")
	}
}

func TestPointLimitsAndAlreadyBrokenSite(t *testing.T) {
	rf, pf, home := safeSetup(t)
	rec, _ := rf.env.readApp("myapp")
	old := maxPointBytes
	maxPointBytes = 10
	_ = os.WriteFile(filepath.Join(home, "public", "big.php"), []byte(strings.Repeat("x", 100)), 0o640)
	_, err := rf.env.beginSafeUpdate(context.Background(), rec, "wordpress", "plugins")
	maxPointBytes = old
	if err == nil || !strings.Contains(err.Error(), "did not run") {
		t.Fatalf("too big: %v", err)
	}
	if _, err := os.Stat(rf.env.pointDir("myapp")); err == nil {
		t.Error("no half point may stay")
	}
	free := freeDiskBytes
	freeDiskBytes = func(string) (uint64, error) { return 1 << 20, nil }
	_, err = rf.env.beginSafeUpdate(context.Background(), rec, "wordpress", "plugins")
	freeDiskBytes = free
	if err == nil || !strings.Contains(err.Error(), "free disk") {
		t.Fatalf("low disk: %v", err)
	}
	// Broken before the update: an undo would not help, so nothing is undone.
	pf.status = 500
	su, err := rf.env.beginSafeUpdate(context.Background(), rec, "wordpress", "plugins")
	if err != nil {
		t.Fatal(err)
	}
	if o := rf.env.finishUpdate(context.Background(), rec, su.point, nil, true); o.Result != "already_broken" {
		t.Fatalf("outcome: %+v", o)
	}
}

func TestSweepUndoPoints(t *testing.T) {
	rf, _, _ := safeSetup(t)
	rec, _ := rf.env.readApp("myapp")
	if _, err := rf.env.beginSafeUpdate(context.Background(), rec, "wordpress", "plugins"); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(rf.f.root, appsDir, undoDirName)
	_ = os.Mkdir(filepath.Join(root, "gone-app"), 0o700)
	_ = os.Mkdir(filepath.Join(root, "myapp.new-20200101T000000-abcdabcd"), 0o700)
	_ = os.Mkdir(filepath.Join(root, "junk"), 0o700)
	_ = os.Mkdir(filepath.Join(root, "gone-app.undo-"+time.Now().UTC().Format(timeStamp)+"-1"), 0o700)
	_ = os.Mkdir(filepath.Join(root, "myapp.undo-"+time.Now().UTC().Format(timeStamp)+"-2"), 0o700)
	SweepUndoPoints(rf.env, time.Now())
	ents, _ := os.ReadDir(root)
	if len(ents) != 2 || ents[0].Name() != "myapp" || !strings.HasPrefix(ents[1].Name(), "myapp.undo-") {
		t.Fatalf("left: %v", ents)
	}
	SweepUndoPoints(rf.env, time.Now().Add(undoKeep+time.Hour))
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Fatalf("an expired point and old database copies must go: %v", ents)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

const goodDump = "-- MariaDB dump\nCREATE TABLE t (id int);\n-- Dump completed on 2026-11-08  1:00:00\n"

type restoreFake struct {
	f      *fakeSys
	env    *AppEnv
	r      *resticFake
	stdin  []string // what mariadb read, with its arguments
	envs   [][]string
	failDB string // a mariadb call whose stdin contains this fails
	dump   string
	tree   func(appDir string)
}

func restoreSetup(t *testing.T) *restoreFake {
	t.Helper()
	free := freeDiskBytes
	freeDiskBytes = func(string) (uint64, error) { return 1 << 40, nil }
	t.Cleanup(func() { freeDiskBytes = free })
	f, env := newFakeSys(t, true, true)
	withSQL(f, env, true)
	r := withRestic(f, env)
	rf := &restoreFake{f: f, env: env, r: r, dump: goodDump}
	inner := env.RunEnv
	env.RunEnv = func(ctx context.Context, e []string, name string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "snapshots" && strings.Contains(strings.Join(args, " "), "--latest") {
			r.calls = append(r.calls, "restic "+strings.Join(args, " "))
			return `[{"id":"` + strings.Repeat("ab", 32) + `","time":"` + time.Now().Add(time.Hour).Format(time.RFC3339) + `"}]`, nil
		}
		if len(args) > 0 && args[0] == "stats" {
			return `{"total_size":1024,"total_file_count":3}`, nil
		}
		if len(args) > 0 && args[0] == "restore" {
			target := ""
			for i, a := range args {
				if a == "--target" {
					target = args[i+1]
				}
			}
			appDir := filepath.Join(target, appsDir, "myapp")
			if rf.tree != nil {
				rf.tree(appDir)
			} else {
				_ = os.MkdirAll(filepath.Join(appDir, "public"), 0o750)
				_ = os.WriteFile(filepath.Join(appDir, "public", "index.php"), []byte("restored"), 0o640)
			}
			dumps := filepath.Join(target, env.backupFile("dumps"))
			_ = os.MkdirAll(dumps, 0o700)
			if rf.dump != "" {
				_ = os.WriteFile(filepath.Join(dumps, "mydb.sql"), []byte(rf.dump), 0o600)
			}
		}
		return inner(ctx, e, name, args...)
	}
	env.RunStdin = func(_ context.Context, e []string, stdin io.Reader, name string, args ...string) (string, error) {
		b, _ := io.ReadAll(stdin)
		rf.stdin = append(rf.stdin, name+" "+strings.Join(args, " ")+"\n"+string(b))
		rf.envs = append(rf.envs, e)
		if rf.failDB != "" && strings.Contains(string(b), rf.failDB) {
			return "ERROR 1044 (42000) at line 2: Access denied", errors.New("exit 1")
		}
		return "", nil
	}
	envRun := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "mariadb-dump" {
			for _, a := range args {
				if p, ok := strings.CutPrefix(a, "--result-file="); ok {
					_ = os.WriteFile(p, []byte("-- current\n"+goodDump), 0o600)
				}
			}
		}
		return envRun(ctx, name, args...)
	}
	// backups configured, one app with a database and its password file
	_ = os.MkdirAll(env.backupDir(), 0o700)
	_ = writeAtomic(env.backupFile("config.json"), `{"endpoint":"https://s3.example.com","bucket":"b1b","prefix":"p","access_key_id":"AKIA"}`, 0o600)
	newApp(t, env, "myapp")
	home := filepath.Join(f.root, appsDir, "myapp")
	_ = os.MkdirAll(filepath.Join(home, ".servernest"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".servernest", "database-mydb.env"), []byte("DB_USERNAME=mydb\nDB_PASSWORD=s3cret-now\n"), 0o600)
	_ = os.WriteFile(filepath.Join(home, "public", "index.php"), []byte("old"), 0o640)
	_ = os.MkdirAll(filepath.Join(env.StateDir, "databases"), 0o700)
	b, _ := json.Marshal(dbRecord{Name: "mydb", App: "myapp"})
	_ = os.WriteFile(env.dbRecordPath("mydb"), b, 0o600)
	return rf
}

func restoreOp(snapshot, app string, files bool, db string) *ops.Operation {
	b, _ := json.Marshal(map[string]any{"snapshot": snapshot, "app": app, "files": files, "database": db})
	return &ops.Operation{ID: "op_r", Payload: b}
}

func (rf *restoreFake) run(t *testing.T, op *ops.Operation) (any, error) {
	t.Helper()
	return BackupActions(rf.env)["backup.restore"](context.Background(), op)
}

const snap = "abcdef12"

func TestRestoreValidation(t *testing.T) {
	rf := restoreSetup(t)
	other, _ := json.Marshal(dbRecord{Name: "theirs", App: "someone"})
	_ = os.WriteFile(rf.env.dbRecordPath("theirs"), other, 0o600)
	for name, op := range map[string]*ops.Operation{
		"short":      restoreOp("abc", "myapp", true, ""),
		"upper":      restoreOp("ABCDEF12", "myapp", true, ""),
		"flag":       restoreOp("--target=/etc", "myapp", true, ""),
		"app path":   restoreOp(snap, "../etc", true, ""),
		"app shape":  restoreOp(snap, "myapp/..", true, ""),
		"nothing":    restoreOp(snap, "myapp", false, ""),
		"unknown":    restoreOp(snap, "ghost", true, ""),
		"bad db":     restoreOp(snap, "myapp", false, "my;db"),
		"reserved":   restoreOp(snap, "myapp", false, "mysql"),
		"other app":  restoreOp(snap, "myapp", false, "theirs"),
		"no db":      restoreOp(snap, "myapp", false, "nodb"),
		"unexpected": {Payload: json.RawMessage(`{"snapshot":"abcdef12","app":"myapp","files":true,"database":"","x":1}`)},
	} {
		if _, err := rf.run(t, op); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if len(rf.stdin) != 0 || len(rf.r.calls) != 0 {
		t.Errorf("refused requests must do nothing: %v %v", rf.stdin, rf.r.calls)
	}
}

func TestRestoreFilesAndDatabase(t *testing.T) {
	rf := restoreSetup(t)
	out, err := rf.run(t, restoreOp(snap, "myapp", true, "mydb"))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["app"] != "myapp" {
		t.Errorf("result: %v", out)
	}
	if got := rf.f.read(t, appsDir+"/myapp/public/index.php"); got != "restored" {
		t.Errorf("file not restored: %q", got)
	}
	// Passwords stay current even though the restored tree has none.
	if got := rf.f.read(t, appsDir+"/myapp/.servernest/database-mydb.env"); !strings.Contains(got, "s3cret-now") {
		t.Errorf("current passwords were lost: %q", got)
	}
	// tmp and sessions are left out of backups and must exist again.
	for _, d := range []string{"tmp", "sessions"} {
		if !rf.f.exists(appsDir + "/myapp/" + d) {
			t.Errorf("%s missing", d)
		}
	}
	// The import runs as the app's own database user, with the password only in the environment.
	if len(rf.stdin) != 2 {
		t.Fatalf("mariadb calls: %v", rf.stdin)
	}
	imp := rf.stdin[1]
	for _, want := range []string{"--no-defaults", "--binary-mode", "--user=mydb", " mydb\n", "CREATE TABLE t"} {
		if !strings.Contains(imp, want) {
			t.Errorf("import lacks %q: %s", want, imp)
		}
	}
	if strings.Contains(imp, "s3cret") {
		t.Error("password in argv or dump")
	}
	if !strings.Contains(strings.Join(rf.envs[1], " "), "MYSQL_PWD=s3cret-now") {
		t.Error("password not in the environment")
	}
	// Safety copy kept, root-only; staging gone.
	ents, _ := os.ReadDir(filepath.Join(rf.f.root, appsDir, restoreDirName))
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), "safety-") {
		t.Fatalf("work folder: %v", ents)
	}
	job := filepath.Join(rf.f.root, appsDir, restoreDirName, ents[0].Name())
	if _, err := os.Stat(filepath.Join(job, "safety", "files", "public", "index.php")); err != nil {
		t.Error("no safety copy of the files")
	}
	if _, err := os.Stat(filepath.Join(job, "safety", "database-mydb.sql")); err != nil {
		t.Error("no safety dump")
	}
	if _, err := os.Stat(filepath.Join(job, "staging")); !errors.Is(err, os.ErrNotExist) {
		t.Error("staging was left behind")
	}
	fi, _ := os.Stat(filepath.Join(rf.f.root, appsDir, restoreDirName))
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("work folder mode %o", fi.Mode().Perm())
	}
}

func TestRestoreRollsBackWhenDatabaseImportFails(t *testing.T) {
	rf := restoreSetup(t)
	rf.dump = "-- RESTORED\n" + goodDump
	rf.failDB = "-- RESTORED" // only the restored dump, not the safety copy
	_, err := rf.run(t, restoreOp(snap, "myapp", true, "mydb"))
	if err == nil || !strings.Contains(err.Error(), "put back") || strings.Contains(err.Error(), "NOT") {
		t.Fatalf("want a clean rollback, got %v", err)
	}
	if got := rf.f.read(t, appsDir+"/myapp/public/index.php"); got != "old" {
		t.Errorf("old files not back: %q", got)
	}
	if !strings.Contains(rf.stdin[len(rf.stdin)-1], "-- current") {
		t.Errorf("safety dump was not re-imported: %v", rf.stdin)
	}
	ents, _ := os.ReadDir(filepath.Join(rf.f.root, appsDir, restoreDirName))
	if len(ents) != 0 {
		t.Errorf("work folder left behind after a clean rollback: %v", ents)
	}
}

func TestRestoreStopsBeforeSwapOnBadDump(t *testing.T) {
	rf := restoreSetup(t)
	rf.dump = "-- truncated\n"
	if _, err := rf.run(t, restoreOp(snap, "myapp", true, "mydb")); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Fatalf("got %v", err)
	}
	if got := rf.f.read(t, appsDir+"/myapp/public/index.php"); got != "old" {
		t.Errorf("files changed: %q", got)
	}
	if len(rf.stdin) != 0 {
		t.Errorf("mariadb was run: %v", rf.stdin)
	}
}

func TestRestoreDoesNotFollowSymlinks(t *testing.T) {
	rf := restoreSetup(t)
	outside := filepath.Join(rf.f.root, "outside")
	_ = os.WriteFile(outside, []byte("secret"), 0o640)
	rf.tree = func(appDir string) {
		_ = os.MkdirAll(filepath.Join(appDir, "public"), 0o750)
		_ = os.WriteFile(filepath.Join(appDir, "public", "index.php"), []byte("restored"), 0o640)
		_ = os.Symlink(outside, filepath.Join(appDir, "public", "out"))
		_ = os.Symlink("..", filepath.Join(appDir, "up"))
		_ = os.WriteFile(filepath.Join(appDir, "suid"), nil, 0o755)
		_ = os.Chmod(filepath.Join(appDir, "suid"), 0o755|os.ModeSetuid)
	}
	if _, err := rf.run(t, restoreOp(snap, "myapp", true, "")); err != nil {
		t.Fatal(err)
	}
	// The link stayed a link and its target did not change.
	home := filepath.Join(rf.f.root, appsDir, "myapp")
	if fi, _ := os.Lstat(filepath.Join(home, "public", "out")); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced")
	}
	if b, _ := os.ReadFile(outside); string(b) != "secret" {
		t.Error("target changed")
	}
	if fi, _ := os.Lstat(filepath.Join(home, "suid")); fi.Mode()&os.ModeSetuid != 0 {
		t.Error("setuid bit survived")
	}
}

func TestRestoreRefusesSymlinkAppAndConfigTricks(t *testing.T) {
	t.Run("app folder is a link", func(t *testing.T) {
		rf := restoreSetup(t)
		rf.tree = func(appDir string) {
			_ = os.MkdirAll(filepath.Dir(appDir), 0o750)
			_ = os.Symlink("/etc", appDir)
		}
		if _, err := rf.run(t, restoreOp(snap, "myapp", true, "")); err == nil || !strings.Contains(err.Error(), "no files") {
			t.Fatalf("got %v", err)
		}
		if rf.f.read(t, appsDir+"/myapp/public/index.php") != "old" {
			t.Error("files changed")
		}
	})
	t.Run(".servernest in the restore point is a link", func(t *testing.T) {
		rf := restoreSetup(t)
		rf.tree = func(appDir string) {
			_ = os.MkdirAll(appDir, 0o750)
			_ = os.Symlink("/etc", filepath.Join(appDir, ".servernest"))
		}
		if _, err := rf.run(t, restoreOp(snap, "myapp", true, "")); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("current config has a link: not copied", func(t *testing.T) {
		rf := restoreSetup(t)
		home := filepath.Join(rf.f.root, appsDir, "myapp")
		outside := filepath.Join(rf.f.root, "shadow")
		_ = os.WriteFile(outside, []byte("root-only"), 0o600)
		_ = os.Symlink(outside, filepath.Join(home, ".servernest", "redis.env"))
		if _, err := rf.run(t, restoreOp(snap, "myapp", true, "")); err != nil {
			t.Fatal(err)
		}
		if rf.f.exists(appsDir + "/myapp/.servernest/redis.env") {
			t.Error("a link in the app's config was followed")
		}
	})
}

func TestRestoreRefusesLowDiskAndConcurrentTasks(t *testing.T) {
	rf := restoreSetup(t)
	freeDiskBytes = func(string) (uint64, error) { return 1 << 20, nil }
	if _, err := rf.run(t, restoreOp(snap, "myapp", true, "")); err == nil || !strings.Contains(err.Error(), "free disk") {
		t.Fatalf("got %v", err)
	}
	freeDiskBytes = func(string) (uint64, error) { return 1 << 40, nil }
	backupTask.Lock()
	defer backupTask.Unlock()
	if _, err := rf.run(t, restoreOp(snap, "myapp", true, "")); !errors.Is(err, errBackupBusy) {
		t.Fatalf("got %v", err)
	}
	if _, err := BackupActions(rf.env)["backup.restore.test"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); !errors.Is(err, errBackupBusy) {
		t.Fatalf("got %v", err)
	}
}

func TestPruneKeepsOnlyRecentSafetyCopies(t *testing.T) {
	rf := restoreSetup(t)
	root := filepath.Join(rf.f.root, appsDir, restoreDirName)
	_ = os.MkdirAll(root, 0o700)
	old := "safety-" + time.Now().UTC().Add(-100*time.Hour).Format(timeStamp) + "-1"
	recent := "safety-" + time.Now().UTC().Add(-time.Hour).Format(timeStamp) + "-2"
	for _, d := range []string{old, recent, "test-999"} {
		_ = os.Mkdir(filepath.Join(root, d), 0o700)
	}
	rf.env.pruneRestoreJobs("", false)
	ents, _ := os.ReadDir(root)
	if len(ents) != 1 || ents[0].Name() != recent {
		t.Errorf("after prune: %v", ents)
	}
}

func TestRestoreTestPassesAndAlwaysCleansUp(t *testing.T) {
	rf := restoreSetup(t)
	out, err := BackupActions(rf.env)["backup.restore.test"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["files"].(int64) == 0 || m["databases"] != 1 || m["databases_checked"] != 1 || m["apps"] != 1 {
		t.Errorf("result: %v", m)
	}
	calls := strings.Join(rf.r.calls, "\n")
	if !strings.Contains(calls, "restic check --read-data-subset=5%") {
		t.Errorf("no check: %s", calls)
	}
	assertNoTestDir(t, rf)
}

func TestRestoreTestFailuresReportAndCleanUp(t *testing.T) {
	for _, tc := range []struct{ name, want, dump string }{
		{"empty dump", "not usable", " "},
		{"cut-off dump", "not usable", "-- cut off\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rf := restoreSetup(t)
			rf.dump = tc.dump
			_, err := BackupActions(rf.env)["backup.restore.test"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
			assertNoTestDir(t, rf)
		})
	}
	t.Run("restic check fails", func(t *testing.T) {
		rf := restoreSetup(t)
		rf.r.fail = "restic check"
		_, err := BackupActions(rf.env)["backup.restore.test"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
		if err == nil || !strings.Contains(err.Error(), "check failed") {
			t.Fatalf("got %v", err)
		}
		assertNoTestDir(t, rf)
	})
	t.Run("not enough disk", func(t *testing.T) {
		rf := restoreSetup(t)
		freeDiskBytes = func(string) (uint64, error) { return 100, nil }
		_, err := BackupActions(rf.env)["backup.restore.test"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
		if err == nil || !strings.Contains(err.Error(), "free disk") {
			t.Fatalf("got %v", err)
		}
		assertNoTestDir(t, rf)
	})
}

func assertNoTestDir(t *testing.T, rf *restoreFake) {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Join(rf.f.root, appsDir, restoreDirName))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "test-") {
			t.Errorf("temp folder left behind: %s", e.Name())
		}
	}
}

// TestRestoreMySQLClientGuards: a backup restore and its roll-back load dumps with the same client
// guards as a dump import: --no-defaults first, client commands off, LOAD DATA LOCAL off, and the
// sandbox where the client has it (servernest.io#520).
func TestRestoreMySQLClientGuards(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sandbox bool
		want    []string
	}{
		{"client with sandbox", true, []string{"--no-defaults", "--binary-mode", "--local-infile=0", "--sandbox", "--system-command=OFF"}},
		{"older client", false, []string{"--no-defaults", "--binary-mode", "--local-infile=0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var argv [][]string
			e := &AppEnv{
				StateDir: t.TempDir(),
				Run: func(_ context.Context, _ string, args ...string) (string, error) {
					if !tc.sandbox && len(args) == 3 && args[2] == "--version" {
						return "", errors.New("unknown option")
					}
					return "", nil
				},
				RunStdin: func(_ context.Context, _ []string, _ io.Reader, _ string, args ...string) (string, error) {
					argv = append(argv, args)
					return "", nil
				},
			}
			if err := e.mariadbAsApp(context.Background(), "mydb", "mydb", "pw", strings.NewReader("SELECT 1;\n")); err != nil {
				t.Fatal(err)
			}
			if err := e.mariadbAsRoot(context.Background(), "mydb", strings.NewReader("SELECT 1;\n")); err != nil {
				t.Fatal(err)
			}
			if len(argv) != 2 {
				t.Fatalf("client calls: %v", argv)
			}
			for i, args := range argv {
				if len(args) < len(tc.want) || !reflect.DeepEqual(args[:len(tc.want)], tc.want) {
					t.Errorf("call %d: argv %v must start with %v", i, args, tc.want)
				}
				if !tc.sandbox && slices.Contains(args, "--sandbox") {
					t.Errorf("call %d: --sandbox passed to a client that lacks it: %v", i, args)
				}
			}
		})
	}
}

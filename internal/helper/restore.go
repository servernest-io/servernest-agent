// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Restores put one app's files and/or its database back from a restore point,
// in place, and a restore test proves that the newest restore point can be read.
//
// Order of a restore: fetch into a root-only staging folder, check it, save the
// current state, swap the folder with a rename, then import the database. If a
// step fails after the swap, the old folder and database are put back.
//
// The database import runs as the app's OWN MariaDB user, so MariaDB itself
// refuses anything outside that one database: USE of another database, CREATE
// DATABASE, GRANT, SELECT INTO OUTFILE, or objects owned by another user. That
// holds even if a dump was tampered with. Filtering dump text can be fooled,
// so it is not used. `--binary-mode` turns off the mariadb client's own commands
// (like `\!`, which would run a shell as root), and `--no-defaults` keeps
// root's client settings out of it.

const (
	restoreDirName  = ".servernest-restore" // inside /srv/apps, so renames stay on one filesystem
	safetyKeep      = 72 * time.Hour
	minFreeBytes    = uint64(1) << 30
	restoreTestPart = "5%" // of the stored data read back by `restic check`
	dumpTrailer     = "-- Dump completed"
	maxConfigFile   = 1 << 20
	maxConfigFiles  = 100
	timeStamp       = "20060102T150405"
)

var (
	snapshotIDRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	charsetRe    = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	configNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

	// backupTask allows one backup, restore or restore test at a time on this server.
	backupTask sync.Mutex

	// freeDiskBytes is replaced in tests.
	freeDiskBytes = func(path string) (uint64, error) {
		var st syscall.Statfs_t
		if err := syscall.Statfs(path, &st); err != nil {
			return 0, err
		}
		return st.Bavail * uint64(st.Bsize), nil
	}
)

var errBackupBusy = errors.New("another backup task is running on this server; try again when it has finished")

// ExecStdin runs a command with extra environment and a stream on standard input
// (a dump can be far larger than memory).
type ExecStdin func(ctx context.Context, env []string, stdin io.Reader, name string, args ...string) (string, error)

// SystemExecStdin is the real ExecStdin. It returns the end of the output on failure.
func SystemExecStdin(ctx context.Context, env []string, stdin io.Reader, name string, args ...string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd.Env = append([]string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}, env...)
	cmd.Stdin = stdin
	contain(cmd) // servernest.io#520
	var out bytes.Buffer
	c := &capped{b: &out, max: 64 << 10}
	cmd.Stdout, cmd.Stderr = c, c
	err := runContained(ctx, cmd)
	return out.String(), err
}

func (e *AppEnv) runStdin(ctx context.Context, env []string, stdin io.Reader, name string, args ...string) (string, error) {
	if e.RunStdin != nil {
		return e.RunStdin(ctx, env, stdin, name, args...)
	}
	return SystemExecStdin(ctx, env, stdin, name, args...)
}

// restoreRoot makes the root-only working folder and refuses anything but a real directory there.
func (e *AppEnv) restoreRoot() (string, error) {
	dir := e.path(filepath.Join(appsDir, restoreDirName))
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", errors.New("the restore folder on the server is not a folder")
	}
	return dir, os.Chmod(dir, 0o700)
}

func checkFree(dir string, need uint64) error {
	free, err := freeDiskBytes(dir)
	if err != nil {
		return errors.New("could not check the free disk space")
	}
	if free < need {
		return fmt.Errorf("not enough free disk space: %d MB free, at least %d MB needed", free>>20, need>>20)
	}
	return nil
}

func deviceOf(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}

func sameDevice(a, b os.FileInfo) bool {
	x, ok1 := deviceOf(a)
	y, ok2 := deviceOf(b)
	return ok1 && ok2 && x == y
}

// pruneRestoreJobs removes work folders. Safety copies older than safetyKeep go
// always; keep names the one job that must stay ("" keeps every recent copy).
func (e *AppEnv) pruneRestoreJobs(keep string, removeRecent bool) {
	dir := e.path(filepath.Join(appsDir, restoreDirName))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, ent := range ents {
		name := ent.Name()
		if name == keep {
			continue
		}
		p := filepath.Join(dir, name)
		stamp, ok := strings.CutPrefix(name, "safety-")
		if !ok {
			_ = os.RemoveAll(p) // an interrupted test or staging folder
			continue
		}
		at, err := time.Parse(timeStamp, strings.SplitN(stamp, "-", 2)[0])
		if err != nil || removeRecent || now.Sub(at) > safetyKeep {
			_ = os.RemoveAll(p)
		}
	}
}

// normalizeTree gives every entry the app's owner without following links and
// drops special bits and special files. A restored tree never makes anything setuid.
func normalizeTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		m := fi.Mode()
		switch {
		case m&os.ModeSymlink != 0:
			return os.Lchown(p, uid, gid) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
		case m.IsDir() || m.IsRegular():
			if err := os.Lchown(p, uid, gid); err != nil { // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
				return err
			}
			if m&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				return os.Chmod(p, m.Perm()) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
			}
			return nil
		default: // devices, pipes and sockets have no place in an app folder
			return os.Remove(p) // #nosec G122 -- root-only staging folder no other user can write to while this runs; links are never followed
		}
	})
}

// copyAppConfig puts the CURRENT .servernest folder (database and Redis
// passwords) into the restored tree, so passwords changed since the backup keep working.
// The folder belongs to the app user, so os.Root and no-follow opens stop a link from
// making root read something else.
func copyAppConfig(home, staged string, uid, gid int) error {
	dest := filepath.Join(staged, ".servernest")
	if fi, err := os.Lstat(dest); err == nil && !fi.IsDir() {
		return errors.New("the restore point has an unsafe .servernest entry")
	}
	if err := os.RemoveAll(dest); err != nil {
		return err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer root.Close()
	fi, err := root.Lstat(".servernest")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.IsDir() {
		return nil
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return err
	}
	if err := os.Lchown(dest, uid, gid); err != nil {
		return err
	}
	ents, err := fs.ReadDir(root.FS(), ".servernest")
	if err != nil {
		return err
	}
	if len(ents) > maxConfigFiles {
		ents = ents[:maxConfigFiles]
	}
	for _, ent := range ents {
		if !ent.Type().IsRegular() || !configNameRe.MatchString(ent.Name()) {
			continue
		}
		b, mode, err := readNoFollow(root, ".servernest/"+ent.Name())
		if err != nil {
			continue // a link or a file swapped while we looked: not copied
		}
		to := filepath.Join(dest, ent.Name())
		if err := os.WriteFile(to, b, 0o600); err != nil {
			return err
		}
		if err := os.Lchown(to, uid, gid); err != nil {
			return err
		}
		if err := os.Chmod(to, mode.Perm()); err != nil {
			return err
		}
	}
	return nil
}

func readNoFollow(root *os.Root, rel string) ([]byte, os.FileMode, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxConfigFile {
		return nil, 0, errors.New("not a plain file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigFile))
	return b, fi.Mode(), err
}

// dbPassword reads the app's current database password from its credentials file.
func dbPassword(home, db string) (string, error) {
	missing := errors.New("the password file of this database is missing or damaged, so it can't be restored; change the database password first")
	root, err := os.OpenRoot(home)
	if err != nil {
		return "", missing
	}
	defer root.Close()
	b, _, err := readNoFollow(root, ".servernest/database-"+db+".env")
	if err != nil {
		return "", missing
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "DB_PASSWORD="); ok && v != "" && !strings.ContainsAny(v, "\x00\r") {
			return v, nil
		}
	}
	return "", missing
}

// checkDump is true for a complete dump: a plain file, not empty, with the closing line.
func checkDump(path string) (int64, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, errors.New("the dump is missing")
	}
	if fi.Size() == 0 {
		return 0, errors.New("the dump is empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	tail := make([]byte, 256)
	off := fi.Size() - int64(len(tail))
	if off < 0 {
		off = 0
	}
	n, err := f.ReadAt(tail, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	if !bytes.Contains(tail[:n], []byte(dumpTrailer)) && !bytes.Contains(tail[:n], []byte(pgDumpTrailer)) {
		return 0, errors.New("the dump is not complete")
	}
	return fi.Size(), nil
}

// withoutSandboxLine hides the first line of newer dumps (`/*M!999999\- enable the sandbox mode */`):
// it is a client command, which --binary-mode refuses, and --binary-mode already gives the same protection.
func withoutSandboxLine(r io.Reader) io.Reader {
	br := bufio.NewReaderSize(r, 1<<16)
	head, _ := br.Peek(14)
	if bytes.HasPrefix(head, []byte(`/*M!999999\-`)) {
		_, _ = br.ReadString('\n')
	}
	return br
}

// mysqlLoadGuards are the first client flags for every dump load, as for a dump import
// (mysqlLoadGuarded): no option file (--no-defaults comes first, so none can turn the guards back
// off), no client commands, no LOAD DATA LOCAL reading this server's files, and the sandbox where
// the client has it (servernest.io#520).
func mysqlLoadGuards(sandbox []string) []string {
	return append([]string{"--no-defaults", "--binary-mode", "--local-infile=0"}, sandbox...)
}

func (e *AppEnv) mariadbAsApp(ctx context.Context, db, user, password string, stdin io.Reader) error {
	args := append(mysqlLoadGuards(e.mysqlSandbox(ctx)), "--batch", "--skip-column-names", "--max-allowed-packet=1G", "--user="+user, db)
	out, err := e.runStdin(ctx, []string{"MYSQL_PWD=" + password}, stdin, e.dbEngine().Client, args...)
	if err != nil {
		return errors.New(scrubSecret(lastLine(out, err)))
	}
	return nil
}

func (e *AppEnv) dbCharset(ctx context.Context, db string) (string, string, error) {
	out, err := e.RunInput(ctx, "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db+"';\n",
		e.dbEngine().Client, "--batch", "--skip-column-names")
	if err != nil {
		return "", "", errors.New(scrubSecret(lastLine(out, err)))
	}
	f := strings.Fields(out)
	if len(f) == 2 && charsetRe.MatchString(f[0]) && charsetRe.MatchString(f[1]) {
		return f[0], f[1], nil
	}
	return "utf8mb4", "utf8mb4_unicode_ci", nil
}

// replaceDB empties the database, so tables and routines newer than the dump
// don't stay behind, and imports the dump. Grants are by name and survive DROP DATABASE.
func (e *AppEnv) replaceDB(ctx context.Context, db, charset, collation, dump string, load func(io.Reader) error) error {
	if err := e.sql(ctx, "DROP DATABASE IF EXISTS `"+db+"`;\nCREATE DATABASE `"+db+"` CHARACTER SET "+charset+" COLLATE "+collation+";"); err != nil {
		return err
	}
	f, err := os.Open(dump)
	if err != nil {
		return err
	}
	defer f.Close()
	return load(withoutSandboxLine(f))
}

// mariadbAsRoot loads the safety dump made moments ago from this same database. It runs
// as root because objects owned by another user can only be recreated that way; a restore
// from a backup always runs as the app's own user.
func (e *AppEnv) mariadbAsRoot(ctx context.Context, db string, stdin io.Reader) error {
	args := append(mysqlLoadGuards(e.mysqlSandbox(ctx)), "--batch", "--skip-column-names", "--max-allowed-packet=1G",
		"--one-database", "--user=root", db)
	out, err := e.runStdin(ctx, nil, stdin, e.dbEngine().Client, args...)
	if err != nil {
		return errors.New(scrubSecret(lastLine(out, err)))
	}
	return nil
}

func (e *AppEnv) readAppDB(app, db string) (dbRecord, error) {
	var r dbRecord
	b, err := os.ReadFile(e.dbRecordPath(db))
	if err != nil || json.Unmarshal(b, &r) != nil || r.Name != db || !validDBName(r.owner()) {
		return r, errors.New("ServerNest has no database with this name on this server")
	}
	if r.App != app {
		return r, errors.New("this database does not belong to this app")
	}
	return r, nil
}

func (e *AppEnv) composerBusy(ctx context.Context, app string) bool {
	// A finished run stays "active (exited)" so its result can be read; only a run still working counts.
	return composerRunning(e.unitProps(ctx, composerUnit(app), "ActiveState", "SubState"))
}

func (e *AppEnv) backupRestore(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Snapshot string `json:"snapshot"`
		App      string `json:"app"`
		Files    bool   `json:"files"`
		Database string `json:"database"`
		Target   string `json:"target"` // "" (main place) or "copy"
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !snapshotIDRe.MatchString(p.Snapshot) {
		return nil, errors.New("invalid restore point")
	}
	if !validTarget(p.Target) {
		return nil, errors.New("invalid storage place")
	}
	if !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app")
	}
	if !p.Files && p.Database == "" {
		return nil, errors.New("choose what to restore")
	}
	rec, err := e.readApp(p.App)
	if err != nil {
		return nil, err
	}
	var dbRec dbRecord
	if p.Database != "" {
		if !validDBName(p.Database) {
			return nil, errors.New("unknown database")
		}
		if dbRec, err = e.readAppDB(p.App, p.Database); err != nil {
			return nil, err
		}
	}
	if !backupTask.TryLock() {
		return nil, errBackupBusy
	}
	defer backupTask.Unlock()
	if e.composerBusy(ctx, p.App) {
		return nil, errors.New("Composer is running for this app; wait until it has finished")
	}
	cfg, err := e.loadBackupConfig(p.Target)
	if err != nil {
		return nil, err
	}
	uid, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return nil, fmt.Errorf("the app's Linux user is missing: %v", err)
	}
	home := e.path(filepath.Join(appsDir, p.App))
	homeInfo, err := os.Lstat(home)
	if err != nil || !homeInfo.IsDir() {
		return nil, errors.New("the app folder is missing on the server")
	}
	started := time.Now()

	root, err := e.restoreRoot()
	if err != nil {
		return nil, err
	}
	e.pruneRestoreJobs("", false)
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !sameDevice(homeInfo, rootInfo) {
		return nil, errors.New("the app folder is on a different disk than the restore folder; restore it by hand")
	}
	// A rough first check. If the restore point is much bigger, restic fails cleanly and nothing changes.
	need := minFreeBytes
	if p.Files {
		mb, _, _ := diskUse(ctx, home)
		need += uint64(mb) * (1 << 20) * 3 / 2 // #nosec G115 -- disk and file sizes, never negative and far below the type limit
	}
	if err := checkFree(root, need); err != nil {
		return nil, err
	}

	job, err := os.MkdirTemp(root, "safety-"+started.UTC().Format(timeStamp)+"-*")
	if err != nil {
		return nil, err
	}
	keepJob := false
	defer func() {
		if !keepJob {
			_ = os.RemoveAll(job)
		}
	}()
	staging := filepath.Join(job, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		return nil, err
	}

	dumps := e.backupFile("dumps")
	args := []string{"restore", p.Snapshot, "--target", staging, "--no-lock"}
	if p.Files {
		args = append(args, "--include", filepath.Join(appsDir, p.App))
	}
	if p.Database != "" {
		args = append(args, "--include", filepath.Join(dumps, p.Database+".sql"))
	}
	if out, err := e.restic(ctx, cfg, args...); err != nil {
		return nil, fmt.Errorf("could not fetch the restore point: %s", scrubSecret(lastLine(out, err)))
	}

	// Check everything before anything is touched.
	staged := ""
	if p.Files {
		staged = filepath.Join(staging, appsDir, p.App)
		fi, err := os.Lstat(staged)
		if err != nil || !fi.IsDir() {
			return nil, errors.New("this restore point has no files for this app")
		}
		if !sameDevice(fi, homeInfo) {
			return nil, errors.New("the restored files landed on a different disk")
		}
	}
	var dbs []putBackDB
	if p.Database != "" {
		dumpFile := filepath.Join(staging, dumps, p.Database+".sql")
		if _, err := checkDump(dumpFile); err != nil {
			return nil, errors.New("this restore point has no usable dump of this database: " + err.Error())
		}
		dbs = append(dbs, putBackDB{rec: dbRec, dump: dumpFile})
	}
	keep, err := e.putBack(ctx, &putBack{rec: rec, uid: uid, gid: gid, home: home, homeInfo: homeInfo,
		job: job, staged: staged, dbs: dbs, what: "restore", fill: []string{"tmp", "sessions"}})
	keepJob = keep
	if err != nil {
		return nil, err
	}
	_ = os.RemoveAll(staging)
	e.pruneRestoreJobs(filepath.Base(job), true)
	return map[string]any{
		"snapshot": p.Snapshot, "app": p.App, "files": p.Files, "database": p.Database,
		"seconds": int(time.Since(started).Seconds()), "safety_copy_until": started.Add(safetyKeep).UTC(),
	}, nil
}

// putBackDB is one database to load from a dump.
type putBackDB struct {
	rec  dbRecord
	dump string
	// Filled in by putBack.
	password, charset, collation, safety string
}

// putBack describes one swap: a prepared app folder and/or database dumps that
// replace the live ones. Restores from a backup and update undos both use it.
type putBack struct {
	rec      appRecord
	uid, gid int
	home     string
	homeInfo os.FileInfo
	job      string   // root-only work folder on the app's disk; the safety copy goes here
	staged   string   // the new app folder; "" leaves the files alone
	fill     []string // folders (relative) made empty in the new folder if it has none
	keep     []string // folders (relative) moved from the live folder into the new one
	dbs      []putBackDB
	what     string // "restore" or "undo", for messages
}

// putBack checks and prepares everything, saves the current state into the job
// folder, swaps the folder with renames and loads the dumps. If a step fails
// after the swap, the old folder and databases are put back. keepJob is true
// when the job folder holds a safety copy that must stay.
func (e *AppEnv) putBack(ctx context.Context, s *putBack) (keepJob bool, err error) {
	pg := func(d *putBackDB) bool { return d.rec.postgres() }
	for i := range s.dbs {
		d := &s.dbs[i]
		size, err := checkDump(d.dump)
		if err != nil {
			return false, fmt.Errorf("the saved copy of the database %s is not usable: %v", d.rec.Name, err)
		}
		if err := checkFree(s.job, minFreeBytes+uint64(size)*2); err != nil { // #nosec G115 -- disk and file sizes, never negative and far below the type limit
			return false, err
		}
		if d.password, err = dbPassword(s.home, d.rec.Name); err != nil {
			return false, err
		}
		if pg(d) {
			if err := pgDumpSafe(d.dump); err != nil {
				return false, err
			}
			if err := e.pgAsApp(ctx, s.uid, s.gid, d.rec.Name, d.rec.owner(), d.password, strings.NewReader("SELECT 1;\n")); err != nil {
				return false, errors.New("could not log in to this database with its own password: " + err.Error())
			}
		} else {
			if err := e.mariadbAsApp(ctx, d.rec.Name, d.rec.owner(), d.password, strings.NewReader("SELECT 1;\n")); err != nil {
				return false, errors.New("could not log in to this database with its own password: " + err.Error())
			}
			if d.charset, d.collation, err = e.dbCharset(ctx, d.rec.Name); err != nil {
				return false, err
			}
		}
	}
	if s.staged != "" {
		if fi, err := os.Lstat(filepath.Join(s.staged, ".servernest")); err == nil && !fi.IsDir() {
			return false, errors.New("the restore point has an unsafe .servernest entry")
		}
		if err := normalizeTree(s.staged, s.uid, s.gid); err != nil {
			return false, fmt.Errorf("could not prepare the restored files: %v", err)
		}
		for _, rel := range s.fill { // left out of backups and restore points
			path := filepath.Join(s.staged, rel)
			if fi, err := os.Lstat(filepath.Dir(path)); err != nil || !fi.IsDir() {
				continue // a cache folder of something the older code doesn't have
			}
			mode := os.FileMode(0o750)
			if rel == "tmp" || rel == "sessions" {
				mode = 0o700
			}
			if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
				if err := os.Mkdir(path, mode); err != nil {
					return false, err
				}
				if err := os.Lchown(path, s.uid, s.gid); err != nil {
					return false, err
				}
			}
		}
		if err := copyAppConfig(s.home, s.staged, s.uid, s.gid); err != nil {
			return false, fmt.Errorf("could not keep the app's current passwords: %v", err)
		}
		if err := os.Lchown(s.staged, s.uid, s.gid); err != nil {
			return false, err
		}
		if err := os.Chmod(s.staged, s.homeInfo.Mode().Perm()); err != nil {
			return false, err
		}
	}

	safety := filepath.Join(s.job, "safety")
	if err := os.Mkdir(safety, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return false, err
	}
	for i := range s.dbs {
		d := &s.dbs[i]
		d.safety = filepath.Join(safety, "database-"+d.rec.Name+".sql")
		dump := func() (string, error) {
			return e.runDump(ctx, "--single-transaction", "--quick", "--routines", "--triggers", "--events",
				"--result-file="+d.safety, d.rec.Name)
		}
		if pg(d) {
			dump = func() (string, error) { return e.pgDump(ctx, d.rec.Name, d.safety) }
		}
		if out, err := dump(); err != nil {
			return false, fmt.Errorf("could not save the current database first: %s", scrubSecret(lastLine(out, err)))
		}
		if _, err := checkDump(d.safety); err != nil {
			return false, errors.New("could not save the current database first: " + err.Error())
		}
		_ = os.Chmod(d.safety, 0o600)
	}

	// From here on the old state must come back if anything fails.
	oldHome := filepath.Join(safety, "files")
	swapped := false
	var kept []string // moved from the old folder into the new one
	dbTouched := 0
	rollback := func(cause error) (bool, error) {
		// The operation's own time limit may be what failed, so this gets a fresh one.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Hour)
		defer cancel()
		var problems []string
		for _, rel := range kept {
			if err := renameNoFollow(s.home, oldHome, rel); err != nil {
				problems = append(problems, "files: "+err.Error())
			}
		}
		if swapped {
			if _, err := os.Lstat(s.home); err == nil {
				if err := os.Rename(s.home, filepath.Join(s.job, "failed")); err != nil {
					problems = append(problems, "files: "+err.Error())
				}
			}
			if err := os.Rename(oldHome, s.home); err != nil {
				problems = append(problems, "files: "+err.Error())
			}
		}
		for i := 0; i < dbTouched; i++ {
			d := &s.dbs[i]
			put := func() error {
				return e.replaceDB(rctx, d.rec.Name, d.charset, d.collation, d.safety, func(r io.Reader) error { return e.mariadbAsRoot(rctx, d.rec.Name, r) })
			}
			if pg(d) {
				put = func() error {
					if err := e.pgReplace(rctx, s.uid, s.gid, d.rec.Name, d.rec.owner(), d.password, d.safety); err != nil {
						return err
					}
					return e.pgRegrantUsers(rctx, d.rec)
				}
			}
			if err := put(); err != nil {
				problems = append(problems, "database: "+scrubSecret(err.Error()))
			}
		}
		if len(problems) > 0 {
			return true, fmt.Errorf("the %s failed (%v) and the old state could NOT be fully put back (%s); a safety copy is kept on the server in %s", s.what, cause, strings.Join(problems, "; "), filepath.Base(s.job))
		}
		return false, fmt.Errorf("the %s failed and the old state was put back: %v", s.what, cause)
	}

	if s.staged != "" {
		if err := os.Rename(s.home, oldHome); err != nil {
			return rollback(fmt.Errorf("could not move the current folder: %v", err))
		}
		swapped = true
		for _, rel := range s.keep {
			from, to := filepath.Join(oldHome, rel), filepath.Join(s.staged, rel)
			if fi, err := os.Lstat(from); err != nil || !fi.IsDir() {
				continue
			}
			if err := os.RemoveAll(to); err != nil {
				return rollback(fmt.Errorf("could not keep %s: %v", rel, err))
			}
			if err := mkdirOwned(s.staged, filepath.Dir(rel), s.uid, s.gid); err != nil {
				return rollback(fmt.Errorf("could not keep %s: %v", rel, err))
			}
			if err := renameNoFollow(oldHome, s.staged, rel); err != nil {
				return rollback(fmt.Errorf("could not keep %s: %v", rel, err))
			}
			kept = append(kept, rel)
		}
		if err := os.Rename(s.staged, s.home); err != nil {
			// Not swapped in yet: move what was kept back before the old folder returns.
			for _, rel := range kept {
				_ = renameNoFollow(s.staged, oldHome, rel)
			}
			kept = nil
			return rollback(fmt.Errorf("could not move the restored folder into place: %v", err))
		}
	}
	for i := range s.dbs {
		d := &s.dbs[i]
		dbTouched = i + 1
		load := func() error {
			return e.replaceDB(ctx, d.rec.Name, d.charset, d.collation, d.dump, func(r io.Reader) error { return e.mariadbAsApp(ctx, d.rec.Name, d.rec.owner(), d.password, r) })
		}
		if pg(d) {
			load = func() error {
				if err := e.pgReplace(ctx, s.uid, s.gid, d.rec.Name, d.rec.owner(), d.password, d.dump); err != nil {
					return err
				}
				return e.pgRegrantUsers(ctx, d.rec)
			}
		}
		if err := load(); err != nil {
			return rollback(errors.New(scrubSecret(err.Error())))
		}
	}

	// Done: the new state is in place.
	if s.staged != "" {
		if s.rec.Runtime == "php" && phpVerRe.MatchString(s.rec.PHPVersion) {
			_, _ = e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(s.rec.PHPVersion))
		}
		e.restartWorkers(ctx, s.rec)
		_ = e.rhelLabel(ctx, s.home)
	}
	return true, nil
}

// mkdirOwned makes the folders of rel inside base that are missing, owned by the app.
// base is a root-only staging folder, so nothing in it can be swapped for a link.
func mkdirOwned(base, rel string, uid, gid int) error {
	if rel == "." || rel == "" {
		return nil
	}
	p := base
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if err == nil {
			if !fi.IsDir() {
				return errors.New("not a folder")
			}
			continue
		}
		if err := os.Mkdir(p, 0o750); err != nil {
			return err
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// restartWorkers lets long-running workers pick up the restored folder.
func (e *AppEnv) restartWorkers(ctx context.Context, rec appRecord) {
	if rec.Jobs == nil {
		return
	}
	for _, w := range rec.Jobs.Workers {
		if !jobIDRe.MatchString(w.ID) {
			continue
		}
		for i := 1; i <= w.Processes && i <= maxProcesses; i++ {
			_, _ = e.Run(ctx, "systemctl", "restart", workerUnit(rec.Name, w.ID)+"@"+strconv.Itoa(i)+".service")
		}
	}
}

func (e *AppEnv) backupRestoreTest(ctx context.Context, op *ops.Operation) (any, error) {
	target, err := targetPayload(op)
	if err != nil {
		return nil, err
	}
	if !backupTask.TryLock() {
		return nil, errBackupBusy
	}
	defer backupTask.Unlock()
	cfg, err := e.loadBackupConfig(target)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	out, err := e.restic(ctx, cfg, "snapshots", "--json", "--no-lock", "--tag", "servernest", "--latest", "1")
	if err != nil {
		return nil, fmt.Errorf("could not list backups: %s", scrubSecret(lastLine(out, err)))
	}
	var snaps []struct {
		ID   string    `json:"id"`
		Time time.Time `json:"time"`
	}
	if err := json.Unmarshal([]byte(out), &snaps); err != nil {
		return nil, errors.New("unexpected answer from restic")
	}
	if len(snaps) == 0 {
		return nil, errors.New("there is no backup to test yet")
	}
	newest := snaps[0]
	for _, s := range snaps {
		if s.Time.After(newest.Time) {
			newest = s
		}
	}
	if !snapshotIDRe.MatchString(newest.ID) {
		return nil, errors.New("unexpected answer from restic")
	}

	if out, err := e.restic(ctx, cfg, "check", "--read-data-subset="+restoreTestPart); err != nil {
		return nil, withPlace(target, fmt.Errorf("the backup storage check failed: %s", scrubSecret(lastLine(out, err))))
	}

	out, err = e.restic(ctx, cfg, "stats", newest.ID, "--json", "--mode", "restore-size", "--no-lock")
	if err != nil {
		return nil, fmt.Errorf("could not measure the restore point: %s", scrubSecret(lastLine(out, err)))
	}
	var stats struct {
		TotalSize uint64 `json:"total_size"`
	}
	if err := json.Unmarshal([]byte(out), &stats); err != nil {
		return nil, errors.New("unexpected answer from restic")
	}
	root, err := e.restoreRoot()
	if err != nil {
		return nil, err
	}
	e.pruneRestoreJobs("", false)
	if err := checkFree(root, stats.TotalSize+minFreeBytes); err != nil {
		return nil, err
	}

	tmp, err := os.MkdirTemp(root, "test-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp) // always, also when the test fails
	if out, err := e.restic(ctx, cfg, "restore", newest.ID, "--target", tmp, "--no-lock"); err != nil {
		return nil, fmt.Errorf("could not restore the newest backup: %s", scrubSecret(lastLine(out, err)))
	}

	var files, bytes int64
	if err := filepath.WalkDir(tmp, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			files++
			if fi, err := d.Info(); err == nil {
				bytes += fi.Size()
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("could not read the restored files: %v", err)
	}
	if files == 0 {
		return nil, errors.New("no files came back from the newest backup")
	}

	// Apps and databases that existed when the backup ran must be in it.
	apps, _ := filepath.Glob(filepath.Join(e.StateDir, "apps", "*.json"))
	appsFound := 0
	for _, f := range apps {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		fi, err := os.Stat(f)
		if err != nil || !appNameRe.MatchString(name) || !fi.ModTime().Before(newest.Time) {
			continue
		}
		dirFi, err := os.Lstat(filepath.Join(tmp, appsDir, name))
		if err != nil || !dirFi.IsDir() {
			return nil, fmt.Errorf("the files of the app %s did not come back", name)
		}
		appsFound++
	}
	dumps := filepath.Join(tmp, e.backupFile("dumps"))
	dbs, _ := filepath.Glob(filepath.Join(e.StateDir, "databases", "*.json"))
	dbsChecked := 0
	for _, f := range dbs {
		var r dbRecord
		b, err := os.ReadFile(f)
		if err != nil || json.Unmarshal(b, &r) != nil || !validDBName(r.Name) {
			continue
		}
		fi, err := os.Stat(f)
		if err != nil || !fi.ModTime().Before(newest.Time) {
			continue
		}
		if _, err := checkDump(filepath.Join(dumps, r.Name+".sql")); err != nil {
			return nil, fmt.Errorf("the backup of the database %s is not usable: %v", r.Name, err)
		}
		dbsChecked++
	}
	// Dumps in the snapshot of databases deleted since then must be complete too.
	sqls, _ := filepath.Glob(filepath.Join(dumps, "*.sql"))
	for _, s := range sqls {
		if _, err := checkDump(s); err != nil {
			return nil, fmt.Errorf("the backup of the database %s is not usable: %v", strings.TrimSuffix(filepath.Base(s), ".sql"), err)
		}
	}
	return map[string]any{
		"snapshot_id": newest.ID, "snapshot_time": newest.Time.UTC(), "files": files, "bytes": bytes,
		"apps": appsFound, "databases": len(sqls), "databases_checked": dbsChecked,
		"seconds": int(time.Since(started).Seconds()),
	}, nil
}

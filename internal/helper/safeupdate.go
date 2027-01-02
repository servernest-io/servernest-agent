// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Safe app updates. Just before an app update (WordPress core, plugins or
// themes, or Composer update) the helper takes a restore point on the server:
// the app's code files and a dump of its databases. After the update it loads
// the home page through this server's own web server. If the update failed or
// the site broke, the restore point can put the files and databases back
// ("undo"), automatically or with one click.
//
// Safety:
//   - Restore points live in /srv/apps/.servernest-undo, root-only (0700, files 0600),
//     outside every web root, on the app's own disk (renames, no second copy).
//   - Names on disk come from validated app names and fixed words only; the one id a
//     request may carry must match undoIDRe and the stored point exactly.
//   - Files are read through os.Root without following links, so a link the app put
//     in its folder can't make root copy something else.
//   - The undo uses the same checked swap as a restore from a backup (putBack): the
//     database loads as the app's own login, and the old state comes back on failure.
//   - Size limits, a free-space floor and one point per app keep the disk from filling;
//     points expire after undoKeep.
//   - The site check asks only 127.0.0.1 for the app's own domain from its record.

const (
	undoDirName     = ".servernest-undo"
	undoKeep        = 7 * 24 * time.Hour
	autoUndoWindow  = 30 * time.Minute // an automatic undo only happens this soon after the update started
	maxPointEntries = 300_000
	maxPointDBBytes = int64(5) << 30
	maxPointDBs     = 5
	freeCheckEvery  = int64(64) << 20
	maxPageBytes    = 256 << 10
	undoJobKeep     = safetyKeep // the database copy taken just before an undo
)

var (
	// maxPointBytes limits a point's code files (uploads and caches are left out). Tests lower it.
	maxPointBytes = int64(3) << 30

	undoIDRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}-[0-9a-f]{8}$`)

	// checkPause is the wait before a second look at a site that seemed broken. Tests set it to 0.
	checkPause = 3 * time.Second

	errNoPoint = errors.New("there is no restore point for this app any more (they are kept for 7 days, or until the next update)")
)

// keepRule is a folder an update must not take back in time. Kept folders hold
// the site's own content (uploads, logs, sessions); fresh ones are caches that
// would not match the older code, so they start empty after an undo.
type keepRule struct {
	pat    []string // last segments of the path; path.Match patterns
	marker string   // a file that must exist next to the first segment, or ""
	fresh  bool
}

func rule(p, marker string, fresh bool) keepRule {
	return keepRule{pat: strings.Split(p, "/"), marker: marker, fresh: fresh}
}

var keepRules = []keepRule{
	rule("wp-content/uploads", "", false),
	rule("wp-content/updraft", "", false),
	rule("wp-content/ai1wm-backups", "", false),
	rule("wp-content/cache", "", true),
	rule("wp-content/upgrade", "", true),
	rule("wp-content/upgrade-temp-backup", "", true),
	rule("sites/*/files", "", false),
	rule("storage/app", "artisan", false),
	rule("storage/logs", "artisan", false),
	rule("storage/framework/sessions", "artisan", false),
	rule("storage/framework/cache", "artisan", true),
	rule("storage/framework/views", "artisan", true),
	rule("var/log", "bin/console", false),
	rule("var/sessions", "bin/console", false),
	rule("var/cache", "bin/console", true),
	rule("node_modules", "", false),
	rule(".git", "", false),
}

// Top-level folders of every app that are never part of a restore point.
var keepTop = map[string]bool{"tmp": true, "sessions": true, "logs": true}

// matchKeep says whether rel (slash-separated, inside the app folder) is left out of a restore point.
// skip: not copied at all (.servernest is copied fresh from the live folder by putBack).
func matchKeep(root *os.Root, rel string) (matched, fresh, skip bool) {
	segs := strings.Split(rel, "/")
	if len(segs) == 1 {
		if segs[0] == ".servernest" {
			return true, false, true
		}
		if keepTop[segs[0]] {
			return true, false, false
		}
	}
	for _, r := range keepRules {
		n := len(r.pat)
		if len(segs) < n {
			continue
		}
		ok := true
		for i, p := range r.pat {
			if m, _ := path.Match(p, segs[len(segs)-n+i]); !m {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if r.marker != "" {
			fi, err := root.Lstat(path.Join(append(segs[:len(segs)-n:len(segs)-n], r.marker)...))
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
		}
		return true, r.fresh, false
	}
	return false, false, false
}

// siteCheck is what the home page looked like. Problem is a fixed code, never page text.
type siteCheck struct {
	OK      bool   `json:"ok"`
	Status  int    `json:"status"`
	Problem string `json:"problem,omitempty"` // no_answer | server_error | php_fatal | wp_critical | db_connection | maintenance | error_page
	Skipped bool   `json:"skipped,omitempty"`
}

// Text on the page that means the site is broken, whatever the status code.
var brokenMarkers = []struct{ text, problem string }{
	{"There has been a critical error on this website", "wp_critical"},
	{"Error establishing a database connection", "db_connection"},
	{"Briefly unavailable for scheduled maintenance", "maintenance"},
	{"<b>Fatal error</b>:", "php_fatal"},
	{"PHP Fatal error:", "php_fatal"},
	{"Fatal error: Uncaught", "php_fatal"},
	{"<b>Parse error</b>:", "php_fatal"},
	{"PHP Parse error:", "php_fatal"},
}

func judgePage(status int, body []byte, err error) siteCheck {
	if err != nil {
		return siteCheck{Problem: "no_answer"}
	}
	c := siteCheck{OK: true, Status: status}
	for _, m := range brokenMarkers {
		if strings.Contains(string(body), m.text) {
			c.OK, c.Problem = false, m.problem
			return c
		}
	}
	if status >= 500 {
		c.OK, c.Problem = false, "server_error"
	}
	return c
}

// compareCheck turns a working page into an error page (4xx) a broken one too.
func compareCheck(before, after siteCheck) siteCheck {
	if after.OK && !before.Skipped && before.OK && before.Status < 400 && after.Status >= 400 {
		after.OK, after.Problem = false, "error_page"
	}
	return after
}

// checkSite loads the app's home page through this server's own web server.
func (e *AppEnv) checkSite(ctx context.Context, rec appRecord) siteCheck {
	var purge func()
	if rec.Varnish != nil { // the page cache would still show the old page
		purge = func() { _, _ = e.socketRequest(ctx, varnishPurgeSock(rec.Name), "PURGE") }
	}
	return e.checkDomain(ctx, rec.Domain, purge)
}

// checkDomain loads a home page through this server's own web server (e.Page), with one more
// look after checkPause if the first one fails. purge, if set, runs before each look. Also used
// for websites ServerNest didn't set up (servernest.io#567).
func (e *AppEnv) checkDomain(ctx context.Context, domain string, purge func()) siteCheck {
	if e.Page == nil {
		return siteCheck{OK: true, Skipped: true}
	}
	look := func() siteCheck {
		if purge != nil {
			purge()
		}
		status, body, err := e.Page(ctx, domain)
		return judgePage(status, body, err)
	}
	c := look()
	if !c.OK && checkPause > 0 { // one more look: PHP may still have been reloading
		select {
		case <-ctx.Done():
			return c
		case <-time.After(checkPause):
		}
		c = look()
	}
	return c
}

// pointInfo is a restore point as stored next to it and shown in the dashboard.
type pointInfo struct {
	ID        string    `json:"id"`
	App       string    `json:"app"`
	Kind      string    `json:"kind"`   // wordpress | composer
	Action    string    `json:"action"` // core | plugins | themes | update
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	FilesMB   int64     `json:"files_mb"`
	Skipped   int64     `json:"skipped"` // files left out because they were links to others' files
	Databases []string  `json:"databases"`
	Before    siteCheck `json:"before"`
}

func (e *AppEnv) undoRoot() (string, error) {
	dir := e.path(filepath.Join(appsDir, undoDirName))
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", errors.New("the restore point folder on the server is not a folder")
	}
	return dir, os.Chmod(dir, 0o700)
}

func (e *AppEnv) pointDir(app string) string {
	return e.path(filepath.Join(appsDir, undoDirName, app))
}

// readPoint loads the app's restore point. The app name was validated by the caller.
func (e *AppEnv) readPoint(app string) (pointInfo, error) {
	var pt pointInfo
	dir := e.pointDir(app)
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return pt, errNoPoint
	}
	b, err := os.ReadFile(filepath.Join(dir, "point.json"))
	if err != nil || json.Unmarshal(b, &pt) != nil || pt.App != app || !undoIDRe.MatchString(pt.ID) {
		return pt, errNoPoint
	}
	if time.Now().After(pt.ExpiresAt) {
		_ = os.RemoveAll(dir)
		return pt, errNoPoint
	}
	return pt, nil
}

// appDBRecords lists the local databases ServerNest made for this app.
func (e *AppEnv) appDBRecords(app string) []dbRecord {
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "databases", "*.json"))
	var out []dbRecord
	for _, f := range files {
		var r dbRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && validDBName(r.Name) && r.App == app {
			out = append(out, r)
		}
	}
	return out
}

// takePoint makes the app's restore point, replacing the one from its last update.
func (e *AppEnv) takePoint(ctx context.Context, rec appRecord, kind, action string, before siteCheck) (pointInfo, error) {
	pt := pointInfo{App: rec.Name, Kind: kind, Action: action, Before: before, Databases: []string{}}
	home := e.path(filepath.Join(appsDir, rec.Name))
	homeInfo, err := os.Lstat(home)
	if err != nil || !homeInfo.IsDir() {
		return pt, errors.New("the app folder is missing on the server")
	}
	root, err := e.undoRoot()
	if err != nil {
		return pt, err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return pt, err
	}
	if !sameDevice(homeInfo, rootInfo) {
		return pt, errors.New("the app folder is on a different disk than the restore points")
	}
	SweepUndoPoints(e, time.Now())

	dbs := e.appDBRecords(rec.Name)
	if len(dbs) > maxPointDBs {
		return pt, fmt.Errorf("the app has more than %d databases", maxPointDBs)
	}
	var dbBytes int64
	for _, d := range dbs {
		n := e.migrateDBBytes(ctx, d.Name)
		if d.postgres() {
			n = e.pgDBBytes(ctx, d.Name)
		}
		dbBytes += n
	}
	if dbBytes > maxPointDBBytes {
		return pt, fmt.Errorf("the app's databases are too big for a restore point (over %d GB)", maxPointDBBytes>>30)
	}
	if err := checkFree(root, minFreeBytes+uint64(dbBytes)*3/2); err != nil {
		return pt, err
	}

	now := time.Now().UTC()
	suffix, err := randomHex(4)
	if err != nil {
		return pt, err
	}
	pt.ID = now.Format(timeStamp) + "-" + suffix
	pt.CreatedAt, pt.ExpiresAt = now, now.Add(undoKeep)
	work := filepath.Join(root, rec.Name+".new-"+pt.ID)
	if err := os.Mkdir(work, 0o700); err != nil {
		return pt, err
	}
	done := false
	defer func() {
		if !done {
			_ = os.RemoveAll(work)
		}
	}()
	bytes, skipped, err := copyAppTree(ctx, home, filepath.Join(work, "files"), root)
	if err != nil {
		return pt, err
	}
	pt.FilesMB, pt.Skipped = bytes>>20, skipped
	if len(dbs) > 0 {
		if err := os.Mkdir(filepath.Join(work, "db"), 0o700); err != nil {
			return pt, err
		}
	}
	for _, d := range dbs {
		file := filepath.Join(work, "db", d.Name+".sql")
		dump := func() (string, error) {
			return e.runDump(ctx, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--result-file="+file, d.Name)
		}
		if d.postgres() {
			dump = func() (string, error) { return e.pgDump(ctx, d.Name, file) }
		}
		if out, err := dump(); err != nil {
			return pt, fmt.Errorf("could not save the database %s: %s", d.Name, scrubSecret(lastLine(out, err)))
		}
		if err := os.Chmod(file, 0o600); err != nil {
			return pt, err
		}
		if _, err := checkDump(file); err != nil {
			return pt, fmt.Errorf("could not save the database %s: %v", d.Name, err)
		}
		pt.Databases = append(pt.Databases, d.Name)
	}
	if err := checkFree(root, minFreeBytes); err != nil {
		return pt, err
	}
	b, err := json.Marshal(pt)
	if err != nil {
		return pt, err
	}
	if err := os.WriteFile(filepath.Join(work, "point.json"), b, 0o600); err != nil {
		return pt, err
	}
	// One point per app: the new one replaces the last.
	final := e.pointDir(rec.Name)
	if err := os.RemoveAll(final); err != nil {
		return pt, err
	}
	if err := os.Rename(work, final); err != nil {
		return pt, err
	}
	done = true
	return pt, nil
}

// copyAppTree copies the app folder without its kept folders into dst (made here, root-only).
// Nothing is followed: links are copied as links, and only plain files are read.
func copyAppTree(ctx context.Context, home, dst, freeDir string) (bytes, skipped int64, err error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()
	if err := os.Mkdir(dst, 0o700); err != nil {
		return 0, 0, err
	}
	type dirMode struct {
		path string
		mode os.FileMode
	}
	var dirs []dirMode
	var entries int64
	nextFree := freeCheckEvery
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if rel == "." {
			return nil
		}
		if entries++; entries > maxPointEntries {
			return fmt.Errorf("the app has too many files for a restore point (over %d)", maxPointEntries)
		}
		if m, _, _ := matchKeep(root, rel); m {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		to := filepath.Join(dst, filepath.FromSlash(rel))
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := root.Readlink(rel)
			if err != nil {
				return err
			}
			return os.Symlink(target, to) // #nosec G122 -- creates the link inside the root-only restore point folder; the target is copied as text, never followed
		case d.IsDir():
			fi, err := root.Lstat(rel)
			if err != nil {
				return err
			}
			if err := os.Mkdir(to, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, dirMode{to, fi.Mode().Perm()})
			return nil
		case d.Type().IsRegular():
			n, skip, err := copyOneFile(root, rel, to, maxPointBytes-bytes)
			if err != nil {
				return err
			}
			if skip {
				skipped++
				return nil
			}
			bytes += n
			if bytes > nextFree {
				nextFree = bytes + freeCheckEvery
				if err := checkFree(freeDir, minFreeBytes); err != nil {
					return err
				}
			}
			return nil
		default: // devices, pipes and sockets are not part of an app
			return nil
		}
	})
	if err != nil {
		return bytes, skipped, err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i].path, dirs[i].mode); err != nil {
			return bytes, skipped, err
		}
	}
	return bytes, skipped, nil
}

var errPointTooBig = errors.New("the app's code files are too big for a restore point (over 3 GB, uploads not counted)")

// copyOneFile copies one plain file, opened without following a link. A file with
// more than one name that someone else owns is left out: it was not the app's to copy.
func copyOneFile(root *os.Root, rel, to string, budget int64) (int64, bool, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, true, nil // removed while we looked
		}
		return 0, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	if !fi.Mode().IsRegular() {
		return 0, true, nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		home, herr := root.Stat(".")
		hst, ok2 := home.Sys().(*syscall.Stat_t)
		if herr != nil || !ok2 || st.Uid != hst.Uid {
			return 0, true, nil
		}
	}
	if fi.Size() > budget {
		return 0, false, errPointTooBig
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, false, err
	}
	n, err := io.Copy(out, io.LimitReader(f, budget+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, false, err
	}
	if n > budget {
		return n, false, errPointTooBig
	}
	if err := os.Chmod(to, fi.Mode().Perm()); err != nil {
		return n, false, err
	}
	_ = os.Chtimes(to, fi.ModTime(), fi.ModTime())
	return n, false, nil
}

// keptFolders lists the live folders an undo moves into the restored tree, and
// the cache folders that start empty there.
func keptFolders(home string) (keep, fresh []string, err error) {
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	var n int
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // a folder we can't read is not one we move
		}
		if rel == "." || !d.IsDir() {
			return nil
		}
		if n++; n > maxPointEntries {
			return fs.SkipAll
		}
		m, f, skip := matchKeep(root, rel)
		switch {
		case !m:
			return nil
		case skip:
		case f:
			fresh = append(fresh, filepath.FromSlash(rel))
		default:
			keep = append(keep, filepath.FromSlash(rel))
		}
		return fs.SkipDir
	})
	return keep, fresh, err
}

// renameNoFollow moves rel from one tree to the same place in another, opening
// every folder on the way without following links.
func renameNoFollow(fromBase, toBase, rel string) error {
	dir, name := filepath.Split(filepath.Clean(rel))
	a, err := openDirNoFollow(fromBase, dir)
	if err != nil {
		return err
	}
	defer syscall.Close(a)
	b, err := openDirNoFollow(toBase, dir)
	if err != nil {
		return err
	}
	defer syscall.Close(b)
	return syscall.Renameat(a, name, b, name)
}

func openDirNoFollow(base, rel string) (int, error) {
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open(base, flags, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/") {
		if part == "." || part == "" {
			continue
		}
		if part == ".." {
			syscall.Close(fd)
			return -1, errors.New("invalid path")
		}
		next, err := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// lockBackupTask waits a little for a running backup task instead of refusing at once.
func lockBackupTask(ctx context.Context, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if backupTask.TryLock() {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

// undoUpdate puts back the files and databases of the app's restore point.
func (e *AppEnv) undoUpdate(ctx context.Context, rec appRecord, pt pointInfo) (time.Time, error) {
	var none time.Time
	if !lockBackupTask(ctx, 2*time.Minute) {
		return none, errBackupBusy
	}
	defer backupTask.Unlock()
	if e.composerBusy(ctx, rec.Name) {
		return none, errors.New("Composer is still running for this app; wait until it has finished")
	}
	uid, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return none, fmt.Errorf("the app's Linux user is missing: %v", err)
	}
	home := e.path(filepath.Join(appsDir, rec.Name))
	homeInfo, err := os.Lstat(home)
	if err != nil || !homeInfo.IsDir() {
		return none, errors.New("the app folder is missing on the server")
	}
	root, err := e.undoRoot()
	if err != nil {
		return none, err
	}
	pdir := e.pointDir(rec.Name)
	pfiles := filepath.Join(pdir, "files")
	if fi, err := os.Lstat(pfiles); err != nil || !fi.IsDir() || !sameDevice(fi, homeInfo) {
		return none, errors.New("the restore point's files are missing or on a different disk")
	}
	var dbs []putBackDB
	for _, name := range pt.Databases {
		if !validDBName(name) {
			return none, errors.New("the restore point is damaged")
		}
		r, err := e.readAppDB(rec.Name, name)
		if err != nil {
			return none, err
		}
		dbs = append(dbs, putBackDB{rec: r, dump: filepath.Join(pdir, "db", name+".sql")})
	}
	keep, fresh, err := keptFolders(home)
	if err != nil {
		return none, fmt.Errorf("could not read the app folder: %v", err)
	}
	started := time.Now().UTC()
	job, err := os.MkdirTemp(root, rec.Name+".undo-"+started.Format(timeStamp)+"-*")
	if err != nil {
		return none, err
	}
	staged := filepath.Join(job, "staging")
	if err := os.Rename(pfiles, staged); err != nil {
		_ = os.RemoveAll(job)
		return none, err
	}
	keepJob, err := e.putBack(ctx, &putBack{rec: rec, uid: uid, gid: gid, home: home, homeInfo: homeInfo, job: job,
		staged: staged, dbs: dbs, what: "undo", fill: append([]string{"tmp", "sessions", "logs"}, fresh...), keep: keep})
	if err != nil {
		// Give the files back to the restore point, so the undo can be tried again.
		for _, from := range []string{staged, filepath.Join(job, "failed")} {
			if fi, serr := os.Lstat(from); serr == nil && fi.IsDir() {
				_ = os.RemoveAll(filepath.Join(from, ".servernest"))
				if os.Rename(from, pfiles) == nil {
					break
				}
			}
		}
		if !keepJob {
			_ = os.RemoveAll(job)
		}
		return none, err
	}
	// The broken files are not needed; the databases as they were just before the undo stay a few days.
	_ = os.RemoveAll(filepath.Join(job, "safety", "files"))
	_ = os.RemoveAll(filepath.Join(job, "staging"))
	_ = os.RemoveAll(filepath.Join(job, "failed"))
	if len(dbs) == 0 {
		_ = os.RemoveAll(job)
	}
	_ = os.RemoveAll(pdir) // used up
	if rec.Varnish != nil {
		_, _ = e.socketRequest(ctx, varnishPurgeSock(rec.Name), "PURGE")
	}
	if len(dbs) == 0 {
		return none, nil
	}
	return started.Add(undoJobKeep), nil
}

// SweepUndoPoints removes expired restore points, points of deleted apps and
// left-over work folders. Run every minute and before a new point is taken.
func SweepUndoPoints(e *AppEnv, now time.Time) {
	dir := e.path(filepath.Join(appsDir, undoDirName))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range ents {
		name := ent.Name()
		p := filepath.Join(dir, name)
		if appNameRe.MatchString(name) {
			var pt pointInfo
			b, err := os.ReadFile(filepath.Join(p, "point.json"))
			_, aerr := os.Stat(e.recordPath(name))
			if err != nil || json.Unmarshal(b, &pt) != nil || now.After(pt.ExpiresAt) || aerr != nil {
				_ = os.RemoveAll(p)
			}
			continue
		}
		app, rest, ok := strings.Cut(name, ".")
		keep := time.Duration(0)
		var stamp string
		if s, found := strings.CutPrefix(rest, "new-"); found && ok && appNameRe.MatchString(app) {
			keep, stamp = 6*time.Hour, s
		} else if s, found := strings.CutPrefix(rest, "undo-"); found && ok && appNameRe.MatchString(app) {
			keep, stamp = undoJobKeep, s
		} else if s, found := strings.CutPrefix(rest, "push-"); found && ok && appNameRe.MatchString(app) {
			keep, stamp = undoJobKeep, s // a push from staging (staging.go); only left behind when putting live back failed
		}
		at, err := time.Parse(timeStamp, strings.SplitN(stamp, "-", 2)[0])
		_, aerr := os.Stat(e.recordPath(app))
		if keep == 0 || err != nil || now.Sub(at) > keep || aerr != nil { // a deleted app's database copies go with it
			_ = os.RemoveAll(p)
		}
	}
}

// --- Before and after an update ---

// safeUpdate follows one update: the check before it and its restore point.
type safeUpdate struct {
	rec    appRecord
	before siteCheck
	point  pointInfo
}

// updateOutcome is what the dashboard shows after an update.
type updateOutcome struct {
	Result          string     `json:"result"` // works | broken | already_broken | undone | undo_failed
	UpdateOK        bool       `json:"update_ok"`
	UpdateError     string     `json:"update_error,omitempty"`
	Before          siteCheck  `json:"before"`
	After           siteCheck  `json:"after"`
	AfterUndo       *siteCheck `json:"after_undo,omitempty"`
	UndoError       string     `json:"undo_error,omitempty"`
	Point           *pointInfo `json:"point,omitempty"` // still there: can be undone
	DatabaseCopyEnd *time.Time `json:"database_copy_until,omitempty"`
}

// beginSafeUpdate checks the site and takes the restore point. If the point
// can't be made, the update must not run.
func (e *AppEnv) beginSafeUpdate(ctx context.Context, rec appRecord, kind, action string) (*safeUpdate, error) {
	before := e.checkSite(ctx, rec)
	pt, err := e.takePoint(ctx, rec, kind, action, before)
	if err != nil {
		return nil, fmt.Errorf("could not make a restore point, so the update did not run: %v", err)
	}
	return &safeUpdate{rec: rec, before: before, point: pt}, nil
}

// finishUpdate checks the site after the update and undoes it if it failed or broke the site.
func (e *AppEnv) finishUpdate(ctx context.Context, rec appRecord, pt pointInfo, updateErr error, autoUndo bool) updateOutcome {
	o := updateOutcome{UpdateOK: updateErr == nil, Before: pt.Before}
	if updateErr != nil {
		o.UpdateError = scrubSecret(updateErr.Error())
	}
	o.After = compareCheck(pt.Before, e.checkSite(ctx, rec))
	ptCopy := pt
	o.Point = &ptCopy
	switch {
	case o.After.OK && o.UpdateOK:
		o.Result = "works"
		return o
	case !pt.Before.OK && o.UpdateOK:
		o.Result = "already_broken" // an undo would not bring a working site back
		return o
	}
	o.Result = "broken"
	if !autoUndo || time.Since(pt.CreatedAt) > autoUndoWindow {
		return o
	}
	// The update may have used up most of the operation's time; the undo gets its own.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute)
	defer cancel()
	until, err := e.undoUpdate(uctx, rec, pt)
	if err != nil {
		o.Result, o.UndoError = "undo_failed", scrubSecret(err.Error())
		if _, perr := e.readPoint(rec.Name); perr != nil {
			o.Point = nil
		}
		return o
	}
	o.Result, o.Point = "undone", nil
	if !until.IsZero() {
		o.DatabaseCopyEnd = &until
	}
	after := e.checkSite(uctx, rec)
	o.AfterUndo = &after
	return o
}

// --- Operations ---

// SafeUpdateActions are the checks and undo after an update.
func SafeUpdateActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.update.check": e.updateCheck,
		"app.update.undo":  e.updateUndo,
	}
}

func (e *AppEnv) safeApp(name string) (appRecord, error) {
	if !appNameRe.MatchString(name) {
		return appRecord{}, errors.New("unknown app")
	}
	return e.readApp(name)
}

// updateCheck runs after an update that finished in the background (Composer).
func (e *AppEnv) updateCheck(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string `json:"name"`
		ID       string `json:"id"`
		Failed   bool   `json:"failed"`
		AutoUndo bool   `json:"auto_undo"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.safeApp(p.Name)
	if err != nil {
		return nil, err
	}
	if !undoIDRe.MatchString(p.ID) {
		return nil, errors.New("that is not a valid restore point")
	}
	if e.composerBusy(ctx, rec.Name) {
		return nil, errors.New("Composer is still running for this app")
	}
	pt, err := e.readPoint(rec.Name)
	if err != nil || pt.ID != p.ID {
		return nil, errNoPoint
	}
	var updateErr error
	if p.Failed {
		updateErr = errors.New("the update did not finish")
	}
	return e.finishUpdate(ctx, rec, pt, updateErr, p.AutoUndo), nil
}

// updateUndo is the "Undo update" button.
func (e *AppEnv) updateUndo(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.safeApp(p.Name)
	if err != nil {
		return nil, err
	}
	if !undoIDRe.MatchString(p.ID) {
		return nil, errors.New("that is not a valid restore point")
	}
	pt, err := e.readPoint(rec.Name)
	if err != nil || pt.ID != p.ID {
		return nil, errNoPoint
	}
	until, err := e.undoUpdate(ctx, rec, pt)
	if err != nil {
		return nil, err
	}
	after := e.checkSite(ctx, rec)
	out := map[string]any{"name": rec.Name, "id": pt.ID, "result": "undone", "after_undo": after}
	if !until.IsZero() {
		out["database_copy_until"] = until
	}
	return out, nil
}

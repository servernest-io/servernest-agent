// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Staging copies of an app on the same server (#144).
//
// app.stage copies a live app into its staging app. ServerNest made the staging
// app and its database just before, with the normal app.create and db.create.
// app.stage.push copies staging back to live: a restore point of live is taken
// first (safe updates), the live site is checked afterwards, and the push is
// undone automatically if the site broke.
//
// Safety:
//   - Files are copied by tar running as the app users: the reading side as the
//     app being copied, the writing side as the app that receives the copy, so the
//     kernel keeps each side inside what that user may read or write. Root never
//     writes into an app folder here; config files are written by the app user.
//   - The staging app's record names its live app (StagingOf). A push needs that
//     link, so a copy can only go back to the app it was made from, on this server.
//   - Databases are dumped by root and loaded with the receiving app's own login,
//     which only has rights on its own database. Passwords come from the apps'
//     private credential files; they go to the database client in its environment
//     and to the app's config file through a root-only file on tmpfs. Never argv.
//   - The live app's wp-config.php and .env are never copied to staging as they
//     are: staging gets its own, pointed at the staging database. On a push, live
//     keeps its own config files, uploads (unless chosen) and server-owned folders.
//   - The staging site sends X-Robots-Tag: noindex (nginxCommon, apacheVhost). On
//     WordPress a must-use plugin blocks all outgoing email; it is never pushed.

const (
	stageMailPlugin = "servernest-staging-no-mail.php"
	stageMaxLinks   = 50
)

// stageMailPHP stops WordPress from sending any email on the staging copy.
const stageMailPHP = `<?php
/*
 * Plugin Name: ServerNest staging: no email
 * Description: Added by ServerNest to this staging copy. It stops all outgoing email. It is never copied to the live site.
 */
add_filter( 'pre_wp_mail', '__return_false', 1 );
`

var (
	// A path ServerNest may pass to a command run under systemd-run: no $ or %, which systemd would expand.
	stagePathRe = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]{1,1000}$`)
	// The folders an "uploads" push adds to live: media and other user files.
	stageUploads = []string{"wp-content/uploads", "files", "storage/app"}
)

func stageMailPluginRel() string {
	return filepath.Join("public", "wp-content", "mu-plugins", stageMailPlugin)
}

// StagingActions returns the staging handlers.
func StagingActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.stage":      e.stageCopy,
		"app.stage.push": e.stagePush,
	}
}

// stageApps loads both apps and checks they may be used together.
// push: the staging app must already be the copy of exactly this live app.
func (e *AppEnv) stageApps(live, staging string, push bool) (appRecord, appRecord, error) {
	if !appNameRe.MatchString(live) || !appNameRe.MatchString(staging) || live == staging {
		return appRecord{}, appRecord{}, errors.New("unknown app")
	}
	l, err := e.readApp(live)
	if err != nil {
		return l, appRecord{}, err
	}
	s, err := e.readApp(staging)
	if err != nil {
		return l, s, err
	}
	switch {
	case l.Runtime != "php" || s.Runtime != "php" || !phpVerRe.MatchString(l.PHPVersion) || !phpVerRe.MatchString(s.PHPVersion):
		return l, s, errors.New("staging copies are only available for PHP apps")
	case l.StagingOf != "":
		return l, s, errors.New("this app is itself a staging copy, so it can't have one")
	case l.Git != nil || s.Git != nil:
		return l, s, errors.New("this app deploys from Git. Deploy a branch to a second app instead")
	case push && s.StagingOf != l.Name:
		return l, s, errors.New("this app is not the staging copy of that live app")
	case !push && s.StagingOf != "" && s.StagingOf != l.Name:
		return l, s, errors.New("this app is already the staging copy of another app")
	}
	return l, s, nil
}

// stageDBs checks the two databases belong to their apps and use the same software.
func (e *AppEnv) stageDBs(live, staging appRecord, liveDB, stagingDB string) (dbRecord, dbRecord, error) {
	if (liveDB == "") != (stagingDB == "") || (liveDB != "" && liveDB == stagingDB) {
		return dbRecord{}, dbRecord{}, errors.New("unknown database")
	}
	if liveDB == "" {
		return dbRecord{}, dbRecord{}, nil
	}
	l, err := e.migrateDBOwned(liveDB, live.Name)
	if err != nil {
		return l, dbRecord{}, err
	}
	s, err := e.migrateDBOwned(stagingDB, staging.Name)
	if err != nil {
		return l, s, err
	}
	if l.postgres() != s.postgres() {
		return l, s, errors.New("the two databases use different database software")
	}
	return l, s, nil
}

// isWordPress is true for a WordPress site in the app's public folder.
func (e *AppEnv) isWordPress(app string) bool {
	home := e.path(filepath.Join(appsDir, app))
	fi, err := os.Lstat(filepath.Join(home, "public", "wp-includes", "version.php"))
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return e.wpConfigRel(app) != ""
}

// wpConfigRel is where the app keeps wp-config.php (next to public, or inside it), or "".
func (e *AppEnv) wpConfigRel(app string) string {
	home := e.path(filepath.Join(appsDir, app))
	for _, rel := range []string{"wp-config.php", filepath.Join("public", "wp-config.php")} {
		if fi, err := os.Lstat(filepath.Join(home, rel)); err == nil && fi.Mode().IsRegular() {
			return rel
		}
	}
	return ""
}

// readAppFile reads one config file of an app without following links.
func (e *AppEnv) readAppFile(app, rel string) (string, error) {
	root, err := os.OpenRoot(e.path(filepath.Join(appsDir, app)))
	if err != nil {
		return "", err
	}
	defer root.Close()
	b, _, err := readNoFollow(root, filepath.ToSlash(rel))
	return string(b), err
}

// stageCopy is app.stage: the live app's files and database go into its staging app.
func (e *AppEnv) stageCopy(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Live            string `json:"live"`
		Staging         string `json:"staging"`
		Database        string `json:"database"`
		StagingDatabase string `json:"staging_database"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	live, stg, err := e.stageApps(p.Live, p.Staging, false)
	if err != nil {
		return nil, err
	}
	liveDB, stgDB, err := e.stageDBs(live, stg, p.Database, p.StagingDatabase)
	if err != nil {
		return nil, err
	}
	wp := e.isWordPress(live.Name)
	if wp && p.Database == "" {
		return nil, errors.New("this WordPress site has no database in ServerNest, so it can't be copied")
	}
	if wp && liveDB.postgres() {
		return nil, errors.New("WordPress can't use PostgreSQL")
	}
	if stg.StagingOf == "" {
		// Only a new, empty app may become a staging copy: nothing of the customer's is overwritten.
		if _, err := e.fwEmptyApp(stg.Name); err != nil {
			return nil, errors.New("the staging app must be new and empty")
		}
	}
	lu, lg, err := e.Lookup(live.SystemUser)
	if err != nil {
		return nil, errors.New("the live app's Linux user is missing")
	}
	su, sg, err := e.Lookup(stg.SystemUser)
	if err != nil {
		return nil, errors.New("the staging app's Linux user is missing")
	}
	if err := e.ensureTar(ctx); err != nil {
		return nil, err
	}

	// 1. Mark it as staging first, so the web server says "noindex" before any content is there.
	next := stg
	next.StagingOf = live.Name
	next.WordPress, next.Framework = nil, nil
	if live.WordPress != nil {
		w := *live.WordPress
		w.Database = p.StagingDatabase
		next.WordPress = &w
	}
	if live.Framework != nil {
		f := *live.Framework
		f.Database = p.StagingDatabase
		next.Framework = &f
	}
	if err := e.stageWeb(ctx, stg, next); err != nil {
		return nil, err
	}
	stg = next
	job := &fwJob{e: e, rec: stg}

	// 2. Files, as the two app users. Config files are left out: staging gets its own below.
	if _, err := job.run(ctx, "stage-clean", "could not remove the placeholder page", fwShortTimeout, "", nil,
		"/usr/bin/rm", "-f", "--", filepath.Join(appsDir, stg.Name, "public", "index.html")); err != nil {
		return nil, err
	}
	exclude := e.stageConfigExcludes(live.Name)
	for _, x := range migrateExcluded {
		exclude = append(exclude, "./"+x)
	}
	if err := e.stageTar(ctx, live.Name, lu, lg, stg.Name, su, sg, ".", exclude, false); err != nil {
		return nil, err
	}
	out := map[string]any{"name": stg.Name, "config": "none", "database_pointed": false, "mail_blocked": false}

	// 3. Email off before the site can run (WordPress).
	if wp {
		if err := e.stageMailBlock(ctx, job); err != nil {
			return nil, err
		}
		out["mail_blocked"] = true
	}
	if n, err := e.stageRelink(ctx, job, live.Name, stg.Name); err != nil {
		return nil, err
	} else if n > 0 {
		out["links_fixed"] = n
	}

	// 4. Its own config, pointed at the staging database and address.
	password := ""
	if p.Database != "" {
		if password, err = dbPassword(e.path(filepath.Join(appsDir, stg.Name)), stgDB.Name); err != nil {
			return nil, err
		}
		job.secrets = append(job.secrets, password)
	}
	switch {
	case wp:
		rel := e.wpConfigRel(live.Name)
		src, err := e.readAppFile(live.Name, rel)
		if err != nil {
			return nil, errors.New("could not read the live site's wp-config.php")
		}
		cfg, err := stageWPConfig(src, live.Domain, stg.Domain, stgDB.Name, password)
		if err != nil {
			return nil, err
		}
		if err := job.writeFile(ctx, "stage-config", filepath.Join(appsDir, stg.Name, rel), cfg, false); err != nil {
			return nil, err
		}
		out["config"], out["database_pointed"] = "wordpress", true
	default:
		src, err := e.readAppFile(live.Name, ".env")
		if err != nil {
			break // no .env: the app's own settings were copied as they are
		}
		laravel := e.hasFile(live.Name, "artisan")
		env, pointed := stageEnv(src, liveDB.Name, stgDB.Name, password, live.Domain, stg.Domain, laravel)
		if err := job.writeFile(ctx, "stage-env", filepath.Join(appsDir, stg.Name, ".env"), env, false); err != nil {
			return nil, err
		}
		out["config"], out["database_pointed"] = "env", pointed
	}

	// 5. The database, loaded with the staging app's own login.
	if p.Database != "" {
		work, err := e.stageWorkDir(stg.Name)
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(work)
		dump := filepath.Join(work, "database.sql")
		if err := e.stageDump(ctx, liveDB, dump); err != nil {
			return nil, err
		}
		if err := e.stageLoad(ctx, stgDB, stg, su, sg, dump); err != nil {
			return nil, fmt.Errorf("could not load the copy into the staging database: %s", job.scrub(err.Error()))
		}
		_ = os.Remove(dump)
		if wp {
			if err := e.wpReplaceURLs(ctx, stg, live.Domain, stg.Domain); err != nil {
				return nil, err
			}
		}
		out["database"] = true
	}
	return out, nil
}

// stageWeb writes the staging app's web config (noindex, and the live app's site rules).
func (e *AppEnv) stageWeb(ctx context.Context, old, next appRecord) error {
	web, err := e.openWeb(ctx, old.Name, false)
	if err != nil {
		return err
	}
	if err := web.write(next, false); err != nil {
		web.putBack()
		return err
	}
	if err := web.test(ctx, "the staging settings"); err != nil {
		web.putBack()
		return err
	}
	if err := web.reload(ctx); err != nil {
		web.undo(ctx)
		return err
	}
	if err := e.saveApp(next); err != nil {
		web.undo(ctx)
		return err
	}
	return nil
}

func (e *AppEnv) hasFile(app, rel string) bool {
	fi, err := os.Lstat(e.path(filepath.Join(appsDir, app, rel)))
	return err == nil && fi.Mode().IsRegular()
}

// stageConfigExcludes lists the config files that never travel between live and staging:
// wp-config.php and every .env file (they hold the database password and the address).
func (e *AppEnv) stageConfigExcludes(app string) []string {
	out := []string{"./wp-config.php", "./public/wp-config.php"}
	ents, _ := os.ReadDir(e.path(filepath.Join(appsDir, app)))
	for _, x := range ents {
		if strings.HasPrefix(x.Name(), ".env") && configNameRe.MatchString(x.Name()) {
			out = append(out, "./"+x.Name())
		}
	}
	return out
}

// stageTar copies sub (relative, "./..."), from one app folder into the same place in another.
// tar reads as the first app's user and writes as the second's.
func (e *AppEnv) stageTar(ctx context.Context, from string, fu, fg int, to string, tu, tg int, sub string, exclude []string, skipOld bool) error {
	args := []string{"-c", "--one-file-system", "--anchored", "--no-wildcards", "--warning=no-file-changed", "--warning=no-file-removed"}
	for _, x := range exclude {
		args = append(args, "--exclude="+x)
	}
	args = append(args, "-C", filepath.Join(appsDir, from), "-f", "-", sub)
	srcName, srcArgs := setpriv(fu, fg, "tar", args...)
	dstName, dstArgs := setpriv(tu, tg, "tar", append([]string{"-x", "-C", filepath.Join(appsDir, to)},
		append(tarModeArgs(skipOld), "--no-same-owner", "--delay-directory-restore", "-f", "-")...)...)
	srcErr, dstErr, stderr := e.pipeCommands(ctx, srcName, srcArgs, dstName, dstArgs)
	if dstErr != nil || (srcErr != nil && !tarSoftFail(srcErr)) {
		return fmt.Errorf("could not copy the files: %s", lastLine(stderr, errors.Join(srcErr, dstErr)))
	}
	return nil
}

// stageMailBlock adds the must-use plugin that stops all email on the staging copy.
func (e *AppEnv) stageMailBlock(ctx context.Context, job *fwJob) error {
	dir := filepath.Join(appsDir, job.rec.Name, "public", "wp-content", "mu-plugins")
	if _, err := job.run(ctx, "stage-mu", "could not make the mu-plugins folder", fwShortTimeout, "", nil, "/usr/bin/mkdir", "-p", "--", dir); err != nil {
		return err
	}
	return job.writeFile(ctx, "stage-nomail", filepath.Join(dir, stageMailPlugin), stageMailPHP, false)
}

// stageRelink points links that lead into the other app's folder at the same place in this one
// (for example Laravel's public/storage). They are found without following any link and
// changed by the app's own user. Links with unusual characters are left alone.
func (e *AppEnv) stageRelink(ctx context.Context, job *fwJob, from, to string) (int, error) {
	home := e.path(filepath.Join(appsDir, to))
	root, err := os.OpenRoot(home)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	oldBase := filepath.Join(appsDir, from)
	type link struct{ path, target string }
	var links []link
	var seen int
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if seen++; seen > maxPointEntries {
			return fs.SkipAll
		}
		if rel != "." && d.IsDir() && !strings.Contains(rel, "/") && matchTopExcluded(rel) {
			return fs.SkipDir // server-owned folders are not part of the copy
		}
		if d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		target, err := root.Readlink(rel)
		if err != nil || (target != oldBase && !strings.HasPrefix(target, oldBase+"/")) {
			return nil
		}
		if len(links) >= stageMaxLinks {
			return fs.SkipAll
		}
		links = append(links, link{filepath.Join(appsDir, to, filepath.FromSlash(rel)), filepath.Join(appsDir, to) + strings.TrimPrefix(target, oldBase)})
		return nil
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, l := range links {
		if !stagePathRe.MatchString(l.path) || !stagePathRe.MatchString(l.target) || strings.Contains(l.path+l.target, "/../") {
			continue
		}
		if _, err := job.run(ctx, "stage-link", "could not fix a link", fwShortTimeout, "", nil, "/usr/bin/ln", "-sfn", "--", l.target, l.path); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func matchTopExcluded(name string) bool {
	for _, x := range migrateExcluded {
		if x == name {
			return true
		}
	}
	return false
}

// stageWorkDir is a fresh root-only folder for one app's database dump.
func (e *AppEnv) stageWorkDir(app string) (string, error) {
	dir := filepath.Join(e.StateDir, "staging", app)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, os.Chmod(filepath.Dir(dir), 0o700)
}

// stageDump saves a database to file. MariaDB and MySQL dumps lose their DEFINER
// clauses, so views and triggers can be made by the receiving app's own login.
func (e *AppEnv) stageDump(ctx context.Context, d dbRecord, file string) error {
	fail := func(out string, err error) error {
		return fmt.Errorf("could not save the database %s: %s", d.Name, scrubSecret(lastLine(out, err)))
	}
	if d.postgres() {
		if out, err := e.pgDump(ctx, d.Name, file); err != nil {
			return fail(out, err)
		}
		_ = os.Chmod(file, 0o600)
		return pgDumpSafe(file)
	}
	raw := file + ".raw"
	defer os.Remove(raw)
	if out, err := e.runDump(ctx, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--result-file="+raw, d.Name); err != nil {
		return fail(out, err)
	}
	in, err := os.Open(raw)
	if err != nil {
		return fail("", err)
	}
	defer in.Close()
	w, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	go stripDefiners(in, pw)
	_, err = io.Copy(w, pr)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail("", err)
	}
	if _, err := checkDump(file); err != nil {
		return fail("", err)
	}
	return nil
}

// stageLoad replaces a database with a dump, as the owning app's own login.
func (e *AppEnv) stageLoad(ctx context.Context, d dbRecord, rec appRecord, uid, gid int, dump string) error {
	password, err := dbPassword(e.path(filepath.Join(appsDir, rec.Name)), d.Name)
	if err != nil {
		return err
	}
	if d.postgres() {
		if err := e.pgReplace(ctx, uid, gid, d.Name, d.owner(), password, dump); err != nil {
			return err
		}
		return e.pgRegrantUsers(ctx, d)
	}
	charset, collation, err := e.dbCharset(ctx, d.Name)
	if err != nil {
		return err
	}
	return e.replaceDB(ctx, d.Name, charset, collation, dump, func(r io.Reader) error { return e.mariadbAsApp(ctx, d.Name, d.owner(), password, r) })
}

// wpReplaceURLs changes the site address in the WordPress database, as the app's user.
func (e *AppEnv) wpReplaceURLs(ctx context.Context, rec appRecord, from, to string) error {
	if !domainRe.MatchString(from) || !domainRe.MatchString(to) {
		return errors.New("invalid domain")
	}
	if err := e.ensureWPCLI(ctx); err != nil {
		return err
	}
	if _, err := e.wpResult(ctx, rec, "stage-urls", wpUpdateTimeout, false, "search-replace", "//"+from, "//"+to,
		"--all-tables-with-prefix", "--skip-columns=guid", "--skip-plugins", "--skip-themes", "--quiet"); err != nil {
		return fmt.Errorf("could not change the site address in the database: %v", err)
	}
	return nil
}

// stageWPConfig points a copy of wp-config.php at another database and address.
// Only plain quoted values are changed; anything else is refused, never guessed.
func stageWPConfig(src, liveDomain, stgDomain, db, password string) (string, error) {
	if !validDBName(db) || password == "" || strings.ContainsAny(password, `'\`) {
		return "", errors.New("invalid database login")
	}
	out := src
	for _, kv := range [][2]string{{"DB_NAME", db}, {"DB_USER", db}, {"DB_PASSWORD", password}} {
		re := regexp.MustCompile(`define\(\s*['"]` + kv[0] + `['"]\s*,\s*(?:'[^'\\\n]*'|"[^"\\$\n]*")\s*\)`)
		if len(re.FindAllStringIndex(out, -1)) != 1 {
			return "", fmt.Errorf("wp-config.php does not set %s in the usual way, so the staging copy can't be pointed at its own database", kv[0])
		}
		out = re.ReplaceAllLiteralString(out, "define( '"+kv[0]+"', '"+kv[1]+"' )")
	}
	return replaceDomain(out, liveDomain, stgDomain), nil
}

// replaceDomain changes "//from" to "//to" where from is the whole host name.
func replaceDomain(s, from, to string) string {
	re := regexp.MustCompile(`//` + regexp.QuoteMeta(from) + `([^A-Za-z0-9.-]|$)`)
	return re.ReplaceAllString(s, "//"+strings.ReplaceAll(to, "$", "")+"${1}")
}

var stageDBURLRe = regexp.MustCompile(`^(mysql|postgresql|pgsql)://([a-z][a-z0-9_]{2,31}):[^@\s"]*@([^/\s"]+)/([a-z][a-z0-9_]{2,31})(\?[^"\s]*)?$`)

// stageEnv points a copy of a .env file at the staging database and address.
// Database lines change only when they name the live database. Laravel mail goes to the log.
func stageEnv(src, liveDB, stgDB, password, liveDomain, stgDomain string, laravel bool) (string, bool) {
	unquote := func(v string) string { return strings.Trim(strings.TrimSpace(v), `"'`) }
	lines := strings.Split(src, "\n")
	key := func(l string) (string, string, bool) {
		k, v, ok := strings.Cut(l, "=")
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "export ")), v, ok
	}
	ours := false
	for _, l := range lines {
		if k, v, ok := key(l); ok && k == "DB_DATABASE" && liveDB != "" && unquote(v) == liveDB {
			ours = true
		}
	}
	pointed, mail := false, false
	for i, l := range lines {
		k, v, ok := key(l)
		if !ok {
			continue
		}
		switch k {
		case "DB_DATABASE", "DB_USERNAME":
			if ours {
				lines[i], pointed = k+"="+stgDB, true
			}
		case "DB_PASSWORD":
			if ours {
				lines[i] = k + "=" + password
			}
		case "DATABASE_URL":
			m := stageDBURLRe.FindStringSubmatch(unquote(v))
			if liveDB != "" && m != nil && m[2] == liveDB && m[4] == liveDB {
				lines[i], pointed = k+`="`+m[1]+"://"+stgDB+":"+password+"@"+m[3]+"/"+stgDB+m[5]+`"`, true
			}
		case "APP_URL":
			lines[i] = replaceDomain(l, liveDomain, stgDomain)
		case "MAIL_MAILER":
			if laravel {
				lines[i], mail = "MAIL_MAILER=log", true
			}
		}
	}
	out := strings.Join(lines, "\n")
	if laravel && !mail {
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += "MAIL_MAILER=log\n"
	}
	return out, pointed
}

// ---- Push ----

// stagePush is app.stage.push: staging goes back to live, with a restore point first
// and an automatic undo if the live site breaks.
func (e *AppEnv) stagePush(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Live            string `json:"live"`
		Staging         string `json:"staging"`
		Files           bool   `json:"files"`
		Uploads         bool   `json:"uploads"`
		Database        string `json:"database"`
		StagingDatabase string `json:"staging_database"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !p.Files && p.Database == "" {
		return nil, errors.New("choose files, the database, or both")
	}
	if p.Uploads && !p.Files {
		return nil, errors.New("uploads are pushed with the files")
	}
	live, stg, err := e.stageApps(p.Live, p.Staging, true)
	if err != nil {
		return nil, err
	}
	liveDB, stgDB, err := e.stageDBs(live, stg, p.Database, p.StagingDatabase)
	if err != nil {
		return nil, err
	}
	if e.composerBusy(ctx, live.Name) || e.composerBusy(ctx, stg.Name) {
		return nil, errors.New("Composer is still running for one of the apps; wait until it has finished")
	}
	if err := e.ensureTar(ctx); err != nil {
		return nil, err
	}
	before := e.checkSite(ctx, live)
	pt, err := e.takePoint(ctx, live, "staging", "push", before)
	if err != nil {
		return nil, fmt.Errorf("could not make a restore point of the live site, so nothing was pushed: %v", err)
	}
	pushErr := e.stagePushWork(ctx, live, stg, liveDB, stgDB, p.Files, p.Uploads)
	return map[string]any{"name": live.Name, "safety": e.finishUpdate(ctx, live, pt, pushErr, true)}, nil
}

func (e *AppEnv) stagePushWork(ctx context.Context, live, stg appRecord, liveDB, stgDB dbRecord, files, uploads bool) error {
	if !lockBackupTask(ctx, 2*time.Minute) {
		return errBackupBusy
	}
	defer backupTask.Unlock()
	lu, lg, err := e.Lookup(live.SystemUser)
	if err != nil {
		return errors.New("the live app's Linux user is missing")
	}
	su, sg, err := e.Lookup(stg.SystemUser)
	if err != nil {
		return errors.New("the staging app's Linux user is missing")
	}
	job := &fwJob{e: e, rec: live}
	stgHome := e.path(filepath.Join(appsDir, stg.Name))
	if files {
		keep, fresh, err := keptFolders(stgHome)
		if err != nil {
			return fmt.Errorf("could not read the staging app's folder: %v", err)
		}
		exclude := append(e.stageConfigExcludes(stg.Name), "./"+filepath.ToSlash(stageMailPluginRel()))
		for _, x := range migrateExcluded {
			exclude = append(exclude, "./"+x)
		}
		for _, rel := range append(append([]string{}, keep...), fresh...) {
			exclude = append(exclude, "./"+filepath.ToSlash(rel))
		}
		if err := e.stageTar(ctx, stg.Name, su, sg, live.Name, lu, lg, ".", exclude, false); err != nil {
			return err
		}
		if uploads {
			for _, rel := range keep {
				if isUploadFolder(rel) {
					// Added only: files live already has are never changed or removed.
					if err := e.stageTar(ctx, stg.Name, su, sg, live.Name, lu, lg, "./"+filepath.ToSlash(rel), nil, true); err != nil {
						return err
					}
				}
			}
		}
		if _, err := e.stageRelink(ctx, job, stg.Name, live.Name); err != nil {
			return err
		}
	}
	// The email block belongs to staging only. It is never pushed; this removes one that got there anyway.
	if fi, err := os.Lstat(e.path(filepath.Join(appsDir, live.Name, stageMailPluginRel()))); err == nil && !fi.IsDir() {
		if _, err := job.run(ctx, "push-nomail", "could not remove the staging email block", fwShortTimeout, "", nil,
			"/usr/bin/rm", "-f", "--", filepath.Join(appsDir, live.Name, stageMailPluginRel())); err != nil {
			return err
		}
	}
	if liveDB.Name == "" {
		return nil
	}
	root, err := e.undoRoot()
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(root, live.Name+".push-"+time.Now().UTC().Format(timeStamp)+"-*")
	if err != nil {
		return err
	}
	keepJob := false
	defer func() {
		if !keepJob {
			_ = os.RemoveAll(work)
		}
	}()
	dump := filepath.Join(work, "database.sql")
	if err := e.stageDump(ctx, stgDB, dump); err != nil {
		return err
	}
	home := e.path(filepath.Join(appsDir, live.Name))
	homeInfo, err := os.Lstat(home)
	if err != nil || !homeInfo.IsDir() {
		return errors.New("the live app folder is missing on the server")
	}
	kj, err := e.putBack(ctx, &putBack{rec: live, uid: lu, gid: lg, home: home, homeInfo: homeInfo, job: work,
		dbs: []putBackDB{{rec: liveDB, dump: dump}}, what: "push"})
	if err != nil {
		keepJob = kj
		return err
	}
	if e.isWordPress(live.Name) {
		return e.wpReplaceURLs(ctx, live, stg.Domain, live.Domain)
	}
	return nil
}

// isUploadFolder is true for the kept folders that hold the site's uploaded files.
func isUploadFolder(rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, u := range stageUploads {
		if rel == u || strings.HasSuffix(rel, "/"+u) {
			return u != "files" || strings.Contains(rel, "sites/")
		}
	}
	return false
}

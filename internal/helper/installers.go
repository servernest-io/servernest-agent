// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// One-click installs for Laravel, Symfony, Drupal and Joomla, on an empty PHP app.
//
// The same rules as WordPress:
//   - Every step that touches the app's files or runs its PHP is a short-lived
//     systemd unit as the app's own user, in the same sandbox as cron jobs.
//     Root only downloads and checks the Joomla package, and never runs app PHP.
//   - Commands are fixed lists, without a shell. Nothing from the customer is on
//     a command line: names, titles and passwords go on stdin, in a file that
//     systemd (root) opens for the unit. systemd would expand $ and % in arguments.
//   - Step output goes to a root-only file, never the journal, because installers
//     can repeat what they were given. Errors are shown with secrets replaced.
//   - The database comes through db.create. The first admin password (Drupal,
//     Joomla) leaves the server only sealed to a one-time key from the API.
//   - The web rules go in first, so setup pages and stray PHP files are closed
//     before any file of the app exists. If any step fails, everything is undone.
//
// Where the code goes: Laravel and Symfony live in the app folder, so their own
// public folder is the web root and .env stays outside it. Drupal lives there too,
// with public -> web. Joomla is unpacked into public, the way it is meant to run.
// Composer projects then work with the Composer page (update and audit) as usual.

const (
	// Update together: the full package from Joomla's GitHub release, and the
	// SHA-256 published in the release notes (checked against the download, 2026-11-10).
	joomlaVersion   = "6.2.0"
	joomlaURL       = "https://github.com/joomla/joomla-cms/releases/download/" + joomlaVersion + "/Joomla_" + joomlaVersion + "-Stable-Full_Package.tar.gz"
	maxJoomlaDL     = 128 << 20
	fwStage         = ".servernest-install" // Composer makes the project here, then it moves up one level
	fwComposerStep  = 900                   // seconds for one Composer run
	fwStepTimeout   = 600                   // seconds for other steps
	fwShortTimeout  = 120
	fwMaxOutput     = 1 << 20
	fwRunDir        = "/run/servernest-helper" // tmpfs, root-only files: unit input never touches the disk
	fwDrupalProfile = "standard"
)

var fwSafeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)

// joomlaSHA256 is a var only so tests can pin their own bytes.
var joomlaSHA256 = "f7a4c3962c4a8682f5847ea9d47d2848f6eb475109805935c9e19a5c6511829d"

type fwKind struct {
	label    string
	cms      bool   // has an admin user (and a password shown once)
	minPHP   string // the oldest PHP the current release supports
	composer string // the official Composer project; "" downloads a package
}

// fwExts are the PHP extensions (names as "php -m" prints them) each one needs to
// install and run. They are all on the phpExtPackages list, so a missing one is
// installed from the system's own packages (apt, dnf or zypper), as for Redis.
// On Rocky and openSUSE some come in other packages or are built in; phpExtPackage
// names the Debian package and the package helpers turn it into the system's.
var fwExts = map[string][]string{
	"laravel": {"curl", "dom", "mbstring", "pdo_mysql", "xml", "zip"},
	"symfony": {"curl", "dom", "intl", "mbstring", "pdo_mysql", "xml", "zip"},
	"drupal":  {"curl", "dom", "gd", "mbstring", "pdo_mysql", "simplexml", "xml", "zip"},
	"joomla":  {"curl", "dom", "gd", "intl", "mbstring", "mysqli", "simplexml", "xml", "zip"},
}

var fwKinds = map[string]fwKind{
	"laravel": {label: "Laravel", minPHP: "8.2", composer: "laravel/laravel"},
	"symfony": {label: "Symfony", minPHP: "8.2", composer: "symfony/skeleton"},
	"drupal":  {label: "Drupal", cms: true, minPHP: "8.3", composer: "drupal/recommended-project"},
	"joomla":  {label: "Joomla", cms: true, minPHP: "8.3"},
}

// appFramework in the app record turns on the framework's web rules for every
// stack, so they come back with any later config rewrite or stack switch.
type appFramework struct {
	Name     string `json:"name"`
	Database string `json:"database"`
	Version  string `json:"version,omitempty"`
}

// InstallerActions returns the one-click install handler.
func InstallerActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{"app.framework.install": e.fwInstall}
}

func fwHome(app string) string { return filepath.Join(appsDir, app) }

// fwEmptyApp refuses an app that already has a site, and returns the names in the
// app folder now, so a failed install knows what it added. Only the placeholder
// page may be in public. Other entries must be ServerNest's own folders or hidden ones.
func (e *AppEnv) fwEmptyApp(app string) (map[string]bool, error) {
	pub := e.path(filepath.Join(fwHome(app), "public"))
	fi, err := os.Lstat(pub)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("this app deploys from Git or was changed by hand. One-click installs need an empty app")
	}
	if err != nil || !fi.IsDir() {
		return nil, errors.New("the app's public folder is missing")
	}
	entries, err := os.ReadDir(pub)
	if err != nil {
		return nil, err
	}
	for _, x := range entries {
		if x.Name() != "index.html" {
			return nil, errors.New("this app already has files in its public folder. One-click installs need an empty app")
		}
	}
	top, err := os.ReadDir(e.path(fwHome(app)))
	if err != nil {
		return nil, err
	}
	before := map[string]bool{}
	ours := map[string]bool{"public": true, "tmp": true, "sessions": true, "logs": true}
	for _, x := range top {
		n := x.Name()
		if n == fwStage {
			continue // left by an install that was cut off; the next one clears it
		}
		if !ours[n] && (!strings.HasPrefix(n, ".") || strings.HasPrefix(n, ".env")) {
			return nil, fmt.Errorf("this app already has %s in its folder. One-click installs need an empty app", clip(n, 60))
		}
		before[n] = true
	}
	return before, nil
}

// fwJob runs the steps of one install and knows the secrets to hide in errors.
type fwJob struct {
	e       *AppEnv
	rec     appRecord
	secrets []string
}

func (j *fwJob) scrub(s string) string {
	for _, x := range j.secrets {
		if len(x) >= 8 {
			s = strings.ReplaceAll(s, x, "***")
		}
	}
	return s
}

// inputFile writes a unit's stdin to a root-only file on tmpfs. systemd opens it for the unit.
func (e *AppEnv) inputFile(content string) (string, error) {
	dir := e.path(fwRunDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "install-*")
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// run is one step as the app's user. input (may be empty) goes on stdin, extra are
// more unit options, and cmd is the fixed command. It returns the step's output.
func (j *fwJob) run(ctx context.Context, step, what string, timeout int, input string, extra []string, cmd ...string) (string, error) {
	e, rec := j.e, j.rec
	dir := filepath.Join(e.StateDir, "installer")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	res := filepath.Join(dir, rec.Name+"-"+step+".out")
	_ = os.Remove(res)
	defer os.Remove(res)
	home := fwHome(rec.Name)
	args := []string{"--unit=servernest-app-" + rec.Name + "-install-" + step, "--description=ServerNest install step " + step + " for app " + rec.Name,
		"--wait", "--collect", "--quiet"}
	for _, l := range strings.Split(strings.TrimSpace(sandbox(rec.Name)), "\n") {
		args = append(args, "-p", l)
	}
	args = append(args, "-p", "SyslogIdentifier=app-"+rec.Name+"-install", "-p", "UMask=0027",
		"-p", "StandardOutput=append:"+res, "-p", "StandardError=append:"+res,
		"-E", "HOME="+home, "-E", "PATH=/usr/local/bin:/usr/bin:/bin", "-E", "LC_ALL=C.UTF-8",
		"-E", "COMPOSER_HOME="+home+"/.composer", "-E", "COMPOSER_NO_INTERACTION=1")
	if input != "" {
		in, err := e.inputFile(input)
		if err != nil {
			return "", err
		}
		defer os.Remove(in)
		args = append(args, "-p", "StandardInput=file:"+in)
	}
	args = append(args, extra...)
	args = append(args, "/usr/bin/timeout", "--kill-after=30", strconv.Itoa(timeout))
	args = append(args, cmd...)
	out, runErr := e.Run(ctx, "systemd-run", args...)
	var log []byte
	if f, err := os.Open(res); err == nil {
		log, _ = io.ReadAll(io.LimitReader(f, fwMaxOutput))
		f.Close()
	}
	if runErr != nil {
		why := tailLines(string(log), 4, 400)
		if why == "" {
			why = lastLine(out, runErr)
		}
		return "", fmt.Errorf("%s: %s", what, j.scrub(why))
	}
	return string(log), nil
}

// tailLines keeps the last n lines that say something, at most max bytes.
func tailLines(s string, n, max int) string {
	var keep []string
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0 && len(keep) < n; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "#!") {
			continue
		}
		keep = append([]string{clip(l, 200)}, keep...)
	}
	return clip(strings.Join(keep, " / "), max)
}

// phpArgv is a PHP script for stdin that starts a PHP command-line tool with the
// given arguments. They only exist inside PHP, so a password among them is never
// in the process list or the unit. base64 keeps every value out of the PHP syntax.
func phpArgv(entry string, args ...string) string {
	b, _ := json.Marshal(append([]string{entry}, args...))
	return "<?php\n// Made by ServerNest for one install step.\n" +
		"$a = json_decode(base64_decode('" + base64.StdEncoding.EncodeToString(b) + "'), true);\n" +
		"$_SERVER['argv'] = $argv = $a;\n$_SERVER['argc'] = $argc = count($a);\n" +
		"$_SERVER['SCRIPT_NAME'] = $_SERVER['SCRIPT_FILENAME'] = $_SERVER['PHP_SELF'] = $a[0];\n" +
		"require $a[0];\n"
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// joomlaDownload gets the pinned release and checks its SHA-256. It returns a root-only file.
func (e *AppEnv) joomlaDownload(ctx context.Context, app string) (string, error) {
	dir := filepath.Join(e.StateDir, "installer")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	file := filepath.Join(dir, app+"-joomla.tar.gz")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if err := e.fetch(ctx, joomlaURL, io.MultiWriter(f, h), maxJoomlaDL); err != nil {
		_ = os.Remove(file)
		return "", fmt.Errorf("could not download Joomla: %v", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != joomlaSHA256 {
		_ = os.Remove(file)
		return "", errors.New("the Joomla download did not match its published checksum, so it was not installed")
	}
	return file, nil
}

func (e *AppEnv) fwInstall(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name       string `json:"name"`
		Framework  string `json:"framework"`
		Database   string `json:"database"`
		Title      string `json:"title"`
		AdminUser  string `json:"admin_user"`
		AdminEmail string `json:"admin_email"`
		RevealKey  string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	kind, ok := fwKinds[p.Framework]
	if !ok {
		return nil, errors.New("framework must be laravel, symfony, drupal or joomla")
	}
	if !validDBName(p.Database) {
		return nil, errors.New("that is not a valid database name")
	}
	var revealKey *[32]byte
	if kind.cms {
		if !wpTitleRe.MatchString(p.Title) {
			return nil, errors.New("the site title has characters that are not allowed")
		}
		if !wpUserRe.MatchString(p.AdminUser) {
			return nil, errors.New("the admin user name has characters that are not allowed")
		}
		if len(p.AdminEmail) > 190 || !wpEmailRe.MatchString(p.AdminEmail) {
			return nil, errors.New("that is not a valid admin email address")
		}
		k, err := parseRevealKey(p.RevealKey)
		if err != nil {
			return nil, err
		}
		revealKey = k
	} else if p.Title != "" || p.AdminUser != "" || p.AdminEmail != "" || p.RevealKey != "" {
		return nil, fmt.Errorf("%s has no admin user to set up", kind.label)
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) || rec.SystemUser != appUser(rec.Name) {
		return nil, fmt.Errorf("%s needs a PHP app", kind.label)
	}
	if rec.WordPress != nil || rec.Framework != nil {
		return nil, errors.New("this app already has a one-click install")
	}
	if rec.Git != nil {
		return nil, errors.New("this app deploys from Git. One-click installs need an empty app")
	}
	if versionLess(rec.PHPVersion, kind.minPHP) {
		return nil, fmt.Errorf("%s needs PHP %s or newer. Change the app's PHP version first", kind.label, kind.minPHP)
	}
	before, err := e.fwEmptyApp(rec.Name)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(e.path(phpBinPath(rec.PHPVersion))); err != nil {
		return nil, fmt.Errorf("PHP %s command line is not installed on this server", rec.PHPVersion)
	}
	if err := e.fwEnsureExts(ctx, rec, p.Framework); err != nil {
		return nil, err
	}
	if kind.composer != "" {
		if err := e.ensureComposer(ctx, rec); err != nil {
			return nil, err
		}
	}
	var tarball string
	if p.Framework == "joomla" {
		if tarball, err = e.joomlaDownload(ctx, rec.Name); err != nil {
			return nil, err
		}
		defer os.Remove(tarball)
	}

	// The database password is sealed to a key that only lives here, so it is only
	// ever in memory and in the app's own settings file.
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dbOut, err := e.internalOp(ctx, e.dbCreate, map[string]any{"app": rec.Name, "name": p.Database,
		"reveal_key": base64.StdEncoding.EncodeToString(pub[:])})
	if err != nil {
		return nil, fmt.Errorf("could not create the database: %v", err)
	}
	dbPassword, err := openSealed(dbOut, pub, priv)
	if err != nil {
		_, _ = e.internalOp(ctx, e.dbDelete, map[string]any{"name": p.Database})
		return nil, err
	}
	adminPassword := ""
	if kind.cms {
		if adminPassword, err = newPassword(); err != nil {
			_, _ = e.internalOp(ctx, e.dbDelete, map[string]any{"name": p.Database})
			return nil, err
		}
	}
	j := &fwJob{e: e, rec: rec, secrets: []string{dbPassword, adminPassword}}

	// From here on, undo everything if a step fails.
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		_, _ = e.internalOp(ctx, e.dbDelete, map[string]any{"name": p.Database})
		return nil, err
	}
	fail := func(cause error) (any, error) {
		// The clean-up must still run when the step failed because time ran out.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
		defer cancel()
		j.clean(uctx, before)
		web.undo(uctx)
		_ = e.saveApp(rec)
		_ = e.internalOpErr(uctx, e.dbDelete, map[string]any{"name": p.Database})
		return nil, errors.New(j.scrub(cause.Error()))
	}

	// 1. Web rules first, so setup pages and stray PHP files are closed before any file exists.
	next := rec
	next.Framework = &appFramework{Name: p.Framework, Database: p.Database}
	if p.Framework == "joomla" {
		next.Framework.Version = joomlaVersion
	}
	if err := web.write(next, false); err != nil {
		return fail(err)
	}
	if err := web.test(ctx, "the "+kind.label+" rules"); err != nil {
		return fail(err)
	}
	if err := web.reload(ctx); err != nil {
		return fail(err)
	}
	if err := e.saveApp(next); err != nil {
		return fail(err)
	}

	// 2. The install itself.
	switch p.Framework {
	case "laravel":
		err = j.laravel(ctx, dbPassword, p.Database)
	case "symfony":
		err = j.symfony(ctx, dbPassword, p.Database)
	case "drupal":
		err = j.drupal(ctx, dbPassword, p.Database, p.Title, p.AdminUser, p.AdminEmail, adminPassword)
	case "joomla":
		err = j.joomla(ctx, tarball, dbPassword, p.Database, p.Title, p.AdminUser, p.AdminEmail, adminPassword)
	}
	if err != nil {
		return fail(err)
	}

	out := map[string]any{"name": rec.Name, "framework": p.Framework, "database": p.Database}
	if next.Framework.Version != "" {
		out["version"] = next.Framework.Version
	}
	if kind.cms {
		sealed, err := box.SealAnonymous(nil, []byte(adminPassword), revealKey, rand.Reader)
		if err != nil {
			return fail(err)
		}
		out["admin_user"] = p.AdminUser
		out["sealed_password"] = base64.StdEncoding.EncodeToString(sealed)
	}
	return out, nil
}

// fwEnsureExts installs the PHP extensions the framework needs that the app's PHP
// version lacks, then reloads its PHP-FPM so the site loads them too. Nothing of the
// app has been touched yet, so a failure here leaves it as it was.
func (e *AppEnv) fwEnsureExts(ctx context.Context, rec appRecord, framework string) error {
	label := fwKinds[framework].label
	missing := func() []string {
		out, _ := e.Run(ctx, phpCli(rec.PHPVersion), "-m")
		var miss []string
		for _, m := range fwExts[framework] {
			if !hasModule(out, m) {
				miss = append(miss, m)
			}
		}
		return miss
	}
	miss := missing()
	if len(miss) == 0 {
		return nil
	}
	var pkgs []string
	for _, m := range miss {
		pkg, ok := phpExtPackage(rec.PHPVersion, m)
		if !ok {
			return fmt.Errorf("%s needs the PHP extension %s, which ServerNest can't install", label, m)
		}
		if !slices.Contains(pkgs, pkg) {
			pkgs = append(pkgs, pkg)
		}
	}
	if err := aptInstall(ctx, e.Run, pkgs...); err != nil {
		return fmt.Errorf("%s needs these PHP %s extensions, and they could not be installed: %s. %v", label, rec.PHPVersion, strings.Join(miss, ", "), err)
	}
	if still := missing(); len(still) > 0 {
		return fmt.Errorf("%s needs these PHP %s extensions, and they are still missing after installing the packages: %s", label, rec.PHPVersion, strings.Join(still, ", "))
	}
	if out, err := e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(rec.PHPVersion)); err != nil {
		return fmt.Errorf("could not reload PHP %s after adding extensions: %s", rec.PHPVersion, lastLine(out, err))
	}
	return nil
}

// composerCmd is Composer with the app's own PHP and fixed flags.
func (j *fwJob) composerCmd(args ...string) []string {
	cmd := append([]string{phpBinPath(j.rec.PHPVersion), composerBin}, args...)
	if len(args) > 0 && args[0] == "config" { // "config" has no --no-progress option
		return append(cmd, "--no-interaction", "--no-ansi")
	}
	return append(cmd, "--no-interaction", "--no-progress", "--no-ansi")
}

// createProject makes the official Composer project and moves it into the app folder.
// The placeholder public folder goes first; Laravel and Symfony bring their own.
func (j *fwJob) createProject(ctx context.Context, pkg string, extra ...string) error {
	home := fwHome(j.rec.Name)
	stage := filepath.Join(home, fwStage)
	if _, err := j.run(ctx, "stage", "could not prepare the install folder", fwShortTimeout, "", nil, "/usr/bin/rm", "-rf", "--", stage); err != nil {
		return err
	}
	args := append([]string{"create-project", pkg, stage, "--no-dev", "--prefer-dist"}, extra...)
	if _, err := j.run(ctx, "create", "Composer could not make the project", fwComposerStep, "", nil, j.composerCmd(args...)...); err != nil {
		return err
	}
	pub := filepath.Join(home, "public")
	if _, err := j.run(ctx, "placeholder", "could not remove the placeholder page", fwShortTimeout, "", nil,
		"/usr/bin/rm", "-f", "--", filepath.Join(pub, "index.html")); err != nil {
		return err
	}
	if _, err := j.run(ctx, "unpublic", "could not remove the empty public folder", fwShortTimeout, "", nil, "/usr/bin/rmdir", "--", pub); err != nil {
		return err
	}
	// -n never replaces anything. What could not move stays, and rmdir then fails.
	if _, err := j.run(ctx, "move", "could not move the project into the app folder", fwShortTimeout, "", nil,
		"/usr/bin/find", stage, "-mindepth", "1", "-maxdepth", "1", "-exec", "/usr/bin/mv", "-n", "-t", home, "--", "{}", "+"); err != nil {
		return err
	}
	_, err := j.run(ctx, "unstage", "some project files could not be moved into the app folder", fwShortTimeout, "", nil, "/usr/bin/rmdir", "--", stage)
	return err
}

// writeFile writes a private file as the app's user (only it can read it: PHP runs as that user).
func (j *fwJob) writeFile(ctx context.Context, step, path, content string, appendTo bool) error {
	cmd := []string{"/usr/bin/dd", "of=" + path, "status=none"}
	if appendTo {
		cmd = append(cmd, "oflag=append", "conv=notrunc")
	}
	_, err := j.run(ctx, step, "could not write "+filepath.Base(path), fwShortTimeout, content, []string{"-p", "UMask=0077"}, cmd...)
	return err
}

func laravelEnv(rec appRecord, db, password, key string) string {
	return "# Made by ServerNest. Keep this file private.\n" +
		"APP_NAME=" + rec.Name + "\nAPP_ENV=production\nAPP_KEY=base64:" + key + "\nAPP_DEBUG=false\nAPP_URL=http://" + rec.Domain + "\n\n" +
		"LOG_CHANNEL=stack\nLOG_STACK=single\nLOG_LEVEL=error\n\n" +
		"DB_CONNECTION=mysql\nDB_HOST=localhost\nDB_PORT=3306\nDB_DATABASE=" + db + "\nDB_USERNAME=" + db + "\nDB_PASSWORD=" + password + "\n\n" +
		"SESSION_DRIVER=database\nSESSION_LIFETIME=120\nCACHE_STORE=database\nQUEUE_CONNECTION=database\nFILESYSTEM_DISK=local\nMAIL_MAILER=log\n"
}

func (j *fwJob) laravel(ctx context.Context, dbPassword, db string) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	key := base64.StdEncoding.EncodeToString(raw)
	j.secrets = append(j.secrets, key)
	// The project's own scripts would make a SQLite database and run migrations on it; we do those steps here.
	if err := j.createProject(ctx, "laravel/laravel", "--no-scripts"); err != nil {
		return err
	}
	home := fwHome(j.rec.Name)
	if err := j.writeFile(ctx, "env", filepath.Join(home, ".env"), laravelEnv(j.rec, db, dbPassword, key), false); err != nil {
		return err
	}
	php := phpBinPath(j.rec.PHPVersion)
	artisan := filepath.Join(home, "artisan")
	if _, err := j.run(ctx, "migrate", "the database tables could not be made", fwStepTimeout, "", nil, php, artisan, "migrate", "--force", "--no-interaction", "--no-ansi"); err != nil {
		return err
	}
	_, err := j.run(ctx, "storage-link", "the public storage link could not be made", fwShortTimeout, "", nil, php, artisan, "storage:link", "--no-interaction", "--no-ansi")
	return err
}

func symfonyEnv(db, password, secret string) string {
	return "# Made by ServerNest. Keep this file private.\nAPP_ENV=prod\nAPP_DEBUG=0\nAPP_SECRET=" + secret + "\n" +
		"DATABASE_URL=\"mysql://" + db + ":" + password + "@localhost:3306/" + db + "?charset=utf8mb4\"\n"
}

func (j *fwJob) symfony(ctx context.Context, dbPassword, db string) error {
	secret, err := randomHex(16)
	if err != nil {
		return err
	}
	j.secrets = append(j.secrets, secret)
	if err := j.createProject(ctx, "symfony/skeleton"); err != nil {
		return err
	}
	home := fwHome(j.rec.Name)
	// Before anything else runs: production settings, so no debug tools are needed or loaded.
	if err := j.writeFile(ctx, "env", filepath.Join(home, ".env.local"), symfonyEnv(db, dbPassword, secret), false); err != nil {
		return err
	}
	if _, err := j.run(ctx, "no-docker", "Composer could not change a setting", fwShortTimeout, "", nil,
		j.composerCmd("config", "--json", "extra.symfony.docker", "false")...); err != nil {
		return err
	}
	_, err = j.run(ctx, "webapp", "Composer could not add the web app packages", fwComposerStep, "", nil,
		j.composerCmd("require", "symfony/webapp-pack", "--update-no-dev")...)
	return err
}

// drupalSettings goes at the end of settings.php before the install. The installer
// adds the database and a random salt. Config exports live outside the web root.
func drupalSettings(domain string) string {
	d := strings.ReplaceAll(domain, ".", `\.`)
	return "\n// Added by ServerNest.\n$settings['config_sync_directory'] = '../config/sync';\n" +
		"$settings['trusted_host_patterns'] = ['^" + d + "$', '^www\\." + d + "$'];\n"
}

func (j *fwJob) drupal(ctx context.Context, dbPassword, db, title, user, email, adminPassword string) error {
	if err := j.createProject(ctx, "drupal/recommended-project"); err != nil {
		return err
	}
	home := fwHome(j.rec.Name)
	if _, err := j.run(ctx, "drush", "Composer could not add Drush", fwComposerStep, "", nil, j.composerCmd("require", "drush/drush", "--update-no-dev")...); err != nil {
		return err
	}
	site := filepath.Join(home, "web", "sites", "default")
	if _, err := j.run(ctx, "settings", "could not make settings.php", fwShortTimeout, "", nil,
		"/usr/bin/cp", "--", filepath.Join(site, "default.settings.php"), filepath.Join(site, "settings.php")); err != nil {
		return err
	}
	if err := j.writeFile(ctx, "settings-add", filepath.Join(site, "settings.php"), drupalSettings(j.rec.Domain), true); err != nil {
		return err
	}
	if _, err := j.run(ctx, "config-dir", "could not make the config folder", fwShortTimeout, "", nil,
		"/usr/bin/mkdir", "-p", "--", filepath.Join(home, "config", "sync")); err != nil {
		return err
	}
	script := phpArgv(filepath.Join(home, "vendor", "drush", "drush", "drush.php"), "site:install", fwDrupalProfile, "--yes",
		"--db-url=mysql://"+db+":"+dbPassword+"@localhost/"+db, "--site-name="+title, "--site-mail="+email,
		"--account-name="+user, "--account-mail="+email, "--account-pass="+adminPassword, "--uri=http://"+j.rec.Domain)
	if _, err := j.run(ctx, "site-install", "Drupal could not be installed", fwStepTimeout, script, nil, phpBinPath(j.rec.PHPVersion)); err != nil {
		return err
	}
	// The web root goes live last: public -> web, a link the app's user owns.
	_, err := j.run(ctx, "public-link", "could not point the web root at Drupal", fwShortTimeout, "", nil, "/usr/bin/ln", "-s", "web", filepath.Join(home, "public"))
	return err
}

func (j *fwJob) joomla(ctx context.Context, tarball, dbPassword, db, title, user, email, adminPassword string) error {
	pub := filepath.Join(fwHome(j.rec.Name), "public")
	// systemd (root) opens the checked file, so the app user never gets a path to it.
	if _, err := j.run(ctx, "unpack", "could not unpack Joomla", fwStepTimeout, "", []string{"-p", "StandardInput=file:" + tarball},
		"/usr/bin/tar", "-xzf", "-", "-C", pub, "--no-same-owner", "--no-same-permissions"); err != nil {
		return err
	}
	prefix, err := randomHex(2)
	if err != nil {
		return err
	}
	script := phpArgv(filepath.Join(pub, "installation", "joomla.php"), "install", "--no-interaction",
		"--site-name="+title, "--admin-user="+user, "--admin-username="+user, "--admin-password="+adminPassword, "--admin-email="+email,
		"--db-type=mysqli", "--db-host=localhost", "--db-user="+db, "--db-pass="+dbPassword, "--db-name="+db,
		"--db-prefix=j"+prefix+"_", "--db-encryption=0")
	if _, err := j.run(ctx, "site-install", "Joomla could not be installed", fwStepTimeout, script, nil, phpBinPath(j.rec.PHPVersion)); err != nil {
		return err
	}
	// Joomla removes its installation folder itself. Make sure, then drop the placeholder page.
	if _, err := j.run(ctx, "tidy", "could not remove the installation folder", fwShortTimeout, "", nil,
		"/usr/bin/rm", "-rf", "--", filepath.Join(pub, "installation"), filepath.Join(pub, "index.html")); err != nil {
		return err
	}
	return nil
}

// clean undoes the files of a failed install, as the app's user: what was added to
// the app folder goes, and public is the empty placeholder again. ServerNest's own
// .servernest folder stays; the database removal takes its file out.
func (j *fwJob) clean(ctx context.Context, before map[string]bool) {
	home := fwHome(j.rec.Name)
	var added []string
	if top, err := os.ReadDir(j.e.path(home)); err == nil {
		for _, x := range top {
			// Only plain names: systemd would expand $ and % in a name the app's user made.
			if !before[x.Name()] && x.Name() != "public" && x.Name() != ".servernest" && fwSafeName.MatchString(x.Name()) {
				added = append(added, filepath.Join(home, x.Name()))
			}
		}
	}
	sort.Strings(added)
	if len(added) > 0 {
		// Drupal makes its settings folder read-only, so make it writable before removing it.
		_, _ = j.run(ctx, "clean-mode", "clean-up", fwShortTimeout, "", nil, append([]string{"/usr/bin/chmod", "-R", "u+w", "--"}, added...)...)
		_, _ = j.run(ctx, "clean", "clean-up", fwShortTimeout, "", nil, append([]string{"/usr/bin/rm", "-rf", "--"}, added...)...)
	}
	pub := filepath.Join(home, "public")
	if fi, err := os.Lstat(j.e.path(pub)); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		_, _ = j.run(ctx, "clean-link", "clean-up", fwShortTimeout, "", nil, "/usr/bin/rm", "-f", "--", pub)
	}
	_, _ = j.run(ctx, "clean-public", "clean-up", fwShortTimeout, "", nil, "/usr/bin/mkdir", "-p", "--", pub)
	_, _ = j.run(ctx, "clean-files", "clean-up", fwShortTimeout, "", nil, "/usr/bin/find", pub, "-mindepth", "1", "-delete")
	_, _ = j.run(ctx, "clean-page", "clean-up", fwShortTimeout, placeholder(j.rec.Domain), nil, "/usr/bin/dd", "of="+filepath.Join(pub, "index.html"), "status=none")
}

// --- Web rules ---
//
// Only the framework's own front controllers run as PHP. Any other .php file
// (an upload, a leftover setup script) is refused on every stack, so a bad
// upload can't turn into running code. Setup pages and private folders are closed.

// fwPHPAllowed are the PHP entry points each framework needs, as a regex.
var fwPHPAllowed = map[string]string{
	"laravel": `index\.php`,
	"symfony": `index\.php`,
	// update.php checks the admin's rights itself; authorize.php is for module updates from the admin area.
	"drupal": `(?:index|update)\.php|core/authorize\.php`,
	// extract.php is how Joomla's own updater unpacks a new release.
	"joomla": `(?:administrator/|api/)?index\.php|administrator/components/com_joomlaupdate/extract\.php`,
}

// fwBlocked are folders and files that are never served.
var fwBlocked = map[string]string{
	"drupal": `^/sites/[^/]+/private/`,
	"joomla": `^/(?:installation|tmp|cache|administrator/(?:cache|logs|tmp))(?:/|$)`,
}

// Drupal's own .htaccess refuses these file types; Nginx doesn't read .htaccess.
const drupalBlockedExt = `\.(?:engine|inc|install|make|module|profile|po|sh|sql|theme|twig|tpl|xtmpl|yml|yaml)(?:~|\.sw[op]|\.bak|\.orig|\.save)?$`

func fwPHPDeny(r appRecord) string {
	return `^/(?!(?:` + fwPHPAllowed[r.Framework.Name] + `)(?:$|/)).*\.php(?:$|/)`
}

// fwNginxRules go before the PHP location: Nginx uses the first matching regex.
// direct is false for Nginx in front of Apache, which passes PHP on instead of running it.
func fwNginxRules(r appRecord, direct bool) string {
	if r.Framework == nil || fwPHPAllowed[r.Framework.Name] == "" {
		return ""
	}
	s := "\n    # " + fwKinds[r.Framework.Name].label + ": only its own PHP entry points run.\n" +
		"    location ~ " + fwPHPDeny(r) + " { deny all; }\n"
	if b := fwBlocked[r.Framework.Name]; b != "" {
		s += "    location ~ " + b + " { deny all; }\n"
	}
	if r.Framework.Name == "drupal" {
		s += "    location ~* " + drupalBlockedExt + " { deny all; }\n"
	}
	if r.Framework.Name == "joomla" && direct {
		// A plain prefix: regex locations still win, so /api/index.php runs as PHP and is never sent as a file.
		s += "    location /api/ {\n        try_files $uri $uri/ /api/index.php?$query_string;\n    }\n"
	}
	return s
}

// fwApacheRules can't be changed by a .htaccess file: Location sections are applied last.
func fwApacheRules(r appRecord) string {
	if r.Framework == nil || fwPHPAllowed[r.Framework.Name] == "" {
		return ""
	}
	deny := func(expr string) string {
		return "    <LocationMatch \"" + expr + "\">\n        Require all denied\n    </LocationMatch>\n"
	}
	s := "\n    # " + fwKinds[r.Framework.Name].label + ": only its own PHP entry points run, whatever a .htaccess file says.\n" + deny(fwPHPDeny(r))
	if b := fwBlocked[r.Framework.Name]; b != "" {
		s += deny(b)
	}
	if r.Framework.Name == "drupal" {
		s += deny("(?i)" + drupalBlockedExt)
	}
	return s
}

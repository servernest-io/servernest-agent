// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// PostgreSQL runs next to MariaDB or MySQL: each database says which engine it
// uses, in its record. One PostgreSQL version per server, chosen with the
// first PostgreSQL database and never changed.
//
// Packages come from PostgreSQL's own source. Its signing keys are built into
// the agent (apt: B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8;
// RPM: D4BF 08AE 67A0 B4C7 A1DB CCD2 40BC A2B4 08B4 0D20, both checked against
// postgresql.org and yum.postgresql.org), so the server never trusts a downloaded key.
//
// Safety: it only listens on the server itself. Only root (through a fixed
// mapping) and the postgres system user log in as the superuser. Every other
// login needs its password, and each app's login can only reach its own
// database. Passwords are sent to PostgreSQL already hashed (SCRAM), so the
// plain password never reaches its logs.

//go:embed keys/postgresql-apt.asc
var pgAptKey []byte

//go:embed keys/postgresql-rpm.asc
var pgRpmKey []byte

const (
	dbEnginePostgres = "postgresql" // in a database's record
	pgAptKeyFile     = "/usr/share/keyrings/servernest-postgresql.asc"
	pgAptSrc         = "/etc/apt/sources.list.d/servernest-postgresql.sources"
	pgRpmKeyFile     = "/etc/pki/rpm-gpg/RPM-GPG-KEY-servernest-postgresql"
	pgRpmRepo        = "/etc/yum.repos.d/servernest-postgresql.repo"
	pgPort           = 5432
)

// Versions offered. Both get fixes for years (17 until 2029, 18 until 2030).
var pgVersions = map[string]bool{"17": true, "18": true}

func (r dbRecord) postgres() bool { return r.Engine == dbEnginePostgres }

// pgRepoFor returns PostgreSQL's package source for a version on a system.
func pgRepoFor(id, codename, versionID, v string) (url string, apt, ok bool) {
	if !pgVersions[v] {
		return "", false, false
	}
	major, _, _ := strings.Cut(versionID, ".")
	switch {
	case id == "debian" && (codename == "bookworm" || codename == "trixie"),
		id == "ubuntu" && (codename == "jammy" || codename == "noble" || codename == "resolute"):
		return "https://apt.postgresql.org/pub/repos/apt", true, true
	case elSupported(id, major):
		return "https://download.postgresql.org/pub/repos/yum/" + v + "/redhat/rhel-" + major + "-x86_64/", false, true
	case id == "fedora" && versionID == "43":
		return "https://download.postgresql.org/pub/repos/yum/" + v + "/fedora/fedora-43-x86_64/", false, true
	}
	return "", false, false
}

func (e *AppEnv) pgStatePath() string { return filepath.Join(e.StateDir, "postgresql-version") }

// pgState returns the chosen version and whether its install finished.
func (e *AppEnv) pgState() (v string, done bool) {
	b, err := os.ReadFile(e.pgStatePath())
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(b))
	v, pending := strings.CutSuffix(s, " pending")
	if !pgVersions[v] {
		return "", false
	}
	return v, !pending
}

func pgBinDir(v string) string {
	if rhelLayout {
		return "/usr/pgsql-" + v + "/bin"
	}
	return "/usr/lib/postgresql/" + v + "/bin"
}

func pgService(v string) string {
	if rhelLayout {
		return "postgresql-" + v
	}
	return "postgresql@" + v + "-main"
}

// pgConfDir holds pg_hba.conf and pg_ident.conf.
func pgConfDir(v string) string {
	if rhelLayout {
		return "/var/lib/pgsql/" + v + "/data"
	}
	return "/etc/postgresql/" + v + "/main"
}

// pgVersion is the installed ServerNest PostgreSQL version, or "".
func (e *AppEnv) pgVersion() string {
	v, done := e.pgState()
	if !done {
		return ""
	}
	if _, err := os.Stat(e.path(pgBinDir(v) + "/postgres")); err != nil {
		return ""
	}
	return v
}

// pgSafeSearchPath is the search_path of every superuser session (servernest.io#276).
// A database's owner can create functions and operators in its public schema. With the
// default search_path ("$user", public) PostgreSQL would pick such a function over the
// pg_catalog one when its argument types match better (public.pg_table_size(oid), say),
// and run the owner's code as the superuser: the CVE-2018-1058 pattern. pg_temp goes
// last so no temporary object can shadow anything either.
const pgSafeSearchPath = "pg_catalog,pg_temp"

// pgSuperuserConnInfo is the connection string for a superuser session in one database.
// The search_path is a startup option, so it holds for the whole session, before the first
// statement, and it outranks any "ALTER DATABASE ... SET search_path" the owner made.
func pgSuperuserConnInfo(db string) string {
	return "dbname=" + pgConnQuote(db) + " options=" + pgConnQuote("-c search_path="+pgSafeSearchPath)
}

// pgConnQuote quotes one libpq connection-string value.
func pgConnQuote(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

// pgSuperuserCmd is the one way the helper starts psql as the superuser. Every
// superuser session goes through it, so none can miss the pinned search_path.
func pgSuperuserCmd(v, db string) (string, []string) {
	return pgBinDir(v) + "/psql", []string{"-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", pgSuperuserConnInfo(db)}
}

// pgSQL runs SQL as the superuser. Root logs in through the "servernest" mapping in pg_ident.conf.
// The session's search_path is pinned (pgSuperuserCmd); queries also name pg_catalog.
func (e *AppEnv) pgSQL(ctx context.Context, db, stmt string) (string, error) {
	v := e.pgVersion()
	if v == "" {
		return "", errors.New("PostgreSQL is not installed on this server")
	}
	name, args := pgSuperuserCmd(v, db)
	out, err := e.RunInput(ctx, stmt+"\n", name, args...)
	if err != nil {
		return out, errors.New(scrubPG(lastLine(out, err)))
	}
	return out, nil
}

func (e *AppEnv) pgExec(ctx context.Context, stmt string) error {
	_, err := e.pgSQL(ctx, "postgres", stmt)
	return err
}

// scrubPG never echoes a password literal from an error.
func scrubPG(s string) string {
	if i := strings.Index(s, "PASSWORD '"); i >= 0 {
		return s[:i] + "PASSWORD ***"
	}
	return s
}

// scramVerifier hashes a password the way PostgreSQL stores it (SCRAM-SHA-256, RFC 7677).
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	const iter = 4096
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		return "", err
	}
	mac := func(msg string) []byte {
		h := hmac.New(sha256.New, salted)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, enc(salt), enc(stored[:]), enc(mac("Server Key"))), nil
}

const pgHBA = `# Managed by ServerNest. Only root (mapped) and the postgres user log in as the
# superuser. Everyone else needs a password, and only from this server.
local   all   postgres                 peer map=servernest
local   all   all                      scram-sha-256
host    all   all      127.0.0.1/32    scram-sha-256
host    all   all      ::1/128         scram-sha-256
`

const pgIdent = `# Managed by ServerNest.
servernest   root       postgres
servernest   postgres   postgres
`

// ensurePostgres installs PostgreSQL version v on first use. Later calls must ask for the same version.
func (e *AppEnv) ensurePostgres(ctx context.Context, v string) error {
	if !pgVersions[v] {
		return errors.New("choose PostgreSQL 17 or 18")
	}
	if have := e.pgVersion(); have != "" {
		if have != v {
			return errors.New("this server already has PostgreSQL " + have + ", and the version can't be changed after install")
		}
		return nil
	}
	id, code := e.osRelease()
	url, apt, ok := pgRepoFor(id, code, e.osVersionID(), v)
	if !ok {
		return errors.New("PostgreSQL " + v + " is not available for this system")
	}
	if pv, _ := e.pgState(); pv == "" || pv != v {
		// Not ours: a PostgreSQL the customer installed is left alone.
		for _, d := range []string{"/var/lib/postgresql", "/var/lib/pgsql"} {
			if files, err := os.ReadDir(e.path(d)); err == nil && len(files) > 0 {
				return errors.New("this server already has a PostgreSQL that ServerNest did not install, so ServerNest can't use it")
			}
		}
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(e.pgStatePath(), v+" pending\n", 0o600); err != nil {
		return err
	}
	fail := func(err error) error {
		if _, serr := os.Stat(e.path(pgBinDir(v) + "/postgres")); serr != nil {
			e.removePGRepo() // nothing installed: another version can still be chosen
		}
		return err
	}
	if err := e.addPGRepo(ctx, url, code, apt); err != nil {
		return fail(err)
	}
	// A UTF-8 locale for the first database cluster, whatever the server's own setting is.
	locale := []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8"}
	run := e.Run
	if e.RunEnv != nil {
		run = func(ctx context.Context, name string, args ...string) (string, error) {
			return e.RunEnv(ctx, locale, name, args...)
		}
	}
	pkgs := []string{"postgresql-" + v}
	if !apt {
		pkgs = []string{"postgresql" + v + "-server"}
	}
	if err := aptInstall(ctx, run, pkgs...); err != nil {
		return fail(err)
	}
	if rhelLayout {
		data := e.path(pgConfDir(v))
		if _, err := os.Stat(filepath.Join(data, "PG_VERSION")); err != nil {
			if e.RunEnv == nil {
				return fail(errors.New("can't prepare the PostgreSQL data folder"))
			}
			env := append(locale, "PGSETUP_INITDB_OPTIONS=--encoding=UTF8 --locale=C.UTF-8 --data-checksums --auth-local=peer --auth-host=scram-sha-256")
			if out, err := e.RunEnv(ctx, env, pgBinDir(v)+"/postgresql-"+v+"-setup", "initdb"); err != nil {
				return fail(fmt.Errorf("could not prepare PostgreSQL: %s", lastLine(out, err)))
			}
		}
	}
	if err := e.writePGAccess(v); err != nil {
		return fail(err)
	}
	if out, err := e.Run(ctx, "systemctl", "enable", pgService(v)); err != nil {
		return fail(fmt.Errorf("could not enable PostgreSQL: %s", lastLine(out, err)))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", pgService(v)); err != nil {
		return fail(fmt.Errorf("could not start PostgreSQL: %s", lastLine(out, err)))
	}
	if err := writeAtomic(e.pgStatePath(), v+"\n", 0o600); err != nil {
		return err
	}
	if err := e.pgWaitReady(ctx); err != nil {
		return err
	}
	// listen_addresses is already localhost by default; saying it keeps it that way.
	// App logins can't connect to the shared databases either.
	if err := e.pgExec(ctx, "ALTER SYSTEM SET listen_addresses = 'localhost';\nALTER SYSTEM SET password_encryption = 'scram-sha-256';\n"+
		"REVOKE ALL ON DATABASE postgres FROM PUBLIC;\nREVOKE ALL ON DATABASE template1 FROM PUBLIC;"); err != nil {
		return fmt.Errorf("could not lock down PostgreSQL: %v", err)
	}
	if out, err := e.Run(ctx, "systemctl", "restart", pgService(v)); err != nil {
		return fmt.Errorf("could not restart PostgreSQL: %s", lastLine(out, err))
	}
	return e.pgWaitReady(ctx)
}

// pgWaitReady waits until PostgreSQL takes connections after a start.
func (e *AppEnv) pgWaitReady(ctx context.Context) error {
	var last error
	for i := 0; i < 30; i++ {
		if last = e.pgExec(ctx, "SELECT 1;"); last == nil {
			return nil
		}
		time.Sleep(dbUpWait)
	}
	return fmt.Errorf("PostgreSQL did not start: %v", last)
}

func (e *AppEnv) writePGAccess(v string) error {
	uid, gid, err := e.Lookup("postgres")
	if err != nil {
		return errors.New("the postgres system user is missing")
	}
	dir := pgConfDir(v)
	for name, content := range map[string]string{"pg_hba.conf": pgHBA, "pg_ident.conf": pgIdent} {
		// Owner set on the open temp file before the rename, never by path afterwards: the folder
		// belongs to postgres, which could swap in a link (servernest.io#520).
		if err := writeAtomicOwned(e.path(filepath.Join(dir, name)), content, 0o640, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func (e *AppEnv) addPGRepo(ctx context.Context, url, code string, apt bool) error {
	if !apt {
		if err := writeAtomic(e.path(pgRpmKeyFile), string(pgRpmKey), 0o644); err != nil {
			return err
		}
		repo := "# Managed by ServerNest. The signing key is pinned in the agent.\n[servernest-postgresql]\nname=PostgreSQL\nbaseurl=" + url +
			"\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://" + pgRpmKeyFile + "\nenabled=1\nmodule_hotfixes=1\n"
		// repo_gpgcheck: PGDG signs repomd.xml with the same pinned key for every EL and Fedora version we use (#77).
		// module_hotfixes: EL 8 hides these packages behind its own "postgresql" module otherwise (#77).
		return writeAtomic(e.path(pgRpmRepo), repo, 0o644)
	}
	if err := writeAtomic(e.path(pgAptKeyFile), string(pgAptKey), 0o644); err != nil {
		return err
	}
	src := "# Managed by ServerNest. The signing key is pinned in the agent.\n" +
		"Types: deb\nURIs: " + url + "\nSuites: " + code + "-pgdg\nComponents: main\nArchitectures: amd64\nSigned-By: " + pgAptKeyFile + "\n"
	if err := writeAtomic(e.path(pgAptSrc), src, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
		return fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	return nil
}

func (e *AppEnv) removePGRepo() {
	for _, f := range []string{pgAptSrc, pgAptKeyFile, pgRpmRepo, pgRpmKeyFile} {
		_ = os.Remove(e.path(f))
	}
	_ = os.Remove(e.pgStatePath())
}

// pgReserved are names PostgreSQL uses itself.
func pgReserved(n string) bool {
	return strings.HasPrefix(n, "pg_") || n == "postgres" || n == "template0" || n == "template1" || n == "public"
}

// ensurePHPPgsql adds PHP's PostgreSQL driver for the app's PHP version.
func (e *AppEnv) ensurePHPPgsql(ctx context.Context, app appRecord) error {
	if app.Runtime != "php" || app.PHPVersion == "" {
		return nil
	}
	if out, _ := e.Run(ctx, phpCli(app.PHPVersion), "-m"); hasModule(out, "pdo_pgsql") {
		return nil
	}
	if err := aptInstall(ctx, e.Run, "php"+app.PHPVersion+"-pgsql"); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "reload", phpFpmService(app.PHPVersion)); err != nil {
		return fmt.Errorf("could not reload PHP: %s", lastLine(out, err))
	}
	return nil
}

// pgCreate makes a database and its owner login (user). Names passed the strict pattern, so quoting them is safe.
func (e *AppEnv) pgCreate(ctx context.Context, app appRecord, name, user, v string, password string) error {
	if pgReserved(name) || pgReserved(user) {
		return errors.New("this name is used by PostgreSQL itself; choose another")
	}
	if err := e.ensurePostgres(ctx, v); err != nil {
		return err
	}
	if err := e.ensurePHPPgsql(ctx, app); err != nil {
		return fmt.Errorf("could not add PostgreSQL support to PHP: %v", err)
	}
	verifier, err := scramVerifier(password)
	if err != nil {
		return err
	}
	if err := e.pgExec(ctx, `CREATE ROLE "`+user+`" LOGIN PASSWORD '`+verifier+`';`); err != nil {
		return fmt.Errorf("could not create the database user (it may already exist): %v", err)
	}
	if err := e.pgExec(ctx, `CREATE DATABASE "`+name+`" OWNER "`+user+`" TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C.UTF-8';`); err != nil {
		_ = e.pgExec(ctx, `DROP ROLE IF EXISTS "`+user+`";`)
		return fmt.Errorf("could not create the database: %v", err)
	}
	if err := e.pgExec(ctx, `REVOKE ALL ON DATABASE "`+name+`" FROM PUBLIC;`); err != nil {
		e.pgDrop(ctx, name, user)
		return fmt.Errorf("could not lock the database to its owner: %v", err)
	}
	return nil
}

func (e *AppEnv) pgDrop(ctx context.Context, name, user string) error {
	if err := e.pgExec(ctx, `DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE);`); err != nil {
		return fmt.Errorf("could not remove the database: %v", err)
	}
	if err := e.pgExec(ctx, `DROP ROLE IF EXISTS "`+user+`";`); err != nil {
		return fmt.Errorf("could not remove the database user: %v", err)
	}
	return nil
}

func (e *AppEnv) pgSetPassword(ctx context.Context, name, password string) error {
	verifier, err := scramVerifier(password)
	if err != nil {
		return err
	}
	return e.pgExec(ctx, `ALTER ROLE "`+name+`" PASSWORD '`+verifier+`';`)
}

// pgDump writes a plain SQL dump without owners or grants, so it loads as the app's own login.
func (e *AppEnv) pgDump(ctx context.Context, name, file string) (string, error) {
	v := e.pgVersion()
	if v == "" {
		return "", errors.New("PostgreSQL is not installed on this server")
	}
	return e.Run(ctx, pgBinDir(v)+"/pg_dump", "-U", "postgres", "--no-owner", "--no-privileges", "--quote-all-identifiers", "-f", file, name)
}

// pgCreateOp is db.create for a PostgreSQL database.
func (e *AppEnv) pgCreateOp(ctx context.Context, app appRecord, name, user, v string, revealKey *[32]byte) (any, error) {
	password, err := newPassword()
	if err != nil {
		return nil, err
	}
	if err := e.pgCreate(ctx, app, name, user, v, password); err != nil {
		return nil, err
	}
	undo := func(cause error) (any, error) {
		_ = e.pgDrop(context.WithoutCancel(ctx), name, user)
		_ = e.removeAppPrivate(app.Name, credFile(app.Name, name))
		return nil, cause
	}
	if err := e.writeCredentials(app, name, user, password, true); err != nil {
		return undo(fmt.Errorf("could not save the connection details: %v", err))
	}
	rec, _ := json.Marshal(dbRecord{Name: name, App: app.Name, Engine: dbEnginePostgres, User: ownUser(name, user)})
	if err := writeAtomic(e.dbRecordPath(name), string(rec), 0o600); err != nil {
		return undo(err)
	}
	if err := os.Chmod(filepath.Dir(e.dbRecordPath(name)), 0o700); err != nil {
		return undo(err)
	}
	sealed, err := box.SealAnonymous(nil, []byte(password), revealKey, rand.Reader)
	if err != nil {
		return undo(err)
	}
	return map[string]any{
		"name": name, "app": app.Name, "user": user, "host": "127.0.0.1", "port": pgPort,
		"engine": "PostgreSQL", "postgresql_version": v,
		"credentials_file": credFile(app.Name, name),
		"sealed_password":  base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

const pgDumpTrailer = "-- PostgreSQL database dump complete"

// pgDumpSafe checks a dump before psql reads it. pg_dump 17.6 and newer start with
// \restrict, after which psql refuses its own commands (such as running programs).
// Nothing may come before it except comment lines and blank lines: anything else
// (a quote, say) could hide the \restrict line from psql.
func pgDumpSafe(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return pgDumpHeaderSafe(f)
}

func pgDumpHeaderSafe(r io.Reader) error {
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for i := 0; sc.Scan() && i < 200; i++ {
		l := sc.Text()
		if strings.HasPrefix(l, `\restrict `) {
			return nil
		}
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "--") {
			break
		}
	}
	return errors.New("the dump does not look like one ServerNest made, so it was not loaded")
}

// pgAsApp runs psql as the app's own system user and database login (user), in one transaction.
func (e *AppEnv) pgAsApp(ctx context.Context, uid, gid int, db, user, password string, stdin io.Reader) error {
	v := e.pgVersion()
	if v == "" {
		return errors.New("PostgreSQL is not installed on this server")
	}
	// "-f -" reads stdin as a script: psql only applies --single-transaction to -f and -c.
	name, args := setpriv(uid, gid, pgBinDir(v)+"/psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction",
		"-h", "127.0.0.1", "-U", user, "-d", db, "-f", "-")
	out, err := e.runStdin(ctx, []string{"PGPASSWORD=" + password}, stdin, name, args...)
	if err != nil {
		return errors.New(scrubPG(lastLine(out, err)))
	}
	return nil
}

// pgReplace makes the database empty again and loads the dump as the app's login.
func (e *AppEnv) pgReplace(ctx context.Context, uid, gid int, db, user, password, dump string) error {
	if err := pgDumpSafe(dump); err != nil {
		return err
	}
	if err := e.pgRecreate(ctx, db, user); err != nil {
		return err
	}
	f, err := os.Open(dump)
	if err != nil {
		return err
	}
	defer f.Close()
	return e.pgAsApp(ctx, uid, gid, db, user, password, f)
}

// pgRecreate drops the database and makes it again, empty and owned by its own login (owner).
func (e *AppEnv) pgRecreate(ctx context.Context, db, owner string) error {
	if err := e.pgExec(ctx, `DROP DATABASE IF EXISTS "`+db+`" WITH (FORCE);`); err != nil {
		return err
	}
	return e.pgExec(ctx, `CREATE DATABASE "`+db+`" OWNER "`+owner+`" TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C.UTF-8';`+"\n"+
		`REVOKE ALL ON DATABASE "`+db+`" FROM PUBLIC;`)
}

// pgStatusQuery reads what the server page shows, with one fixed read-only query.
// The databases are the ones ServerNest made: PostgreSQL's own (postgres, templates) are left out.
const pgStatusQuery = `SELECT pg_catalog.current_setting('server_version_num'), pg_catalog.current_setting('max_connections'),
(SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_catalog.pg_backend_pid()),
(SELECT pg_catalog.count(*) FROM pg_catalog.pg_database WHERE NOT datistemplate AND datname <> 'postgres'),
(SELECT COALESCE(pg_catalog.sum(pg_catalog.pg_database_size(oid)), 0) FROM pg_catalog.pg_database WHERE NOT datistemplate AND datname <> 'postgres');`

// pgStatus is ServerNest's PostgreSQL for the server page, or nil if it is not installed.
func (e *AppEnv) pgStatus(ctx context.Context) map[string]any {
	v := e.pgVersion()
	if v == "" {
		return nil
	}
	st := map[string]any{"installed": true, "version": v, "running": false}
	if e.RunInput == nil {
		return st
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := e.pgSQL(cctx, "postgres", pgStatusQuery)
	if err != nil {
		return st
	}
	f := strings.Split(strings.TrimSpace(out), "|")
	if len(f) != 5 {
		return st
	}
	n := make([]int64, 5)
	for i, x := range f {
		if n[i], err = strconv.ParseInt(strings.TrimSpace(x), 10, 64); err != nil || n[i] < 0 {
			return st
		}
	}
	// 180006 is 18.6. Only trust it when it is the version ServerNest installed.
	if strconv.FormatInt(n[0]/10000, 10) == v {
		st["version"] = fmt.Sprintf("%d.%d", n[0]/10000, n[0]%10000)
	}
	st["running"] = true
	st["max_connections"], st["connections"], st["databases"], st["size_bytes"] = n[1], n[2], n[3], n[4]
	return st
}

// pgDBBytes is a database's size on disk, or 0 if unknown. The name passed validDBName.
func (e *AppEnv) pgDBBytes(ctx context.Context, db string) int64 {
	out, err := e.pgSQL(ctx, "postgres", "SELECT pg_catalog.pg_database_size('"+db+"');")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	return max(n, 0)
}

// pgHasTablesQuery runs inside the destination database, whose owner may have created objects there.
const pgHasTablesQuery = `SELECT pg_catalog.count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r','p','v','m','S','f') AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%';`

// pgHasTables is true if the database has any table, view or sequence of its own.
func (e *AppEnv) pgHasTables(ctx context.Context, db string) (bool, error) {
	out, err := e.pgSQL(ctx, db, pgHasTablesQuery)
	if err != nil {
		return false, errors.New("could not read the destination's tables")
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return false, errors.New("could not read the destination's tables")
	}
	return n > 0, nil
}

const pgSizesQuery = "SELECT datname, pg_catalog.pg_database_size(oid) FROM pg_catalog.pg_database WHERE NOT datistemplate AND datname <> 'postgres';"

// pgSizes reads the size of each database (bytes), for the app stats. Nil without PostgreSQL.
func (e *AppEnv) pgSizes(ctx context.Context) map[string]int64 {
	if e.pgVersion() == "" || e.RunInput == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := e.pgSQL(cctx, "postgres", pgSizesQuery)
	if err != nil {
		return nil
	}
	sizes := map[string]int64{}
	for _, l := range strings.Split(out, "\n") {
		name, n, ok := strings.Cut(strings.TrimSpace(l), "|")
		if !ok || !validDBName(name) {
			continue
		}
		if v, err := strconv.ParseInt(n, 10, 64); err == nil && v >= 0 {
			sizes[name] = v
		}
	}
	return sizes
}

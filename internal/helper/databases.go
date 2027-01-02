// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// Databases: one MariaDB database and one user per database, owned by an app.
//
// The password is made here, on the server. It is written to a private file in
// the app's folder (for the app to use) and sent back only sealed with a
// one-time public key from the API, so ServerNest can show it once and nothing
// in between (gateway, Redis, logs) ever sees it in plain text.

var (
	dbNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)
	reservedDB = map[string]bool{"mysql": true, "information_schema": true, "performance_schema": true, "sys": true, "test": true, "root": true, "mariadb": true}
)

var (
	mariadbConf = "/etc/mysql/mariadb.conf.d/60-servernest.cnf"
	mariadbBin  = "/usr/sbin/mariadbd"
)

type dbRecord struct {
	Name  string            `json:"name"`
	App   string            `json:"app"`
	Users map[string]string `json:"users,omitempty"` // extra users and their access level
	// Engine is "postgresql" for PostgreSQL; empty is the server's MariaDB or MySQL.
	Engine string `json:"engine,omitempty"`
	// User is the main user when it is not named like the database (servernest.io#329).
	User string `json:"user,omitempty"`
}

// owner is the database's main user: the chosen name, or the database's own name.
func (r dbRecord) owner() string {
	if r.User != "" {
		return r.User
	}
	return r.Name
}

func (e *AppEnv) dbRecordPath(name string) string {
	return filepath.Join(e.StateDir, "databases", name+".json")
}

func credFile(app, db string) string {
	return filepath.Join(appsDir, app, ".servernest", "database-"+db+".env")
}

// DatabaseActions returns the database handlers.
func DatabaseActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"db.create":          e.dbCreate,
		"db.delete":          e.dbDelete,
		"db.password.rotate": e.dbRotate,
		"db.user.create":     e.dbUserCreate,
		"db.user.access":     e.dbUserAccess,
		"db.user.password":   e.dbUserPassword,
		"db.user.delete":     e.dbUserDelete,
	}
}

func validDBName(n string) bool { return dbNameRe.MatchString(n) && !reservedDB[n] }

// grantName escapes the LIKE wildcards that GRANT applies to database names (_ and %).
func grantName(n string) string { return strings.ReplaceAll(n, "_", `\_`) }

func (e *AppEnv) sql(ctx context.Context, stmt string) error {
	if out, err := e.RunInput(ctx, stmt+"\n", e.dbEngine().Client, "--batch", "--skip-column-names"); err != nil {
		return errors.New(scrubSecret(lastLine(out, err)))
	}
	return nil
}

// scrubSecret keeps MariaDB error text but never echoes a password literal.
func scrubSecret(s string) string {
	if i := strings.Index(s, "IDENTIFIED BY"); i >= 0 {
		return s[:i] + "IDENTIFIED BY ***"
	}
	return s
}

func (e *AppEnv) dbCreate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		App       string `json:"app"`
		Name      string `json:"name"`
		RevealKey string `json:"reveal_key"`
		Version   string `json:"mariadb_version"`    // empty: the version that comes with the system
		MySQL     string `json:"mysql_version"`      // set: MySQL instead of MariaDB, first database only
		Postgres  string `json:"postgresql_version"` // set: a PostgreSQL database, next to MariaDB or MySQL
		User      string `json:"user"`               // set: the main user's name; empty: the database's name (servernest.io#329)
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.App) {
		return nil, errors.New("unknown app")
	}
	if !validDBName(p.Name) {
		return nil, errors.New("database names use 3-32 lowercase letters, digits and underscores, starting with a letter")
	}
	user := p.User
	if user == "" {
		user = p.Name
	}
	// sn_ro_ and sn_wr_ names belong to the data browser's logins (dbdata.go, dbedit.go, servernest.io#265).
	for _, pre := range []string{dataLoginPrefix, editLoginPrefix} {
		if strings.HasPrefix(p.Name, pre) || strings.HasPrefix(user, pre) {
			return nil, errors.New("names starting with sn_ro_ or sn_wr_ are kept for ServerNest")
		}
	}
	// Same rules as the database name; a name another database already uses for a user is refused.
	if !validDBName(user) {
		return nil, errors.New("user names use 3-32 lowercase letters, digits and underscores, starting with a letter")
	}
	if user != p.Name && e.userNameTaken(user) {
		return nil, errors.New("this user name is already in use on this server")
	}
	revealKey, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}

	b, err := os.ReadFile(e.recordPath(p.App))
	if err != nil {
		return nil, errors.New("ServerNest has no app with this name on this server")
	}
	var app appRecord
	if json.Unmarshal(b, &app) != nil || app.Name != p.App {
		return nil, errors.New("the app record on the server is damaged")
	}
	if _, err := os.Stat(e.dbRecordPath(p.Name)); err == nil {
		return nil, errors.New("a database with this name already exists on the server")
	}
	if p.Postgres != "" {
		if p.Version != "" || p.MySQL != "" {
			return nil, errors.New("choose one kind of database")
		}
		return e.pgCreateOp(ctx, app, p.Name, user, p.Postgres, revealKey)
	}
	if err := e.chooseDBEngine(ctx, p.Version, p.MySQL); err != nil {
		return nil, err
	}
	if err := e.ensureDBServer(ctx); err != nil {
		e.forgetFailedInstall()
		return nil, err
	}

	password, err := newPassword()
	if err != nil {
		return nil, err
	}

	// Names passed the strict pattern above, so quoting them is safe.
	if err := e.sql(ctx, "CREATE DATABASE `"+p.Name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"); err != nil {
		return nil, fmt.Errorf("could not create the database: %v", err)
	}
	undo := func(cause error) (any, error) {
		_ = e.sql(ctx, "DROP USER IF EXISTS '"+user+"'@'localhost';")
		_ = e.sql(ctx, "DROP DATABASE IF EXISTS `"+p.Name+"`;")
		_ = e.removeAppPrivate(p.App, credFile(p.App, p.Name))
		return nil, cause
	}
	if err := e.sql(ctx, "CREATE USER '"+user+"'@'localhost' IDENTIFIED BY '"+password+"';"); err != nil {
		_ = e.sql(ctx, "DROP DATABASE IF EXISTS `"+p.Name+"`;") // the user may belong to someone else: don't drop it
		return nil, fmt.Errorf("could not create the database user (it may already exist): %v", err)
	}
	if err := e.sql(ctx, "GRANT ALL PRIVILEGES ON `"+grantName(p.Name)+"`.* TO '"+user+"'@'localhost';"); err != nil {
		return undo(fmt.Errorf("could not grant access: %v", err))
	}

	if err := e.writeCredentials(app, p.Name, user, password, false); err != nil {
		return undo(fmt.Errorf("could not save the connection details: %v", err))
	}
	rec, _ := json.Marshal(dbRecord{Name: p.Name, App: p.App, User: ownUser(p.Name, user)})
	if err := os.MkdirAll(filepath.Dir(e.dbRecordPath(p.Name)), 0o700); err != nil {
		return undo(err)
	}
	if err := writeAtomic(e.dbRecordPath(p.Name), string(rec), 0o600); err != nil {
		return undo(err)
	}

	sealed, err := box.SealAnonymous(nil, []byte(password), revealKey, rand.Reader)
	if err != nil {
		return undo(err)
	}
	return map[string]any{
		"name": p.Name, "app": p.App, "user": user, "host": "localhost", "port": 3306,
		"credentials_file": credFile(p.App, p.Name),
		"sealed_password":  base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// ownUser is what dbRecord.User keeps: empty when the user is named like the database,
// so records stay as older agents wrote them.
func ownUser(db, user string) string {
	if user == db {
		return ""
	}
	return user
}

func (e *AppEnv) writeCredentials(app appRecord, db, user, password string, pg bool) error {
	conn := "DB_HOST=localhost\nDB_PORT=3306\n"
	if pg {
		conn = "DB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_PORT=5432\n"
	}
	content := "# Managed by ServerNest. Connection details for the database " + db + ".\n" +
		conn + "DB_DATABASE=" + db + "\nDB_USERNAME=" + user + "\nDB_PASSWORD=" + password + "\n"
	// Through the app's private folder as an os.Root: .servernest may be a symlink planted by the
	// app's user (servernest.io#516).
	return e.writeAppPrivate(app, credFile(app.Name, db), content)
}

func (e *AppEnv) dbDelete(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validDBName(p.Name) {
		return nil, errors.New("unknown database")
	}
	b, err := os.ReadFile(e.dbRecordPath(p.Name))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"name": p.Name, "removed": false}, nil // not ours: touch nothing
	} else if err != nil {
		return nil, err
	}
	var rec dbRecord
	if json.Unmarshal(b, &rec) != nil || rec.Name != p.Name || !validDBName(rec.owner()) {
		return nil, errors.New("the database record on the server is damaged")
	}
	if rec.postgres() {
		if err := e.pgDrop(ctx, rec.Name, rec.owner()); err != nil {
			return nil, err
		}
	} else if err := e.sql(ctx, "DROP DATABASE IF EXISTS `"+rec.Name+"`;"); err != nil {
		return nil, fmt.Errorf("could not remove the database: %v", err)
	} else if err := e.sql(ctx, "DROP USER IF EXISTS '"+rec.owner()+"'@'localhost';"); err != nil {
		return nil, fmt.Errorf("could not remove the database user: %v", err)
	}
	for u := range rec.Users {
		switch {
		case !validDBName(u):
		case rec.postgres(): // its rights went with the database
			_ = e.pgExec(ctx, `DROP ROLE IF EXISTS "`+u+`";`)
		default:
			_ = e.sql(ctx, "DROP USER IF EXISTS '"+u+"'@'localhost';")
		}
	}
	// The data browser's read-only login goes too (on PostgreSQL its rights went with the database).
	e.dropDataLogin(ctx, rec)
	e.dropWriteLogin(ctx, rec) // normally gone already: it lives for one change
	if appNameRe.MatchString(rec.App) {
		_ = e.removeAppPrivate(rec.App, credFile(rec.App, rec.Name))
	}
	_ = os.Remove(e.dbRecordPath(rec.Name))
	return map[string]any{"name": rec.Name, "removed": true}, nil
}

// appDatabases lists the databases that belong to an app.
func (e *AppEnv) appDatabases(app string) []string {
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "databases", "*.json"))
	var out []string
	for _, f := range files {
		var r dbRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && r.App == app {
			out = append(out, r.Name)
		}
	}
	return out
}

// ensureMariaDB installs MariaDB on first use, listening on localhost only.
func (e *AppEnv) ensureMariaDB(ctx context.Context) error {
	if e.mariadbInstalled() {
		return nil
	}
	if err := aptInstall(ctx, e.Run, e.mariadbPackages()...); err != nil {
		return err
	}
	conf := "# Managed by ServerNest. The database is only reachable from this server.\n" +
		"[mysqld]\nbind-address = 127.0.0.1\nlocal-infile = 0\n"
	if err := writeAtomic(e.path(mariadbConf), conf, 0o644); err != nil {
		return err
	}
	tuned := e.writeInstallTuning()
	if rhelLayout { // Rocky doesn't start services when they are installed.
		if out, err := e.Run(ctx, "systemctl", "enable", "mariadb"); err != nil {
			return fmt.Errorf("could not enable MariaDB: %s", lastLine(out, err))
		}
	}
	return e.startNewDB(ctx, e.dbEngine(), tuned)
}

func newPassword() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil // 32 chars, [A-Za-z0-9_-]
}

func parseRevealKey(s string) (*[32]byte, error) {
	kb, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(kb) != 32 {
		return nil, errors.New("invalid reveal key")
	}
	var k [32]byte
	copy(k[:], kb)
	return &k, nil
}

// dbRotate gives the database user a new password and updates the app's file.
func (e *AppEnv) dbRotate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name      string `json:"name"`
		RevealKey string `json:"reveal_key"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validDBName(p.Name) {
		return nil, errors.New("unknown database")
	}
	revealKey, err := parseRevealKey(p.RevealKey)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(e.dbRecordPath(p.Name))
	if err != nil {
		return nil, errors.New("ServerNest did not create a database with this name on this server")
	}
	var rec dbRecord
	if json.Unmarshal(b, &rec) != nil || rec.Name != p.Name || !validDBName(rec.owner()) || !appNameRe.MatchString(rec.App) {
		return nil, errors.New("the database record on the server is damaged")
	}
	ab, err := os.ReadFile(e.recordPath(rec.App))
	if err != nil {
		return nil, errors.New("the app for this database is missing on the server")
	}
	var app appRecord
	if json.Unmarshal(ab, &app) != nil || app.Name != rec.App {
		return nil, errors.New("the app record on the server is damaged")
	}
	password, err := newPassword()
	if err != nil {
		return nil, err
	}
	if rec.postgres() {
		if err := e.pgSetPassword(ctx, rec.owner(), password); err != nil {
			return nil, fmt.Errorf("could not change the password: %v", err)
		}
	} else if err := e.sql(ctx, "ALTER USER '"+rec.owner()+"'@'localhost' IDENTIFIED BY '"+password+"';"); err != nil {
		return nil, fmt.Errorf("could not change the password: %v", err)
	}
	if err := e.writeCredentials(app, rec.Name, rec.owner(), password, rec.postgres()); err != nil {
		return nil, fmt.Errorf("the password changed, but the app's connection file could not be updated: %v", err)
	}
	sealed, err := box.SealAnonymous(nil, []byte(password), revealKey, rand.Reader)
	if err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "credentials_file": credFile(rec.App, rec.Name),
		"sealed_password": base64.StdEncoding.EncodeToString(sealed)}, nil
}

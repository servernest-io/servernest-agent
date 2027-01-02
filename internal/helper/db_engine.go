// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// A server runs one database engine, chosen with its first database and never
// changed. MariaDB is the default. MySQL is only ever one ServerNest installed
// itself, which the state file records: a MySQL the customer installed on their
// own is left alone.
//
// Everything that differs between the engines is in dbEngine. A third engine
// would add its own values here; PostgreSQL also needs its own SQL and tools.

type dbEngine struct {
	Name     string // shown to people and sent in the stats
	Service  string
	Client   string // command-line client
	Dump     string // dump tool
	Daemon   string // the server program
	TuneConf string // settings file for the Database settings page
	MySQL    bool
}

const (
	dbEngineMySQL   = "mysql"         // installed by ServerNest
	dbEnginePending = "mysql-pending" // install started but not finished
	mysqlBin        = "/usr/sbin/mysqld"
	mysqlDataDir    = "/var/lib/mysql"
	mysqlInitFile   = "/run/servernest-mysql-init.sql"
	mysqlRpmCnf     = "/etc/my.cnf"
	mysqlRpmInclude = "!includedir /etc/my.cnf.d"
)

var (
	mysqlConf     = "/etc/mysql/mysql.conf.d/60-servernest.cnf"
	mysqlTuneConf = "/etc/mysql/mysql.conf.d/61-servernest-tuning.cnf"
	mysqlService  = "mysql"
)

func (e *AppEnv) dbEnginePath() string { return filepath.Join(e.StateDir, "db-engine") }

func (e *AppEnv) dbEngineState() string {
	b, err := os.ReadFile(e.dbEnginePath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (e *AppEnv) setDBEngineState(s string) error {
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(e.dbEnginePath(), s+"\n", 0o600)
}

// mariadbProgram finds the MariaDB server program: Red Hat's own package and
// MariaDB's official one keep it in different places.
func (e *AppEnv) mariadbProgram() string {
	for _, p := range []string{mariadbBin, "/usr/sbin/mariadbd"} {
		if _, err := os.Stat(e.path(p)); err == nil {
			return p
		}
	}
	return ""
}

func (e *AppEnv) mariadbInstalled() bool { return e.mariadbProgram() != "" }

// dbEngine says which engine this server uses, or will use for its first database.
func (e *AppEnv) dbEngine() dbEngine {
	if s := e.dbEngineState(); s == dbEngineMySQL || s == dbEnginePending {
		return dbEngine{Name: "MySQL", Service: mysqlService, Client: "mysql", Dump: "mysqldump", Daemon: mysqlBin, TuneConf: mysqlTuneConf, MySQL: true}
	}
	daemon := "mariadbd"
	if e.mariadbProgram() == rhelMariadbBin { // not on the PATH
		daemon = rhelMariadbBin
	}
	return dbEngine{Name: "MariaDB", Service: "mariadb", Client: "mariadb", Dump: "mariadb-dump", Daemon: daemon, TuneConf: dbTuneConf}
}

// dbInstalled reports whether the server's database engine is ready to use.
func (e *AppEnv) dbInstalled() bool {
	switch e.dbEngineState() {
	case dbEngineMySQL:
		_, err := os.Stat(e.path(mysqlBin))
		return err == nil
	case dbEnginePending:
		return false
	}
	return e.mariadbInstalled()
}

// runDump runs the engine's dump tool. A MySQL dump can otherwise carry
// statements that change server-wide replication state. An app's own login is
// rightly refused those, which would make every restore fail.
func (e *AppEnv) runDump(ctx context.Context, args ...string) (string, error) {
	eng := e.dbEngine()
	if eng.MySQL {
		args = append([]string{"--set-gtid-purged=OFF"}, args...)
	}
	return e.Run(ctx, eng.Dump, args...)
}

// chooseDBEngine applies the choice made with a server's first database. It
// only sets up where the packages come from; ensureDBServer installs them.
func (e *AppEnv) chooseDBEngine(ctx context.Context, mariadbVersion, mysqlVersion string) error {
	if mariadbVersion != "" && mysqlVersion != "" {
		return errors.New("choose MariaDB or MySQL, not both")
	}
	if mysqlVersion != "" {
		return e.addMySQLRepo(ctx, mysqlVersion)
	}
	if mariadbVersion != "" {
		if e.dbEngine().MySQL {
			return errors.New("this server uses MySQL, so a MariaDB version can't be chosen")
		}
		return e.addMariaDBRepo(ctx, mariadbVersion)
	}
	return nil
}

// ensureDBServer installs the server's engine on first use.
func (e *AppEnv) ensureDBServer(ctx context.Context) error {
	if e.dbEngine().MySQL {
		return e.ensureMySQL(ctx)
	}
	return e.ensureMariaDB(ctx)
}

// forgetFailedInstall removes a package source that led nowhere, so another
// engine or version can be tried. If MySQL's packages did get installed, the
// choice stays: only a retry can finish it, and MariaDB would conflict with them.
func (e *AppEnv) forgetFailedInstall() {
	if e.dbInstalled() {
		return
	}
	if !e.dbEngine().MySQL {
		e.removeMariaDBRepo()
		return
	}
	if _, err := os.Stat(e.path(mysqlBin)); err != nil {
		e.removeMySQLRepo()
	}
}

// ensureMySQL installs MySQL on first use, reachable only from this server.
func (e *AppEnv) ensureMySQL(ctx context.Context) error {
	if e.dbInstalled() {
		return nil
	}
	eng := e.dbEngine()
	// Written before the packages, so MySQL never starts with its open defaults.
	// mysqlx is MySQL's second network port. It ignores bind-address and nothing here uses it.
	// Binary logs are off, as on MariaDB: they fill small disks, and with them on
	// an app's own user can't create triggers or restore a dump that has them.
	conf := "# Managed by ServerNest. The database is only reachable from this server.\n" +
		"[mysqld]\nbind-address = 127.0.0.1\nlocal-infile = 0\nmysqlx = 0\nskip-log-bin\n"
	if rhelLayout { // Debian's package sets this up itself.
		conf += "plugin-load-add = auth_socket.so\n"
	}
	if err := writeAtomic(e.path(mysqlConf), conf, 0o644); err != nil {
		return err
	}
	if err := aptInstall(ctx, e.Run, e.mysqlPackages()...); err != nil {
		return err
	}
	if rhelLayout {
		if err := e.firstStartMySQLRPM(ctx, eng); err != nil {
			return err
		}
	} else if err := e.startNewDB(ctx, eng, e.writeInstallTuning()); err != nil {
		return err
	}
	return e.setDBEngineState(dbEngineMySQL)
}

// startNewDB restarts a new database. Sizing must not break an install, so a
// failed start is tried again with the engine's own defaults.
func (e *AppEnv) startNewDB(ctx context.Context, eng dbEngine, tuned bool) error {
	out, err := e.Run(ctx, "systemctl", "restart", eng.Service)
	if err != nil && tuned {
		_ = os.Remove(e.path(eng.TuneConf))
		_ = os.Remove(e.dbTuneStatePath())
		out, err = e.Run(ctx, "systemctl", "restart", eng.Service)
	}
	if err != nil {
		return fmt.Errorf("could not start %s: %s", eng.Name, lastLine(out, err))
	}
	return nil
}

// firstStartMySQLRPM prepares the data folder itself. Left alone, MySQL's RPM
// makes a random root password and writes it to a log. Here root can only log
// in as the system's root user, and that is set by --init-file, which runs
// before the server accepts any connection, so root is never open.
func (e *AppEnv) firstStartMySQLRPM(ctx context.Context, eng dbEngine) error {
	b, err := os.ReadFile(e.path(mysqlRpmCnf))
	if err != nil {
		return fmt.Errorf("could not read %s: %v", mysqlRpmCnf, err)
	}
	if !strings.Contains(string(b), mysqlRpmInclude) { // MySQL's RPM doesn't read this folder by default
		if err := writeAtomic(e.path(mysqlRpmCnf), strings.TrimRight(string(b), "\n")+"\n\n"+mysqlRpmInclude+"\n", 0o644); err != nil {
			return err
		}
	}
	data := e.path(mysqlDataDir)
	if files, err := os.ReadDir(data); err == nil && len(files) > 0 {
		return errors.New("the MySQL data folder on this server is not empty, so MySQL can't be set up safely. It needs attention")
	}
	// Only called once the folder was empty above, so this removes only what this install made.
	wipe := func() {
		_, _ = e.Run(context.WithoutCancel(ctx), "systemctl", "stop", eng.Service)
		files, _ := os.ReadDir(data)
		for _, f := range files {
			_ = os.RemoveAll(filepath.Join(data, f.Name()))
		}
	}
	if out, err := e.Run(ctx, eng.Daemon, "--initialize-insecure", "--user=mysql"); err != nil {
		wipe()
		return fmt.Errorf("could not set up MySQL: %s", lastLine(out, err))
	}
	if err := writeAtomic(e.path(mysqlInitFile), "ALTER USER 'root'@'localhost' IDENTIFIED WITH auth_socket;\n", 0o644); err != nil {
		wipe()
		return err
	}
	defer os.Remove(e.path(mysqlInitFile))
	if out, err := e.Run(ctx, "systemctl", "set-environment", "MYSQLD_OPTS=--init-file="+mysqlInitFile); err != nil {
		wipe()
		return fmt.Errorf("could not set up MySQL: %s", lastLine(out, err))
	}
	defer func() { _, _ = e.Run(context.WithoutCancel(ctx), "systemctl", "unset-environment", "MYSQLD_OPTS") }()
	if out, err := e.Run(ctx, "systemctl", "enable", eng.Service); err != nil {
		wipe()
		return fmt.Errorf("could not enable MySQL: %s", lastLine(out, err))
	}
	if err := e.startNewDB(ctx, eng, e.writeInstallTuning()); err != nil {
		wipe()
		return err
	}
	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package sqlread

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// ---- a fake database/sql driver that records what reaches it ----

type fakeLog struct {
	calls   []string // "exec: ...", "begin ro=true", "query: ...", "rollback"
	args    [][]driver.NamedValue
	rows    [][]driver.Value
	cols    []string
	failOn  string // a call prefix that fails
	failErr error
	// The write session (write.go): what Exec got, and the rows it reports.
	execArgs [][]driver.NamedValue
	affected int64
}

type fakeConnector struct{ log *fakeLog }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return &fakeConn{c.log}, nil }
func (c fakeConnector) Driver() driver.Driver                        { return nil }

type fakeConn struct{ log *fakeLog }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("use BeginTx") }

func (c *fakeConn) record(call string) error {
	c.log.calls = append(c.log.calls, call)
	if c.log.failOn != "" && strings.HasPrefix(call, c.log.failOn) {
		return c.log.failErr
	}
	return nil
}

func (c *fakeConn) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	if err := c.record(fmt.Sprintf("begin ro=%v", o.ReadOnly)); err != nil {
		return nil, err
	}
	return fakeTx{c}, nil
}

func (c *fakeConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.record("exec: " + q); err != nil {
		return nil, err
	}
	c.log.execArgs = append(c.log.execArgs, args)
	return driver.RowsAffected(c.log.affected), nil
}

func (c *fakeConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.record("query: " + q); err != nil {
		return nil, err
	}
	c.log.args = append(c.log.args, args)
	return &fakeRows{cols: c.log.cols, rows: c.log.rows}, nil
}

type fakeTx struct{ c *fakeConn }

func (t fakeTx) Commit() error   { return t.c.record("commit") }
func (t fakeTx) Rollback() error { return t.c.record("rollback") }

type fakeRows struct {
	cols []string
	rows [][]driver.Value
	i    int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.i])
	r.i++
	return nil
}

// TestMySQLSessionOrder is the guard for the limits and the read-only transaction: the
// timeouts are set first, then a read-only transaction starts, then the query runs inside
// it, and the session ends with a roll back (never a commit).
func TestMySQLSessionOrder(t *testing.T) {
	for _, isMySQL := range []bool{true, false} {
		log := &fakeLog{cols: []string{"a"}, rows: [][]driver.Value{{[]byte("x")}}}
		s, err := openSQL(context.Background(), fakeConnector{log}, mysqlSetup(isMySQL))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Query(context.Background(), "SELECT 1"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		timeout := "exec: SET SESSION max_statement_time = 5"
		if isMySQL {
			timeout = "exec: SET SESSION max_execution_time = 5000"
		}
		want := []string{timeout, "exec: SET SESSION lock_wait_timeout = 2", "exec: SET SESSION innodb_lock_wait_timeout = 2",
			"begin ro=true", "query: SELECT 1", "rollback"}
		if !slices.Equal(log.calls, want) {
			t.Fatalf("mysql=%v: calls %q, want %q", isMySQL, log.calls, want)
		}
	}
}

// TestMySQLValuesAreBound: values reach the driver as separate arguments; the SQL text
// that reaches it is exactly what the caller built, with none of the value in it.
func TestMySQLValuesAreBound(t *testing.T) {
	log := &fakeLog{cols: []string{"a"}}
	s, err := openSQL(context.Background(), fakeConnector{log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	evil := "x'; DROP TABLE users; --\\`\"%_\n"
	if _, err := s.Query(context.Background(), "SELECT `a` FROM `t` WHERE `a` = ?", evil); err != nil {
		t.Fatal(err)
	}
	if len(log.args) != 1 || len(log.args[0]) != 1 || log.args[0][0].Value != evil {
		t.Fatalf("args %#v", log.args)
	}
	for _, c := range log.calls {
		if strings.Contains(c, "DROP") {
			t.Fatalf("the value reached the SQL text: %q", c)
		}
	}
}

func TestMySQLRowsAndNulls(t *testing.T) {
	log := &fakeLog{cols: []string{"a", "b"}, rows: [][]driver.Value{{[]byte("1"), nil}, {[]byte("\xff"), []byte("ok")}}}
	s, err := openSQL(context.Background(), fakeConnector{log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.Query(context.Background(), "SELECT a, b FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || *rows[0][0] != "1" || rows[0][1] != nil || *rows[1][0] != "�" || *rows[1][1] != "ok" {
		t.Fatalf("rows %v", rows)
	}
}

func TestMySQLRowCap(t *testing.T) {
	log := &fakeLog{cols: []string{"a"}}
	for i := 0; i < MaxRows+20; i++ {
		log.rows = append(log.rows, []driver.Value{[]byte("x")})
	}
	s, err := openSQL(context.Background(), fakeConnector{log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.Query(context.Background(), "SELECT a FROM t")
	if err != nil || len(rows) != MaxRows {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
}

func TestMySQLSetupFailureClosesAndMaps(t *testing.T) {
	log := &fakeLog{failOn: "begin", failErr: &mysql.MySQLError{Number: 1045, Message: "secret value 'abc'"}}
	if _, err := openSQL(context.Background(), fakeConnector{log}, mysqlSetup(true)); !errors.Is(err, ErrDenied) {
		t.Fatalf("err %v", err)
	}
	log = &fakeLog{failOn: "exec", failErr: errors.New("boom")}
	if _, err := openSQL(context.Background(), fakeConnector{log}, mysqlSetup(true)); !errors.Is(err, ErrFailed) {
		t.Fatalf("err %v", err)
	}
	log = &fakeLog{failOn: "query", failErr: &mysql.MySQLError{Number: 3024}}
	s, err := openSQL(context.Background(), fakeConnector{log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Query(context.Background(), "SELECT 1"); !errors.Is(err, ErrTimeout) {
		t.Fatalf("err %v", err)
	}
}

func TestMySQLConfigIsLocked(t *testing.T) {
	c := mysqlConfig(Target{Socket: "/run/mysqld/mysqld.sock", User: "sn_ro_ab", Password: "pw", Database: "shop"})
	if c.Net != "unix" || c.Addr != "/run/mysqld/mysqld.sock" || c.InterpolateParams || c.MultiStatements ||
		c.AllowAllFiles || c.AllowCleartextPasswords || c.AllowOldPasswords || c.User != "sn_ro_ab" || c.DBName != "shop" {
		t.Fatalf("config %+v", c)
	}
	if c.Timeout <= 0 || c.ReadTimeout <= 0 || c.WriteTimeout <= 0 {
		t.Fatal("timeouts missing")
	}
	quietLogger{}.Print("nothing")
}

func TestMySQLErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"mysql timeout", &mysql.MySQLError{Number: 3024}, ErrTimeout},
		{"mariadb timeout", &mysql.MySQLError{Number: 1969}, ErrTimeout},
		{"interrupted", &mysql.MySQLError{Number: 1317}, ErrTimeout},
		{"lock", &mysql.MySQLError{Number: 1205}, ErrLocked},
		{"no table", &mysql.MySQLError{Number: 1146}, ErrUnknown},
		{"no column", &mysql.MySQLError{Number: 1054}, ErrUnknown},
		{"denied", &mysql.MySQLError{Number: 1142}, ErrDenied},
		{"collation", &mysql.MySQLError{Number: 1267}, ErrValue},
		{"mysql check failed", &mysql.MySQLError{Number: 3819}, ErrValue},
		{"mariadb check failed (json_valid)", &mysql.MySQLError{Number: 4025}, ErrValue},
		{"too many", &mysql.MySQLError{Number: 1203}, ErrDown},
		{"other", &mysql.MySQLError{Number: 1064}, ErrFailed},
		{"deadline", context.DeadlineExceeded, ErrTimeout},
		{"net", &net.OpError{Op: "dial", Err: errors.New("no socket")}, ErrDown},
		{"bad conn", driver.ErrBadConn, ErrDown},
		{"plain", errors.New("x"), ErrFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mysqlErr(tc.err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// ---- PostgreSQL ----

// TestPgConfigPinsSession is the guard for #276 and the limits on PostgreSQL: the
// search_path, the timeouts and read-only default are startup options, TLS and fallbacks are
// off, and nothing from the environment changes the host or login.
func TestPgConfigPinsSession(t *testing.T) {
	t.Setenv("PGHOST", "evil.example")
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGOPTIONS", "-c search_path=public")
	t.Setenv("PGTARGETSESSIONATTRS", "read-write")
	c, err := pgConfig(Target{Postgres: true, Socket: "/run/postgresql", Port: 5432, User: "sn_ro_ab", Password: "pw", Database: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "/run/postgresql" || c.Port != 5432 || c.User != "sn_ro_ab" || c.Database != "shop" || c.Password != "pw" {
		t.Fatalf("login %+v", c.Config)
	}
	if c.TLSConfig != nil || c.Fallbacks != nil || c.ValidateConnect != nil || c.AfterConnect != nil {
		t.Fatal("TLS, fallbacks or hooks left on")
	}
	want := map[string]string{"search_path": "pg_catalog,pg_temp", "statement_timeout": "5000", "lock_timeout": "2000",
		"default_transaction_read_only": "on"}
	for k, v := range want {
		if c.RuntimeParams[k] != v {
			t.Fatalf("%s = %q, want %q", k, c.RuntimeParams[k], v)
		}
	}
	if c.RuntimeParams["idle_in_transaction_session_timeout"] == "" {
		t.Fatal("idle_in_transaction_session_timeout missing")
	}
	if pgReadOnly.AccessMode != "read only" {
		t.Fatalf("transaction mode %q", pgReadOnly.AccessMode)
	}
}

func TestPgErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		code string
		want error
	}{
		{"57014", ErrTimeout}, {"55P03", ErrLocked}, {"42P01", ErrUnknown}, {"42703", ErrUnknown}, {"3F000", ErrUnknown},
		{"42501", ErrDenied}, {"28P01", ErrDenied}, {"42883", ErrValue}, {"22P02", ErrValue}, {"22003", ErrValue},
		{"23514", ErrValue}, {"23505", ErrFailed}, // a CHECK refused the value (#495); other constraint errors stay generic
		{"08006", ErrDown}, {"53300", ErrDown}, {"XX000", ErrFailed}, {"", ErrFailed},
	} {
		if got := pgErr(&pgconn.PgError{Code: tc.code, Message: "value 'secret'"}); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.code, got, tc.want)
		}
	}
	if pgErr(context.DeadlineExceeded) != ErrTimeout || pgErr(errors.New("x")) != ErrFailed ||
		pgErr(&net.OpError{Op: "dial", Err: errors.New("x")}) != ErrDown {
		t.Fatal("non-server errors")
	}
}

// TestTargetRefusesOtherLogins: only an sn_ro_ login can be used, so a mistake can never
// make the browser log in as root, postgres or the app's own user.
func TestTargetRefusesOtherLogins(t *testing.T) {
	ok := Target{Socket: "/run/mysqld/mysqld.sock", User: "sn_ro_0123456789abcdef", Password: "pw", Database: "shop"}
	if err := ok.check(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Target){
		"root":        func(t *Target) { t.User = "root" },
		"postgres":    func(t *Target) { t.User = "postgres" },
		"app user":    func(t *Target) { t.User = "shop" },
		"odd login":   func(t *Target) { t.User = "sn_ro_X" },
		"long login":  func(t *Target) { t.User = "sn_ro_" + strings.Repeat("a", 40) },
		"no password": func(t *Target) { t.Password = "" },
		"newline pw":  func(t *Target) { t.Password = "a\nb" },
		"odd db":      func(t *Target) { t.Database = "Shop;" },
		"rel socket":  func(t *Target) { t.Socket = "run/x.sock" },
		"dotdot":      func(t *Target) { t.Socket = "/run/../tmp/x" },
		"pg no port":  func(t *Target) { t.Postgres = true },
	} {
		tg := ok
		mod(&tg)
		if _, err := Open(context.Background(), tg); !errors.Is(err, ErrTarget) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// TestOpenWithoutServer: no server behind the socket is ErrDown, quickly, for both engines.
func TestOpenWithoutServer(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := Open(ctx, Target{Socket: filepath.Join(dir, "none.sock"), User: "sn_ro_ab", Password: "pw", Database: "shop"}); !errors.Is(err, ErrDown) {
		t.Fatalf("mysql: %v", err)
	}
	if _, err := Open(ctx, Target{Postgres: true, Socket: dir, Port: 5432, User: "sn_ro_ab", Password: "pw", Database: "shop"}); !errors.Is(err, ErrDown) {
		t.Fatalf("postgres: %v", err)
	}
}

// TestDriversOnlyHere keeps the database drivers inside this package (servernest.io#265: the
// new modules stay in the helper's data browser).
func TestDriversOnlyHere(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		if filepath.Dir(p) == "." {
			return nil
		}
		b, err := os.ReadFile(p) // #nosec G304 -- this module's own source files
		if err != nil {
			return err
		}
		src := string(b)
		inHere := filepath.Base(filepath.Dir(p)) == "sqlread" && filepath.Base(filepath.Dir(filepath.Dir(p))) == "internal"
		for _, imp := range []string{`"github.com/jackc/pgx`, `"github.com/go-sql-driver/mysql"`} {
			if strings.Contains(src, imp) && !inHere {
				t.Errorf("%s imports %s; only internal/sqlread may", p, imp)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPGClientEncodingPinned(t *testing.T) {
	if got := pgRuntimeParams()["client_encoding"]; got != "UTF8" {
		t.Errorf("pgRuntimeParams client_encoding = %q, want UTF8", got)
	}
	if got := pgWriteParams()["client_encoding"]; got != "UTF8" {
		t.Errorf("pgWriteParams client_encoding = %q, want UTF8", got)
	}
}

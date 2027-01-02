// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/sqlread"
)

// ---- fakes ----

type fakeData struct {
	targets []sqlread.Target
	queries []string
	args    [][]string
	rootSQL []string // SQL run as root / the superuser (login set-up)
	rows    [][]*string
	cols    [][]*string
	failRow error // error for the rows / count query
	openErr error
	closed  int
	// Step B (dbedit.go): the edit catalog. nil derives it from cols (a base table whose
	// primary key is the pk columns).
	editCols [][]*string
	keys     [][]*string
}

// editCatalog answers the step B catalog queries.
func (f *fakeData) editCatalog(q string) ([][]*string, bool) {
	pg := strings.Contains(q, "attgenerated") || strings.Contains(q, "i.indisunique")
	switch {
	case strings.Contains(q, "attgenerated") || strings.Contains(q, "c.EXTRA"):
		if f.editCols != nil {
			return f.editCols, true
		}
		out := [][]*string{}
		for i, c := range f.cols {
			if len(c) != 6 {
				continue
			}
			num := strconv.Itoa(i + 1)
			if pg {
				out = append(out, []*string{c[0], sp("r"), c[1], sp(num), sp(map[bool]string{true: "f", false: "t"}[dataBool(c[3])]), sp("S"), sp("text"), sp("f")})
			} else {
				out = append(out, []*string{c[0], sp("BASE TABLE"), c[1], sp(num), sp(map[bool]string{true: "0", false: "1"}[dataBool(c[3])]), sp(""), sp(strings.ToLower(dataStr(c[5]))), sp("")})
			}
		}
		return out, true
	case strings.Contains(q, "i.indisunique") || strings.Contains(q, "information_schema.STATISTICS"):
		if f.keys != nil {
			return f.keys, true
		}
		out := [][]*string{}
		nums := []string{}
		for i, c := range f.cols {
			if len(c) == 6 && dataBool(c[4]) {
				if pg {
					nums = append(nums, strconv.Itoa(i+1))
				} else {
					out = append(out, []*string{c[0], sp("PRIMARY"), c[1], sp("1")})
				}
			}
		}
		if pg && len(nums) > 0 {
			out = append(out, row("orders_pkey", "t", strconv.Itoa(len(nums)), strings.Join(nums, " "), "t"))
		}
		return out, true
	}
	return nil, false
}

type fakeDataSession struct{ f *fakeData }

func (s fakeDataSession) Query(_ context.Context, q string, args ...string) ([][]*string, error) {
	s.f.queries = append(s.f.queries, q)
	s.f.args = append(s.f.args, args)
	if out, ok := s.f.editCatalog(q); ok {
		return out, nil
	}
	switch {
	case strings.Contains(q, "information_schema.COLUMNS") || strings.Contains(q, "pg_catalog.pg_attribute"):
		return s.f.cols, nil
	case strings.Contains(q, "information_schema.TABLES") || strings.Contains(q, "pg_catalog.pg_total_relation_size"):
		return s.f.rows, nil
	}
	if s.f.failRow != nil {
		return nil, s.f.failRow
	}
	return s.f.rows, nil
}

func (s fakeDataSession) Close() { s.f.closed++ }

func sp(s string) *string { return &s }

func row(v ...string) []*string {
	out := make([]*string, len(v))
	for i := range v {
		if v[i] != "<nil>" {
			out[i] = sp(v[i])
		}
	}
	return out
}

// dataEnv is a server with a MariaDB database "shop" and a PostgreSQL database "shoppg",
// both made by ServerNest, and a fake read-only session.
func dataEnv(t *testing.T) (*AppEnv, *fakeData) {
	t.Helper()
	f, env := newFakeSys(t, true, false)
	_ = os.MkdirAll(filepath.Join(f.root, "/usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/mariadbd"), nil, 0o755)
	_ = os.MkdirAll(filepath.Join(env.StateDir, "databases"), 0o700)
	for _, r := range []dbRecord{{Name: "shop", App: "shop"}, {Name: "shoppg", App: "shop", Engine: dbEnginePostgres}} {
		b, _ := json.Marshal(r)
		_ = os.WriteFile(env.dbRecordPath(r.Name), b, 0o600)
	}
	_ = writeAtomic(env.pgStatePath(), "18\n", 0o600)
	bin := filepath.Join(env.Root, pgBinDir("18"), "postgres")
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	_ = os.WriteFile(bin, nil, 0o755)
	fd := &fakeData{}
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		s := strings.TrimSpace(stdin)
		switch {
		case s == "SELECT @@socket;":
			return "/run/mysqld/mysqld.sock\n", nil
		case strings.Contains(s, "unix_socket_directories"):
			return "/var/run/postgresql, /tmp\t5432\n", nil
		}
		fd.rootSQL = append(fd.rootSQL, name+" "+strings.Join(args, " ")+"\n"+s)
		return "", nil
	}
	env.DataOpen = func(_ context.Context, tg sqlread.Target) (sqlread.Session, error) {
		fd.targets = append(fd.targets, tg)
		if fd.openErr != nil {
			return nil, fd.openErr
		}
		return fakeDataSession{fd}, nil
	}
	return env, fd
}

func mysqlCols() [][]*string {
	return [][]*string{
		row("orders", "id", "int(11)", "0", "1", "int"),
		row("orders", "email", "varchar(255)", "1", "0", "varchar"),
		row("orders", "password_hash", "varchar(255)", "1", "0", "varchar"),
		row("orders", "photo", "blob", "1", "0", "blob"),
		// MySQL's catalog matches names without case: a look-alike table's columns come back too.
		row("Orders", "stolen", "text", "1", "0", "text"),
	}
}

func pgCols() [][]*string {
	return [][]*string{
		row("orders", "id", "integer", "f", "t", "f"),
		row("orders", "email", "text", "t", "f", "f"),
		row("orders", "api_token", "text", "t", "f", "f"),
		row("orders", "photo", "bytea", "t", "f", "t"),
	}
}

func dataOp(typ string, p map[string]any) *ops.Operation {
	b, _ := json.Marshal(p)
	return &ops.Operation{ID: "op_data", Type: typ, Payload: b}
}

func rowsOp(p map[string]any) *ops.Operation {
	base := map[string]any{"database": "shop", "postgres": false, "schema": "", "table": "orders", "page": 0, "size": 50}
	for k, v := range p {
		base[k] = v
	}
	return dataOp("db.data.rows", base)
}

func pgRowsOp(p map[string]any) *ops.Operation {
	base := map[string]any{"database": "shoppg", "postgres": true, "schema": "public", "table": "orders", "page": 0, "size": 50}
	for k, v := range p {
		base[k] = v
	}
	return dataOp("db.data.rows", base)
}

func runRows(t *testing.T, env *AppEnv, op *ops.Operation) (*dataRowsResult, error) {
	t.Helper()
	out, err := DBDataActions(env)["db.data.rows"](context.Background(), op)
	if err != nil {
		return nil, err
	}
	return out.(*dataRowsResult), nil
}

// lastQuery is the last statement the fake session saw, with its arguments.
func (f *fakeData) last() (string, []string) {
	return f.queries[len(f.queries)-1], f.args[len(f.args)-1]
}

// ---- name checks ----

// TestDataNamesCheckedAgainstCatalog: only a table or column that exactly matches the
// catalog is used; look-alikes, system schemas and names with quote characters are refused.
func TestDataNamesCheckedAgainstCatalog(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   map[string]any
		pg   bool
		want error
	}{
		{"real table", nil, false, nil},
		{"unknown table", map[string]any{"table": "invoices"}, false, errDataChanged},
		{"case look-alike", map[string]any{"table": "ORDERS"}, false, errDataChanged},
		{"trailing space", map[string]any{"table": "orders "}, false, errDataChanged},
		{"unicode look-alike", map[string]any{"table": "οrders"}, false, errDataChanged},
		{"backtick", map[string]any{"table": "orders`; DROP TABLE x; --"}, false, errDataChanged},
		{"quote", map[string]any{"table": "orders\""}, false, errDataChanged},
		{"semicolon", map[string]any{"table": "orders;"}, false, errDataChanged},
		{"NUL", map[string]any{"table": "ord\x00ers"}, false, errDataPayload},
		{"newline", map[string]any{"table": "ord\ners"}, false, errDataPayload},
		{"too long", map[string]any{"table": strings.Repeat("a", 65)}, false, errDataPayload},
		{"empty", map[string]any{"table": ""}, false, errDataPayload},
		{"schema on mysql", map[string]any{"schema": "mysql"}, false, errDataPayload},
		{"unknown sort column", map[string]any{"sort": map[string]any{"column": "ID", "dir": "asc"}}, false, errDataChanged},
		{"bad sort dir", map[string]any{"sort": map[string]any{"column": "id", "dir": "up; DROP"}}, false, errDataPayload},
		{"unknown filter column", map[string]any{"filter": map[string]any{"column": "Email", "op": "eq"}, "value": "x"}, false, errDataChanged},
		{"bad filter op", map[string]any{"filter": map[string]any{"column": "email", "op": "like"}, "value": "x"}, false, errDataPayload},
		{"pg real table", nil, true, nil},
		{"pg system schema", map[string]any{"schema": "pg_catalog"}, true, errDataPayload},
		{"pg toast schema", map[string]any{"schema": "pg_toast"}, true, errDataPayload},
		{"pg temp schema", map[string]any{"schema": "pg_temp_3"}, true, errDataPayload},
		{"pg information_schema", map[string]any{"schema": "INFORMATION_SCHEMA"}, true, errDataPayload},
		{"pg no schema", map[string]any{"schema": ""}, true, errDataPayload},
		{"pg unknown table", map[string]any{"table": "Orders"}, true, errDataChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fd := dataEnv(t)
			op := rowsOp(tc.op)
			fd.cols = mysqlCols()
			if tc.pg {
				op = pgRowsOp(tc.op)
				fd.cols = pgCols()
				if tc.op != nil && tc.op["table"] != nil {
					fd.cols = nil // PostgreSQL's catalog compares exactly: nothing comes back
				}
			}
			_, err := runRows(t, env, op)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			if err != nil {
				for _, q := range fd.queries {
					if strings.Contains(q, "SELECT LEFT(") || strings.Contains(q, "pg_catalog.left(") {
						t.Fatalf("a row query ran for a refused name: %s", q)
					}
				}
			}
		})
	}
}

// TestDataLookAlikeColumnsDropped: columns of a table whose name only matches without case
// are not used.
func TestDataLookAlikeColumnsDropped(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	res, err := runRows(t, env, rowsOp(nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Columns {
		if c.Name == "stolen" {
			t.Fatal("a look-alike table's column was used")
		}
	}
	q, _ := fd.last()
	if strings.Contains(q, "stolen") {
		t.Fatalf("query reads a look-alike column: %s", q)
	}
}

func TestQuoteIdent(t *testing.T) {
	for _, tc := range []struct {
		pg   bool
		in   string
		want string
	}{
		{false, "orders", "`orders`"},
		{false, "a`b", "`a``b`"},
		{false, "``", "``````"},
		{true, "orders", `"orders"`},
		{true, `a"b`, `"a""b"`},
		{true, "a`b", "\"a`b\""},
	} {
		if got := quoteIdent(tc.pg, tc.in); got != tc.want {
			t.Errorf("quoteIdent(%v, %q) = %q, want %q", tc.pg, tc.in, got, tc.want)
		}
	}
}

// ---- values are bound ----

// TestDataValuesAreBound: a hostile value comes back as an argument only. The SQL text holds
// none of it, for every operator and both engines.
func TestDataValuesAreBound(t *testing.T) {
	evil := "x' OR '1'='1'; DROP TABLE orders; -- \\ ` \" % _ !\n"
	for _, pg := range []bool{false, true} {
		for _, opName := range []string{"eq", "gt", "lt", "contains", "starts"} {
			env, fd := dataEnv(t)
			op := rowsOp(map[string]any{"filter": map[string]any{"column": "email", "op": opName}, "value": evil})
			fd.cols = mysqlCols()
			if pg {
				op = pgRowsOp(map[string]any{"filter": map[string]any{"column": "email", "op": opName}, "value": evil})
				fd.cols = pgCols()
			}
			if _, err := runRows(t, env, op); err != nil {
				t.Fatalf("pg=%v %s: %v", pg, opName, err)
			}
			q, args := fd.last()
			for _, part := range []string{"DROP", "OR '1'", "-- ", evil} {
				if strings.Contains(q, part) {
					t.Fatalf("pg=%v %s: value in SQL text: %s", pg, opName, q)
				}
			}
			if len(args) != 1 || !strings.Contains(args[0], "DROP TABLE orders") {
				t.Fatalf("pg=%v %s: args %q", pg, opName, args)
			}
			param := "?"
			if pg {
				param = "$1"
			}
			if strings.Count(q, param) != 1 {
				t.Fatalf("pg=%v %s: want one parameter in %s", pg, opName, q)
			}
		}
	}
}

func TestDataLikeEscape(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	if _, err := runRows(t, env, rowsOp(map[string]any{"filter": map[string]any{"column": "email", "op": "contains"}, "value": "50%_off!"})); err != nil {
		t.Fatal(err)
	}
	q, args := fd.last()
	if args[0] != "%50!%!_off!!%" || !strings.Contains(q, "LIKE ? ESCAPE '!'") {
		t.Fatalf("mysql: %q %s", args, q)
	}
	env, fd = dataEnv(t)
	fd.cols = pgCols()
	if _, err := runRows(t, env, pgRowsOp(map[string]any{"filter": map[string]any{"column": "email", "op": "starts"}, "value": `a\b%`})); err != nil {
		t.Fatal(err)
	}
	_, args = fd.last()
	if args[0] != `a\\b\%%` {
		t.Fatalf("pg: %q", args)
	}
}

func TestDataFilterValueRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   map[string]any
		want error
	}{
		{"value without filter", map[string]any{"value": "x"}, errDataPayload},
		{"eq without value", map[string]any{"filter": map[string]any{"column": "email", "op": "eq"}}, errDataPayload},
		{"empty with value", map[string]any{"filter": map[string]any{"column": "email", "op": "empty"}, "value": "x"}, errDataPayload},
		{"empty", map[string]any{"filter": map[string]any{"column": "email", "op": "empty"}}, nil},
		{"value too long", map[string]any{"filter": map[string]any{"column": "email", "op": "eq"}, "value": strings.Repeat("a", 1001)}, errDataPayload},
		{"value with NUL", map[string]any{"filter": map[string]any{"column": "email", "op": "eq"}, "value": "a\x00"}, errDataPayload},
		{"binary eq", map[string]any{"filter": map[string]any{"column": "photo", "op": "eq"}, "value": "x"}, errDataValue},
		{"binary empty", map[string]any{"filter": map[string]any{"column": "photo", "op": "empty"}}, nil},
		{"extra filter key", map[string]any{"filter": map[string]any{"column": "email", "op": "eq", "sql": "1=1"}, "value": "x"}, errDataPayload},
		{"extra key", map[string]any{"where": "1=1"}, errDataPayload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fd := dataEnv(t)
			fd.cols = mysqlCols()
			_, err := runRows(t, env, rowsOp(tc.op))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
		})
	}
}

// ---- the read-only login ----

// TestDataUsesReadOnlyLogin: every session logs in as the database's sn_ro_ login, never
// root, postgres or the app's own user; the login gets SELECT (and SHOW VIEW) on this database
// only; the password is kept root-only and reused.
func TestDataUsesReadOnlyLogin(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	if _, err := runRows(t, env, rowsOp(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := runRows(t, env, rowsOp(nil)); err != nil {
		t.Fatal(err)
	}
	login := dataLoginName("shop")
	if !regexp.MustCompile(`^sn_ro_[0-9a-f]{16}$`).MatchString(login) {
		t.Fatalf("login %q", login)
	}
	for _, tg := range fd.targets {
		if tg.User != login || tg.Database != "shop" || tg.Socket != "/run/mysqld/mysqld.sock" || tg.Postgres || tg.MySQL {
			t.Fatalf("target %+v", tg)
		}
		if tg.Password != fd.targets[0].Password || !dataPasswordRe.MatchString(tg.Password) {
			t.Fatal("the password changed between sessions")
		}
	}
	if len(fd.rootSQL) != 1 {
		t.Fatalf("login set up %d times, want once: %q", len(fd.rootSQL), fd.rootSQL)
	}
	setup := fd.rootSQL[0]
	for _, want := range []string{"CREATE USER IF NOT EXISTS '" + login + "'@'localhost'", "REVOKE ALL PRIVILEGES, GRANT OPTION FROM '" + login + "'@'localhost'",
		"GRANT SELECT, SHOW VIEW ON `shop`.* TO '" + login + "'@'localhost'", "MAX_USER_CONNECTIONS 3"} {
		if !strings.Contains(setup, want) {
			t.Errorf("set-up misses %q:\n%s", want, setup)
		}
	}
	for _, bad := range []string{"GRANT ALL", "INSERT", "UPDATE", "DELETE", "*.*"} {
		if strings.Contains(strings.SplitN(setup, "GRANT SELECT", 2)[1], bad) {
			t.Errorf("set-up grants %q", bad)
		}
	}
	if !strings.HasPrefix(setup, "mariadb --batch") {
		t.Errorf("set-up not run through the client on stdin: %q", strings.SplitN(setup, "\n", 2)[0])
	}
	fi, err := os.Stat(env.dataLoginPath("shop"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v", fi, err)
	}
	di, _ := os.Stat(filepath.Dir(env.dataLoginPath("shop")))
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("password folder mode %v", di.Mode().Perm())
	}
}

func TestDataUsesReadOnlyLoginPostgres(t *testing.T) {
	env, fd := dataEnv(t)
	fd.rows = [][]*string{row("public", "orders", "r", "12", "8192", "t")}
	out, err := DBDataActions(env)["db.data.tables"](context.Background(), dataOp("db.data.tables", map[string]any{"database": "shoppg", "postgres": true}))
	if err != nil {
		t.Fatal(err)
	}
	if got := out.(*dataTablesResult); len(got.Tables) != 1 || got.Tables[0].Schema != "public" || !got.Tables[0].HasPK || got.Tables[0].Kind != "table" {
		t.Fatalf("tables %+v", got)
	}
	login := dataLoginName("shoppg")
	tg := fd.targets[0]
	if tg.User != login || !tg.Postgres || tg.Socket != "/var/run/postgresql" || tg.Port != 5432 || tg.Database != "shoppg" {
		t.Fatalf("target %+v", tg)
	}
	all := strings.Join(fd.rootSQL, "\n----\n")
	for _, want := range []string{"NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 3",
		`ALTER ROLE "` + login + `" SET default_transaction_read_only = on`, `GRANT CONNECT ON DATABASE "shoppg" TO "` + login + `"`,
		"pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s, '" + login + "')", "search_path=pg_catalog,pg_temp", "SCRAM-SHA-256$"} {
		if !strings.Contains(all, want) {
			t.Errorf("set-up misses %q", want)
		}
	}
	if strings.Contains(all, tg.Password) {
		t.Fatal("the plain password reached the SQL; only its SCRAM verifier may")
	}
	// The table list renews the grants every time, so new tables show up.
	n := len(fd.rootSQL)
	if _, err := DBDataActions(env)["db.data.tables"](context.Background(), dataOp("db.data.tables", map[string]any{"database": "shoppg", "postgres": true})); err != nil {
		t.Fatal(err)
	}
	if len(fd.rootSQL) != n+1 || !strings.Contains(fd.rootSQL[n], "GRANT SELECT ON ALL TABLES") || strings.Contains(fd.rootSQL[n], "CREATE ROLE") {
		t.Fatalf("second list: %q", fd.rootSQL[n:])
	}
}

// TestDataLoginNameReserved: nobody can make a database or user named like a read-only login.
func TestDataLoginNameReserved(t *testing.T) {
	env, _ := dataEnv(t)
	if !env.userNameTaken("sn_ro_0123456789abcdef") {
		t.Fatal("sn_ro_ user names are not reserved")
	}
	_, err := DatabaseActions(env)["db.create"](context.Background(), dataOp("db.create", map[string]any{"app": "shop", "name": "sn_ro_x12", "reveal_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}))
	if err == nil || !strings.Contains(err.Error(), "sn_ro_") {
		t.Fatalf("err %v", err)
	}
	// A database made before the rule, with the login's name as its user: never touched.
	b, _ := json.Marshal(dbRecord{Name: "old", App: "shop", User: dataLoginName("shop")})
	_ = os.WriteFile(env.dbRecordPath("old"), b, 0o600)
	if _, err := runRows(t, env, rowsOp(nil)); !errors.Is(err, errDataLogin) {
		t.Fatalf("err %v", err)
	}
}

func TestDataLoginDroppedWithDatabase(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	if _, err := runRows(t, env, rowsOp(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := DatabaseActions(env)["db.delete"](context.Background(), dataOp("db.delete", map[string]any{"name": "shop"})); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(fd.rootSQL, "\n"), "DROP USER IF EXISTS '"+dataLoginName("shop")+"'@'localhost'") {
		t.Fatalf("login not dropped: %q", fd.rootSQL)
	}
	if _, err := os.Stat(env.dataLoginPath("shop")); !os.IsNotExist(err) {
		t.Fatal("password file left behind")
	}
}

func TestDataRefusesOtherDatabases(t *testing.T) {
	for name, op := range map[string]*ops.Operation{
		"not ours":       rowsOp(map[string]any{"database": "other"}),
		"engine differs": rowsOp(map[string]any{"database": "shoppg"}),
		"reserved":       rowsOp(map[string]any{"database": "mysql"}),
	} {
		env, fd := dataEnv(t)
		fd.cols = mysqlCols()
		if _, err := runRows(t, env, op); err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(fd.targets) != 0 {
			t.Errorf("%s: a session was opened", name)
		}
	}
}

// ---- PostgreSQL: everything qualified ----

var (
	sqlLiteralRe = regexp.MustCompile(`'(?:[^']|'')*'|"(?:[^"]|"")*"`)
	sqlCallRe    = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.]*)\(`)
	sqlOpRe      = regexp.MustCompile(`t\."[^"]*"(?:::pg_catalog\.text)?\s+(=|<|>|<>|~~\*?|LIKE|ILIKE)\s`)
)

// TestDataPostgresFunctionsQualified scans every statement the browser builds for
// PostgreSQL: each function is pg_catalog's, and each comparison on table data names
// pg_catalog's operator (servernest.io#276).
func TestDataPostgresFunctionsQualified(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = pgCols()
	fd.rows = [][]*string{row("1")}
	h := DBDataActions(env)
	_, _ = h["db.data.tables"](context.Background(), dataOp("db.data.tables", map[string]any{"database": "shoppg", "postgres": true}))
	for _, op := range []string{"eq", "gt", "lt", "contains", "starts"} {
		_, _ = runRows(t, env, pgRowsOp(map[string]any{"filter": map[string]any{"column": "email", "op": op}, "value": "a", "sort": map[string]any{"column": "email", "dir": "desc"}}))
	}
	_, _ = runRows(t, env, pgRowsOp(map[string]any{"filter": map[string]any{"column": "email", "op": "empty"}}))
	_, _ = runRows(t, env, pgRowsOp(map[string]any{"filter": map[string]any{"column": "photo", "op": "empty"}}))
	_, _ = h["db.data.count"](context.Background(), dataOp("db.data.count", map[string]any{"database": "shoppg", "postgres": true, "schema": "public", "table": "orders"}))
	keywords := map[string]bool{"EXISTS": true, "IN": true, "ANY": true, "OPERATOR": true}
	if len(fd.queries) < 10 {
		t.Fatalf("only %d statements", len(fd.queries))
	}
	for _, q := range fd.queries {
		bare := sqlLiteralRe.ReplaceAllString(q, "''")
		for _, m := range sqlCallRe.FindAllStringSubmatch(bare, -1) {
			if !strings.HasPrefix(m[1], "pg_catalog.") && !keywords[m[1]] {
				t.Errorf("unqualified function %q in %s", m[1], q)
			}
		}
		if m := sqlOpRe.FindString(q); m != "" {
			t.Errorf("bare operator on table data %q in %s", m, q)
		}
	}
	// The planted-function case: a column named like a function stays a quoted name.
	fd.cols = [][]*string{row("orders", "lower(x)", "text", "t", "f", "f")}
	if _, err := runRows(t, env, pgRowsOp(nil)); err != nil {
		t.Fatal(err)
	}
	q, _ := fd.last()
	if !strings.Contains(q, `pg_catalog.left(t."lower(x)"::pg_catalog.text, 501)`) {
		t.Fatalf("query %s", q)
	}
}

// ---- caps and size ----

func TestDataPagingCaps(t *testing.T) {
	for _, tc := range []struct {
		page, size int
		want       error
	}{
		{0, 50, nil}, {199, 50, nil}, {200, 50, errDataPaging}, {99, 100, nil}, {100, 100, errDataPaging},
		{399, 25, nil}, {400, 25, errDataPaging}, {0, 30, errDataPayload}, {0, 1000, errDataPayload}, {-1, 50, errDataPayload},
	} {
		env, fd := dataEnv(t)
		fd.cols = mysqlCols()
		_, err := runRows(t, env, rowsOp(map[string]any{"page": tc.page, "size": tc.size}))
		if !errors.Is(err, tc.want) {
			t.Errorf("page %d size %d: err %v, want %v", tc.page, tc.size, err, tc.want)
		}
		if err == nil {
			q, _ := fd.last()
			if !strings.HasSuffix(q, " LIMIT "+itoa(tc.size+1)+" OFFSET "+itoa(tc.page*tc.size)) {
				t.Errorf("page %d size %d: %s", tc.page, tc.size, q)
			}
		}
	}
}

func TestDataMoreAndEnd(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	for i := 0; i < 51; i++ {
		fd.rows = append(fd.rows, row("1", "a@b.c", "x"))
	}
	res, err := runRows(t, env, rowsOp(nil))
	if err != nil || len(res.Rows) != 50 || !res.More || res.End {
		t.Fatalf("first page: %d rows more=%v end=%v err %v", len(res.Rows), res.More, res.End, err)
	}
	res, err = runRows(t, env, rowsOp(map[string]any{"page": 199}))
	if err != nil || res.More || !res.End {
		t.Fatalf("last page: more=%v end=%v err %v", res.More, res.End, err)
	}
}

// TestDataResultSizeCap: huge cells are cut at 500 characters, binary is its size, at most 100
// columns, and the whole answer stays under 56,000 bytes.
func TestDataResultSizeCap(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = [][]*string{row("orders", "a", "text", "1", "0", "text"), row("orders", "b", "text", "1", "0", "text")}
	for r := 0; r < 101; r++ {
		fd.rows = append(fd.rows, row(strings.Repeat("x", 600), strings.Repeat("y", 501)))
	}
	res, err := runRows(t, env, rowsOp(map[string]any{"size": 100}))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	if len(b) > dataMaxResultBytes || !res.Trimmed || res.More || len(res.Rows) < 40 || len(res.Rows) >= 100 {
		t.Fatalf("%d bytes, %d rows, trimmed=%v more=%v", len(b), len(res.Rows), res.Trimmed, res.More)
	}
	if len(*res.Rows[0][0]) != 500 || len(*res.Rows[0][1]) != 500 || len(res.Cut) != 2*len(res.Rows) || res.Cut[2] != [2]int{1, 0} {
		t.Fatalf("cells not cut: %d chars, cut %v", len(*res.Rows[0][0]), res.Cut[:2])
	}
}

// TestDataWideTable: 150 columns of long text. Only the first 100 are read, and the cells are
// cut shorter until at least one row fits under the cap.
func TestDataWideTable(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = nil
	for i := 0; i < 150; i++ {
		fd.cols = append(fd.cols, row("orders", "c"+itoa(i), "text", "1", "0", "text"))
	}
	big := strings.Repeat("é", 501)
	for r := 0; r < 101; r++ {
		cells := make([]*string, 100)
		for c := range cells {
			cells[c] = sp(big)
		}
		fd.rows = append(fd.rows, cells)
	}
	res, err := runRows(t, env, rowsOp(map[string]any{"size": 100}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 100 || !res.ColumnsCut {
		t.Fatalf("%d columns, cut=%v", len(res.Columns), res.ColumnsCut)
	}
	q, _ := fd.last()
	if strings.Contains(q, "`c100`") {
		t.Fatal("a column past the first 100 was read")
	}
	b, _ := json.Marshal(res)
	if len(b) > dataMaxResultBytes || !res.Trimmed || len(res.Rows) == 0 {
		t.Fatalf("%d bytes, %d rows, trimmed=%v", len(b), len(res.Rows), res.Trimmed)
	}
	if n := len([]rune(*res.Rows[0][0])); n >= 500 || len(res.Cut) != len(res.Rows)*100 {
		t.Fatalf("cells %d chars, %d cut", n, len(res.Cut))
	}
}

func TestDataBinaryAndHiddenColumns(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	fd.rows = [][]*string{row("7", "a@b.c", "2048")}
	res, err := runRows(t, env, rowsOp(nil))
	if err != nil {
		t.Fatal(err)
	}
	q, _ := fd.last()
	if strings.Contains(q, "password_hash") {
		t.Fatalf("a secret-looking column was read without Show: %s", q)
	}
	if !strings.Contains(q, "OCTET_LENGTH(t.`photo`)") || !strings.Contains(q, "LEFT(t.`email`, 501)") {
		t.Fatalf("query %s", q)
	}
	pw := res.Columns[2]
	if pw.Name != "password_hash" || !pw.Hidden || !pw.Secret || res.Rows[0][2] != nil {
		t.Fatalf("hidden column %+v cell %v", pw, res.Rows[0][2])
	}
	if !res.Columns[3].Binary || *res.Rows[0][3] != "2048" || !res.Columns[0].PK {
		t.Fatalf("columns %+v", res.Columns)
	}
	if !strings.Contains(q, "ORDER BY t.`id` ASC") {
		t.Fatalf("no primary-key order: %s", q)
	}

	// Show reads it.
	fd.rows = [][]*string{row("7", "a@b.c", "$2y$hash", "2048")}
	res, err = runRows(t, env, rowsOp(map[string]any{"reveal": []string{"password_hash"}}))
	if err != nil || res.Columns[2].Hidden || *res.Rows[0][2] != "$2y$hash" {
		t.Fatalf("reveal: %+v %v", res, err)
	}
	// Only secret-looking columns can be named, and they must exist.
	if _, err := runRows(t, env, rowsOp(map[string]any{"reveal": []string{"email"}})); !errors.Is(err, errDataPayload) {
		t.Fatalf("reveal of a plain column: %v", err)
	}
	if _, err := runRows(t, env, rowsOp(map[string]any{"reveal": []string{"Password_hash"}})); !errors.Is(err, errDataChanged) {
		t.Fatalf("reveal of a look-alike: %v", err)
	}
	if _, err := runRows(t, env, rowsOp(map[string]any{"reveal": []string{"password_hash", "password_hash"}})); !errors.Is(err, errDataPayload) {
		t.Fatalf("repeated reveal: %v", err)
	}
}

func TestDataSecretNames(t *testing.T) {
	for name, want := range map[string]bool{"password": true, "user_pass": true, "PASSWD": true, "pwd": true, "api_key": true, "apikey": true,
		"remember_token": true, "client_secret": true, "totp_secret": true, "otp": true, "private_key": true, "salt": true,
		"email": false, "name": false, "status": false, "created_at": false} {
		if got := dataSecretRe.MatchString(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// ---- errors ----

// TestDataErrorsArePlain: engine errors become fixed sentences; nothing of the engine's text
// (which can echo a value) gets through.
func TestDataErrorsArePlain(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want error
	}{
		{sqlread.ErrTimeout, errDataTimeout}, {sqlread.ErrLocked, errDataLocked}, {sqlread.ErrUnknown, errDataChanged},
		{sqlread.ErrValue, errDataValue}, {sqlread.ErrDown, errDataDown}, {sqlread.ErrDenied, errDataLogin},
		{sqlread.ErrFailed, errDataFailed}, {errors.New("Duplicate entry 'secret@x.y'"), errDataFailed},
	} {
		env, fd := dataEnv(t)
		fd.cols = mysqlCols()
		fd.failRow = tc.err
		_, err := runRows(t, env, rowsOp(nil))
		if err != tc.want {
			t.Errorf("%v: got %v, want %v", tc.err, err, tc.want)
		}
	}
	env, fd := dataEnv(t)
	fd.openErr = sqlread.ErrDown
	if _, err := runRows(t, env, rowsOp(nil)); err != errDataDown {
		t.Fatalf("open: %v", err)
	}
	if fd.closed != 0 {
		t.Fatal("closed a session that never opened")
	}
}

func TestDataSessionsAreClosed(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	fd.failRow = sqlread.ErrTimeout
	_, _ = runRows(t, env, rowsOp(nil))
	if fd.closed != 1 {
		t.Fatalf("closed %d times", fd.closed)
	}
}

func TestDataCount(t *testing.T) {
	env, fd := dataEnv(t)
	fd.cols = mysqlCols()
	fd.rows = [][]*string{row("12034")}
	h := DBDataActions(env)["db.data.count"]
	out, err := h(context.Background(), dataOp("db.data.count", map[string]any{"database": "shop", "postgres": false, "schema": "", "table": "orders",
		"filter": map[string]any{"column": "email", "op": "contains"}, "value": "'x"}))
	if err != nil || *out.(*dataCountResult).Count != 12034 {
		t.Fatalf("count %v %v", out, err)
	}
	q, args := fd.last()
	if q != "SELECT COUNT(*) FROM `shop`.`orders` AS t WHERE t.`email` LIKE ? ESCAPE '!'" || args[0] != "%'x%" {
		t.Fatalf("query %s %q", q, args)
	}
	fd.failRow = sqlread.ErrTimeout
	out, err = h(context.Background(), dataOp("db.data.count", map[string]any{"database": "shop", "postgres": false, "schema": "", "table": "orders"}))
	if err != nil || !out.(*dataCountResult).Stopped {
		t.Fatalf("stopped count %v %v", out, err)
	}
	fd.failRow = nil
	fd.rows = [][]*string{row("-1")}
	if _, err := h(context.Background(), dataOp("db.data.count", map[string]any{"database": "shop", "postgres": false, "schema": "", "table": "orders"})); err != errDataFailed {
		t.Fatalf("bad count: %v", err)
	}
}

func TestDataTablesMySQL(t *testing.T) {
	env, fd := dataEnv(t)
	fd.rows = [][]*string{
		row("shop", "orders", "BASE TABLE", "12034", "4194304", "1"),
		row("shop", "recent", "VIEW", "<nil>", "0", "0"),
		row("SHOP", "elsewhere", "BASE TABLE", "1", "1", "0"), // another database matched without case
		row("shop", "bad\x01name", "BASE TABLE", "1", "1", "0"),
	}
	out, err := DBDataActions(env)["db.data.tables"](context.Background(), dataOp("db.data.tables", map[string]any{"database": "shop", "postgres": false}))
	if err != nil {
		t.Fatal(err)
	}
	got := out.(*dataTablesResult)
	if len(got.Tables) != 2 || got.Tables[0] != (dataTable{Name: "orders", Kind: "table", Rows: 12034, Bytes: 4194304, HasPK: true}) ||
		got.Tables[1].Kind != "view" || got.Tables[1].Rows != 0 {
		t.Fatalf("tables %+v", got.Tables)
	}
	q, args := fd.last()
	if !strings.Contains(q, "WHERE t.TABLE_SCHEMA = ?") || args[0] != "shop" || !strings.HasSuffix(q, "LIMIT 501") {
		t.Fatalf("query %s %q", q, args)
	}
	fd.rows = nil
	for i := 0; i < 501; i++ {
		fd.rows = append(fd.rows, row("shop", "t"+itoa(i), "BASE TABLE", "1", "1", "0"))
	}
	out, _ = DBDataActions(env)["db.data.tables"](context.Background(), dataOp("db.data.tables", map[string]any{"database": "shop", "postgres": false}))
	if got := out.(*dataTablesResult); len(got.Tables) != 500 || !got.More {
		t.Fatalf("%d tables more=%v", len(got.Tables), got.More)
	}
	if _, err := DBDataActions(env)["db.data.tables"](context.Background(), dataOp("db.data.tables", map[string]any{"database": "shop", "postgres": false, "sql": "x"})); err != errDataPayload {
		t.Fatalf("extra key: %v", err)
	}
}

func TestDataSocketChecks(t *testing.T) {
	env, _ := dataEnv(t)
	env.RunInput = func(_ context.Context, stdin, _ string, _ ...string) (string, error) {
		if strings.Contains(stdin, "@@socket") {
			return "/run/../etc/passwd\n", nil
		}
		return "relative\t5432\n", nil
	}
	if _, err := env.mysqlSocket(context.Background()); err == nil {
		t.Fatal("a socket path with .. was accepted")
	}
	if _, _, err := env.pgSocket(context.Background()); err == nil {
		t.Fatal("a relative socket folder was accepted")
	}
	env.RunInput = nil
	if _, err := env.mysqlSocket(context.Background()); err == nil {
		t.Fatal("no client, no socket")
	}
}

func TestCutRunes(t *testing.T) {
	if cutRunes("héllo", 2) != "hé" || cutRunes("hi", 5) != "hi" || dataInt(sp("x")) != 0 || dataInt(nil) != 0 || dataBool(sp("f")) {
		t.Fatal("helpers")
	}
}

// ---- fuzzing ----

// FuzzDataPayload: the rows payload parser never panics, and whatever it accepts keeps the
// rules: names are well-formed, sizes and pages within limits, a value only with a filter.
func FuzzDataPayload(f *testing.F) {
	for _, s := range []string{
		`{"database":"shop","postgres":false,"schema":"","table":"orders","page":0,"size":50}`,
		`{"database":"shop","postgres":true,"schema":"public","table":"o","page":3,"size":25,"sort":{"column":"id","dir":"desc"},"filter":{"column":"e","op":"contains"},"value":"%"}`,
		`{"database":"shop","schema":"","table":"orders","page":0,"size":50,"reveal":["password"]}`,
		`{"database":"shop","table":"o","page":0,"size":50,"filter":{"column":"e","op":"empty"},"value":"x"}`,
		`{"database":"shop","table":"o","page":1e9,"size":50}`,
		`{"database":"shop","table":"o","table":"p","page":0,"size":50}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parseRowsPayload(&ops.Operation{Type: "db.data.rows", Payload: b})
		if err != nil {
			return
		}
		if !validDBName(p.Database) || !dataName(p.Table) || !dataPageSizes[p.Size] || p.Page < 0 || p.Page*p.Size+p.Size > dataMaxRowOffset {
			t.Fatalf("accepted %+v", p)
		}
		if (p.Filter == nil || p.Filter.Op == "empty") && p.Value != nil {
			t.Fatalf("value without a filter: %+v", p)
		}
		if !p.Postgres && p.Schema != "" || p.Postgres && dataSystemSchema(p.Schema) {
			t.Fatalf("schema %q accepted", p.Schema)
		}
	})
}

// FuzzQuoteIdent: a quoted name is one identifier: it starts and ends with the quote
// character, every quote inside is doubled, and unquoting gives the name back.
func FuzzQuoteIdent(f *testing.F) {
	for _, s := range []string{"orders", "a`b", `a"b`, "``", `""`, "x`; DROP TABLE t; --", "名前"} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, s string, pg bool) {
		q := quoteIdent(pg, s)
		qc := "`"
		if pg {
			qc = `"`
		}
		if !strings.HasPrefix(q, qc) || !strings.HasSuffix(q, qc) || len(q) < 2 {
			t.Fatalf("%q", q)
		}
		inner := q[1 : len(q)-1]
		if strings.Contains(strings.ReplaceAll(inner, qc+qc, ""), qc) {
			t.Fatalf("a lone quote in %q", q)
		}
		if strings.ReplaceAll(inner, qc+qc, qc) != s {
			t.Fatalf("round trip %q -> %q", s, q)
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labdb

package helper

// Lab-only proof for the data browser (servernest.io#265 part 2, step A) against a real
// MySQL 8, MariaDB 10.11/11 or PostgreSQL 17 and 18 (the versions ServerNest installs,
// pgVersions; older ones run too, as extra coverage of the read path). It creates a database, logins and planted
// objects, so it only builds with -tags labdb and only runs with SN_LAB_DB set. Use a
// throwaway container on lab .63/.100/.102, never a customer server. Run as root, with the
// engine on its default socket:
//
//	go test -c -tags labdb -o dbtry ./internal/helper
//	SN_LAB_DB=mariadb ./dbtry -test.run TestLabData -test.v
//	SN_LAB_DB=mysql ./dbtry -test.run TestLabData -test.v
//	SN_LAB_DB=postgres SN_LAB_PG_VERSION=17 ./dbtry -test.run TestLabData -test.v
//
// It proves: reads log in as sn_ro_ (a view's CURRENT_USER is that login); the login holds
// SELECT (and SHOW VIEW on MySQL) on this one database and nothing else; its password file is
// root-only; planted functions and operators are armed but never called (PostgreSQL); hostile
// filter values (quotes, comments, ";", unicode, 1,000 bytes, LIKE wildcards) are data and
// change nothing; a 10 second statement is stopped at about 5 seconds; a table locked by
// another session gives the "busy" answer within about 2 seconds; db.delete drops the login
// and its password file.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// The rows: 1 and 2 as before; 3-8 carry LIKE wildcards, both escape characters, unicode and
// SQL comment text, so each filter can be checked for the exact rows it must find.
const labMySQLSetup = `SET NAMES utf8mb4;
DROP DATABASE IF EXISTS labdata;
CREATE DATABASE labdata CHARACTER SET utf8mb4;
CREATE TABLE labdata.orders (id INT PRIMARY KEY, email VARCHAR(1100), password_hash VARCHAR(100), photo BLOB);
INSERT INTO labdata.orders VALUES (1, 'a@example.com', 'secret-hash', 'xyz'), (2, 'x'' OR ''1''=''1', NULL, NULL),
 (3, '50%off', NULL, NULL), (4, 'a_b', NULL, NULL), (5, 'a!b', NULL, NULL), (6, 'back\\slash', NULL, NULL),
 (7, 'zoë 🚀 שלום', NULL, NULL), (8, 'semi;colon -- /* c */', NULL, NULL);
CREATE SQL SECURITY INVOKER VIEW labdata.whoami AS SELECT CURRENT_USER() AS u;
CREATE SQL SECURITY INVOKER VIEW labdata.slow AS SELECT SLEEP(10) AS s;
`

const labPGSetup = `CREATE TABLE public.orders (id int PRIMARY KEY, email text, api_token text, photo bytea);
INSERT INTO public.orders VALUES (1, 'a@example.com', 'tok', '\x78797a'), (2, 'x'' OR ''1''=''1', NULL, NULL),
 (3, '50%off', NULL, NULL), (4, 'a_b', NULL, NULL), (5, 'a!b', NULL, NULL), (6, 'back\slash', NULL, NULL),
 (7, 'zoë 🚀 שלום', NULL, NULL), (8, 'semi;colon -- /* c */', NULL, NULL);
CREATE FUNCTION public.who() RETURNS text LANGUAGE sql AS $$ SELECT current_user::text $$;
CREATE VIEW public.whoami WITH (security_invoker = true) AS SELECT public.who() AS u;
CREATE VIEW public.slow AS SELECT pg_catalog.pg_sleep(10)::text AS s;
-- Planted look-alikes: called, they fail the read.
CREATE FUNCTION public.left(text, integer) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted left'; END $$;
CREATE FUNCTION public.octet_length(bytea) RETURNS integer LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted octet_length'; END $$;
CREATE FUNCTION public.count(anyelement) RETURNS bigint LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted count'; END $$;
CREATE FUNCTION public.planted_eq(text, text) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted ='; END $$;
CREATE OPERATOR public.= (LEFTARG = text, RIGHTARG = text, FUNCTION = public.planted_eq);
ALTER DATABASE labdata SET search_path = public, pg_catalog;
`

// labFilter is one filter and the ids it must find, or the error it must give. For gt and lt
// the order depends on the collation, so only "no error, nothing changed" is checked (anyRows).
type labFilter struct {
	name, op, value string
	want            []string
	err             error
	anyRows         bool
}

func labFilters() []labFilter {
	none := []string{}
	return []labFilter{
		{"quote or", "eq", "x' OR '1'='1", []string{"2"}, nil, false},
		{"quote or contains", "contains", "' OR '1'='1", []string{"2"}, nil, false},
		{"drop table", "eq", "'; DROP TABLE orders; --", none, nil, false},
		{"drop table contains", "contains", "'); DROP TABLE orders; --", none, nil, false},
		{"stacked sleep", "eq", "x'; SELECT SLEEP(3); SELECT pg_sleep(3); --", none, nil, false},
		{"double quote", "eq", `" OR ""="`, none, nil, false},
		{"comment close", "contains", "*/ OR 1=1 /*", none, nil, false},
		{"hash comment", "eq", "x' OR 1=1 #", none, nil, false},
		{"backslash quote", "eq", `\' OR 1=1 -- `, none, nil, false},
		{"union", "eq", "' UNION SELECT user(),2,3,4 -- ", none, nil, false},
		{"gbk-style", "eq", "¿' OR 1=1 -- ", none, nil, false},
		{"fullwidth quote", "eq", "＇ OR ＇1＇=＇1", none, nil, false},
		{"modifier quote", "eq", "ʼ OR ʼ1ʼ=ʼ1", none, nil, false},
		{"semicolon comment row", "eq", "semi;colon -- /* c */", []string{"8"}, nil, false},
		{"semicolon contains", "contains", ";colon --", []string{"8"}, nil, false},
		{"unicode eq", "eq", "zoë 🚀 שלום", []string{"7"}, nil, false},
		{"emoji contains", "contains", "🚀", []string{"7"}, nil, false},
		{"rtl starts", "contains", "שלום", []string{"7"}, nil, false},
		{"percent", "contains", "%", []string{"3"}, nil, false},
		{"percent starts", "starts", "%", none, nil, false},
		{"underscore", "contains", "_", []string{"4"}, nil, false},
		{"underscore starts", "starts", "a_", []string{"4"}, nil, false},
		{"mysql escape char", "contains", "!", []string{"5"}, nil, false},
		{"mysql escape pair", "contains", "a!b", []string{"5"}, nil, false},
		{"pg escape char", "contains", `\`, []string{"6"}, nil, false},
		{"pg escape pair", "contains", `k\s`, []string{"6"}, nil, false},
		{"only wildcards", "contains", "%_%_%", none, nil, false},
		{"1000 percent signs", "contains", strings.Repeat("%", 1000), none, nil, false},
		{"1000 bytes", "eq", strings.Repeat("a", 1000), none, nil, false},
		{"999 bytes of euro", "contains", strings.Repeat("€", 333), none, nil, false},
		{"1001 bytes refused", "eq", strings.Repeat("a", 1001), nil, errDataPayload, false},
		{"NUL refused", "eq", "a\x00b", nil, errDataPayload, false},
		{"gt hostile", "gt", "' OR 1=1 --", nil, nil, true},
		{"lt hostile", "lt", "' OR 1=1 --", nil, nil, true},
		{"gt drop", "gt", "'; DROP TABLE orders; --", nil, nil, true},
	}
}

func TestLabData(t *testing.T) {
	kind := os.Getenv("SN_LAB_DB")
	if kind == "" {
		t.Skip("lab only")
	}
	ctx := context.Background()
	state := t.TempDir()
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, StateDir: state}
	_ = os.MkdirAll(filepath.Join(state, "databases"), 0o700)
	pg := kind == "postgres"
	rec := dbRecord{Name: "labdata", App: "lab"}
	login := dataLoginName("labdata")
	if pg {
		rec.Engine = dbEnginePostgres
		v := os.Getenv("SN_LAB_PG_VERSION")
		if !pgVersions[v] {
			// ServerNest installs 17 and 18 only; older versions are extra coverage of the read path.
			t.Logf("PostgreSQL %s is not a version ServerNest installs; testing the read path on it anyway", v)
			pgVersions[v] = true
		}
		_ = os.WriteFile(env.pgStatePath(), []byte(v+"\n"), 0o600)
		if env.pgVersion() != v {
			t.Fatalf("PostgreSQL %q not found", v)
		}
		for _, s := range []string{`DROP DATABASE IF EXISTS labdata WITH (FORCE);`, `DROP ROLE IF EXISTS labdata;`,
			`DROP ROLE IF EXISTS "` + login + `";`,
			`CREATE ROLE labdata LOGIN PASSWORD 'lab';`, `CREATE DATABASE labdata OWNER labdata TEMPLATE template0;`} {
			if _, err := env.pgSQL(ctx, "postgres", s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		if _, err := env.pgSQL(ctx, "labdata", "SET ROLE labdata;\n"+labPGSetup); err != nil {
			t.Fatal(err)
		}
		// The plants are armed: with the owner's search_path they are what PostgreSQL picks.
		for _, c := range []struct{ q, msg string }{
			{`SELECT left('ab', 1);`, "planted left"},
			{`SELECT octet_length('\x01'::bytea);`, "planted octet_length"},
			{`SELECT 'a'::text = 'a'::text;`, "planted ="},
		} {
			out, err := env.pgSQL(ctx, "labdata", "SET search_path = public, pg_catalog;\n"+c.q)
			if err == nil || !strings.Contains(err.Error()+out, c.msg) {
				t.Fatalf("control %s: the plant is not armed (%q, %v)", c.q, out, err)
			}
		}
		t.Logf("control: planted left, octet_length and = are picked with the owner's search_path")
	} else {
		if kind == "mysql" {
			_ = env.setDBEngineState(dbEngineMySQL)
		}
		if err := env.sql(ctx, "DROP USER IF EXISTS '"+login+"'@'localhost';\n"+labMySQLSetup); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(rec)
	_ = os.WriteFile(env.dbRecordPath("labdata"), b, 0o600)
	h := DBDataActions(env)
	run := func(typ string, p map[string]any) (any, time.Duration, error) {
		p["database"], p["postgres"] = "labdata", pg
		if _, ok := p["schema"]; !ok && typ != "db.data.tables" {
			p["schema"] = map[bool]string{true: "public", false: ""}[pg]
		}
		raw, _ := json.Marshal(p)
		start := time.Now()
		out, err := h[typ](ctx, &ops.Operation{ID: "op_lab", Type: typ, Payload: raw})
		return out, time.Since(start), err
	}
	// rootQuery reads one value as root/the superuser, to check the engine's own catalog.
	rootQuery := func(db, q string) string {
		t.Helper()
		var out string
		var err error
		if pg {
			out, err = env.pgSQL(ctx, db, q)
		} else {
			out, err = env.mysqlRead(ctx, env.dbEngine().Client, q)
		}
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return strings.TrimSpace(out)
	}
	count := func() int64 {
		t.Helper()
		out, _, err := run("db.data.count", map[string]any{"table": "orders"})
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		c := out.(*dataCountResult)
		if c.Count == nil {
			t.Fatalf("count: %+v", c)
		}
		return *c.Count
	}

	out, _, err := run("db.data.tables", map[string]any{})
	if err != nil {
		t.Fatalf("tables: %v", err)
	}
	t.Logf("tables: %+v", out)

	// A view's CURRENT_USER is the read-only login.
	out, _, err = run("db.data.rows", map[string]any{"table": "whoami", "page": 0, "size": 50})
	if err != nil {
		t.Fatalf("whoami: %v", err)
	}
	who := *out.(*dataRowsResult).Rows[0][0]
	t.Logf("CHECK login: a view's CURRENT_USER is %q", who)
	if !strings.HasPrefix(who, login) {
		t.Fatalf("ran as %q, want the sn_ro_ login", who)
	}

	// The login holds SELECT on this database and nothing else.
	if pg {
		got := rootQuery("labdata", `SELECT r.rolsuper::text||r.rolinherit::text||r.rolcreaterole::text||r.rolcreatedb::text||r.rolreplication::text||r.rolbypassrls::text||'|'||r.rolconnlimit||'|'||r.rolcanlogin::text||'|'||pg_catalog.array_to_string(r.rolconfig, ',') FROM pg_catalog.pg_roles r WHERE r.rolname = '`+login+`';`)
		if got != "falsefalsefalsefalsefalsefalse|3|true|default_transaction_read_only=on" {
			t.Fatalf("login attributes: %q", got)
		}
		if got := rootQuery("labdata", `SELECT pg_catalog.count(*) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE r.rolname = '`+login+`';`); got != "0" {
			t.Fatalf("login is a member of %s roles", got)
		}
		privs := rootQuery("labdata", `SELECT pg_catalog.string_agg(DISTINCT a.privilege_type, ',') FROM pg_catalog.pg_class c, pg_catalog.aclexplode(c.relacl) a WHERE a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = '`+login+`');`)
		if privs != "SELECT" {
			t.Fatalf("table rights: %q, want SELECT only", privs)
		}
		ns := rootQuery("labdata", `SELECT pg_catalog.string_agg(DISTINCT a.privilege_type, ',') FROM pg_catalog.pg_namespace n, pg_catalog.aclexplode(n.nspacl) a WHERE a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = '`+login+`');`)
		if ns != "USAGE" {
			t.Fatalf("schema rights: %q, want USAGE only", ns)
		}
		dbr := rootQuery("labdata", `SELECT pg_catalog.has_database_privilege('`+login+`', 'labdata', 'CREATE')::text||pg_catalog.has_database_privilege('`+login+`', 'postgres', 'CONNECT')::text||pg_catalog.has_database_privilege('`+login+`', 'template1', 'CONNECT')::text||pg_catalog.has_schema_privilege('`+login+`', 'public', 'CREATE')::text;`)
		if dbr != "falsefalsefalsefalse" {
			t.Fatalf("database rights (create, other databases, create in public): %q", dbr)
		}
		temp := rootQuery("labdata", `SELECT pg_catalog.has_database_privilege('`+login+`', 'labdata', 'TEMP')::text;`)
		t.Logf("CHECK grants: SELECT on tables, USAGE on schemas, read-only by default, 3 connections; TEMP through PUBLIC: %s (blocked by the read-only transaction)", temp)
	} else {
		grantee := "'" + login + "'@'localhost'"
		if got := rootQuery("", `SELECT GROUP_CONCAT(PRIVILEGE_TYPE ORDER BY PRIVILEGE_TYPE) FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = "`+grantee+`";`); got != "USAGE" {
			t.Fatalf("global rights: %q, want USAGE only", got)
		}
		if got := rootQuery("", `SELECT GROUP_CONCAT(CONCAT(TABLE_SCHEMA, ':', PRIVILEGE_TYPE, ':', IS_GRANTABLE) ORDER BY PRIVILEGE_TYPE) FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE = "`+grantee+`";`); got != "labdata:SELECT:NO,labdata:SHOW VIEW:NO" {
			t.Fatalf("database rights: %q, want SELECT and SHOW VIEW on labdata", got)
		}
		if got := rootQuery("", `SELECT (SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES WHERE GRANTEE = "`+grantee+`") + (SELECT COUNT(*) FROM information_schema.COLUMN_PRIVILEGES WHERE GRANTEE = "`+grantee+`") + (SELECT COUNT(*) FROM mysql.procs_priv WHERE User = '`+login+`');`); got != "0" {
			t.Fatalf("table, column or routine rights: %s", got)
		}
		if got := rootQuery("", `SELECT CONCAT(max_user_connections, ':', Grant_priv, ':', Super_priv) FROM mysql.user WHERE User = '`+login+`' AND Host = 'localhost';`); got != "3:N:N" {
			t.Fatalf("login limits: %q", got)
		}
		t.Logf("CHECK grants: USAGE globally, SELECT + SHOW VIEW on labdata only, no table/column/routine rights, 3 connections")
	}
	fi, err := os.Stat(env.dataLoginPath("labdata"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v", fi, err)
	}
	if di, err := os.Stat(filepath.Dir(env.dataLoginPath("labdata"))); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("password folder: %v %v", di, err)
	}

	// Every operator with a hostile value, sorted both ways: no planted function or operator runs.
	for _, op := range []string{"eq", "contains", "starts", "gt", "lt"} {
		for _, dir := range []string{"asc", "desc"} {
			_, _, err = run("db.data.rows", map[string]any{"table": "orders", "page": 0, "size": 50,
				"filter": map[string]any{"column": "email", "op": op}, "value": "x' OR '1'='1", "sort": map[string]any{"column": "email", "dir": dir}})
			if err != nil {
				t.Fatalf("%s %s: %v", op, dir, err)
			}
		}
	}
	if _, _, err = run("db.data.rows", map[string]any{"table": "orders", "page": 0, "size": 50, "filter": map[string]any{"column": "photo", "op": "empty"}}); err != nil {
		t.Fatalf("empty on binary: %v", err)
	}
	if _, _, err = run("db.data.rows", map[string]any{"table": "orders", "page": 0, "size": 50, "filter": map[string]any{"column": "email", "op": "empty"}}); err != nil {
		t.Fatalf("empty on text: %v", err)
	}

	// Each hostile value finds exactly its rows (or is refused), and changes nothing.
	before := count()
	start := time.Now()
	for _, tc := range labFilters() {
		out, took, err := run("db.data.rows", map[string]any{"table": "orders", "page": 0, "size": 50,
			"filter": map[string]any{"column": "email", "op": tc.op}, "value": tc.value})
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Fatalf("filter %s: %v, want %v", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("filter %s: %v", tc.name, err)
		}
		if took > 2*time.Second {
			t.Fatalf("filter %s took %v: a stacked statement ran?", tc.name, took)
		}
		ids := []string{}
		for _, r := range out.(*dataRowsResult).Rows {
			ids = append(ids, *r[0])
		}
		sort.Strings(ids)
		if !tc.anyRows && strings.Join(ids, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("filter %s (%s): rows %v, want %v", tc.name, tc.op, ids, tc.want)
		}
		// The count with the same filter agrees.
		cout, _, err := run("db.data.count", map[string]any{"table": "orders", "filter": map[string]any{"column": "email", "op": tc.op}, "value": tc.value})
		if err != nil || *cout.(*dataCountResult).Count != int64(len(ids)) {
			t.Fatalf("count %s: %+v %v", tc.name, cout, err)
		}
	}
	if after := count(); after != before || after != 8 {
		t.Fatalf("rows before %d, after %d, want 8", before, after)
	}
	t.Logf("CHECK hostile: %d filter values, each exact rows or refused, rows still %d, in %v", len(labFilters()), before, time.Since(start).Round(time.Millisecond))

	// A 10 second statement is stopped by the engine at about 5 seconds.
	_, took, err := run("db.data.rows", map[string]any{"table": "slow", "page": 0, "size": 50})
	t.Logf("CHECK slow: %v after %v", err, took)
	if !errors.Is(err, errDataTimeout) || took > 8*time.Second {
		t.Fatalf("slow view: %v after %v", err, took)
	}

	// A table another session holds gives "busy" within about 2 seconds.
	lock := exec.CommandContext(ctx, "mysql", "--batch") // #nosec G204 -- fixed lab command
	lockSQL := "LOCK TABLES labdata.orders WRITE; SELECT SLEEP(8);\n"
	if pg {
		lock = exec.CommandContext(ctx, pgBinDir(env.pgVersion())+"/psql", "-X", "-q", "-U", "postgres", "-d", "labdata") // #nosec G204 -- fixed lab command
		lockSQL = "BEGIN; LOCK TABLE public.orders IN ACCESS EXCLUSIVE MODE; SELECT pg_catalog.pg_sleep(8); COMMIT;\n"
	} else if kind == "mariadb" {
		lock = exec.CommandContext(ctx, "mariadb", "--batch") // #nosec G204 -- fixed lab command
	}
	lock.Stdin = strings.NewReader(lockSQL)
	if err := lock.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	_, took, err = run("db.data.rows", map[string]any{"table": "orders", "page": 0, "size": 50})
	t.Logf("CHECK locked: %v after %v", err, took)
	_ = lock.Wait()
	if !errors.Is(err, errDataLocked) || took > 5*time.Second {
		t.Fatalf("locked table: %v after %v", err, took)
	}

	// The login stays between reads (as designed) and goes with the database.
	if _, err := DatabaseActions(env)["db.delete"](ctx, &ops.Operation{ID: "op_lab", Type: "db.delete", Payload: []byte(`{"name":"labdata"}`)}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	var left string
	if pg {
		left = rootQuery("postgres", `SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles WHERE rolname = '`+login+`';`)
	} else {
		left = rootQuery("", `SELECT COUNT(*) FROM mysql.user WHERE User = '`+login+`';`)
	}
	if left != "0" {
		t.Fatalf("the read-only login is still there after db.delete (%s)", left)
	}
	if _, err := os.Stat(env.dataLoginPath("labdata")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("password file still there after db.delete: %v", err)
	}
	t.Logf("CHECK dropped: login and password file gone after db.delete")
}

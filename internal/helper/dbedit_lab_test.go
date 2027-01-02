// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labdb

package helper

// Lab-only proof for "edit one row" (servernest.io#265 part 2, step B) against a real MySQL 8,
// MariaDB 10.11/11 or PostgreSQL 17 and 18 (the versions ServerNest installs). Like TestLabData it makes a database, tables and
// planted objects, so it only builds with -tags labdb and only runs with SN_LAB_DB set. Use a
// throwaway container on a lab host, never a customer server. Run as root:
//
//	go test -c -tags labdb -o dbtry ./internal/helper
//	SN_LAB_DB=mariadb ./dbtry -test.run TestLabEdit -test.v
//	SN_LAB_DB=mysql ./dbtry -test.run TestLabEdit -test.v
//	SN_LAB_DB=postgres SN_LAB_PG_VERSION=17 ./dbtry -test.run TestLabEdit -test.v
//
// It proves: one row changes and only the asked columns; a stale old value, a missing row and
// a value that doesn't fit change nothing; a table without a key is refused; a unique NOT NULL
// key works; hostile table and column names and values are data; a row another session holds
// gives "busy" within about 2 seconds; the change runs as the sn_wr_ login (a PostgreSQL
// trigger checks current_user) and planted functions and operators are never called; the
// write login is gone after every change.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

const labEditMySQLSetup = "DROP DATABASE IF EXISTS labedit;\n" +
	"CREATE DATABASE labedit CHARACTER SET utf8mb4;\n" +
	"CREATE TABLE labedit.items (id INT PRIMARY KEY, status VARCHAR(40) NOT NULL, note TEXT NULL, price DECIMAL(10,2), made DATETIME, ratio DOUBLE, data JSON, slug VARCHAR(40) AS (UPPER(status)) VIRTUAL);\n" +
	"INSERT INTO labedit.items (id, status, note, price, made, ratio, data) VALUES (1, 'paid', NULL, 19.90, '2026-11-20 10:04:11', 0.1, '{}'), (2, 'open', 'two', 5.00, NULL, NULL, NULL);\n" +
	"CREATE TABLE labedit.nokey (a INT, b VARCHAR(10));\n" +
	"INSERT INTO labedit.nokey VALUES (1, 'x'), (1, 'x');\n" +
	"CREATE TABLE labedit.ukey (code VARCHAR(10) NOT NULL, v VARCHAR(10), UNIQUE KEY u_code (code));\n" +
	"INSERT INTO labedit.ukey VALUES ('a', 'one'), ('b', 'two');\n" +
	"CREATE TABLE labedit.`we``ird; --` (id INT PRIMARY KEY, `co``l'\"; DROP TABLE labedit.items; --` VARCHAR(40));\n" +
	"INSERT INTO labedit.`we``ird; --` VALUES (1, 'old');\n"

const labEditPGSetup = `CREATE TABLE public.items (id int PRIMARY KEY, status varchar(40) NOT NULL, note text, price numeric(10,2), made timestamp, ratio float8, data jsonb, slug text GENERATED ALWAYS AS (pg_catalog.upper(status)) STORED);
INSERT INTO public.items (id, status, note, price, made, ratio, data) VALUES (1, 'paid', NULL, 19.90, '2026-11-20 10:04:11', 0.1, '{}'), (2, 'open', 'two', 5.00, NULL, NULL, NULL);
CREATE TABLE public.nokey (a int, b text);
INSERT INTO public.nokey VALUES (1, 'x'), (1, 'x');
CREATE TABLE public.ukey (code text NOT NULL, v text, CONSTRAINT u_code UNIQUE (code));
INSERT INTO public.ukey VALUES ('a', 'one'), ('b', 'two');
CREATE TABLE public."we""ird; --" (id int PRIMARY KEY, "co""l'; DROP TABLE public.items; --" text);
INSERT INTO public."we""ird; --" VALUES (1, 'old');
-- The change must run as the per-change write login: the trigger refuses anyone else.
CREATE FUNCTION public.only_sn_wr() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  IF pg_catalog.left(current_user::text, 6) <> 'sn_wr_' THEN RAISE EXCEPTION 'changed as %', current_user; END IF; RETURN NEW; END $$;
CREATE TRIGGER only_sn_wr BEFORE UPDATE ON public.items FOR EACH ROW EXECUTE FUNCTION public.only_sn_wr();
-- Planted look-alikes: called, they fail the change.
CREATE FUNCTION public.left(text, integer) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted left'; END $$;
CREATE FUNCTION public.planted_eq(text, text) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted ='; END $$;
CREATE OPERATOR public.= (LEFTARG = text, RIGHTARG = text, FUNCTION = public.planted_eq);
CREATE FUNCTION public.planted_int_eq(int, int) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted int ='; END $$;
CREATE OPERATOR public.= (LEFTARG = int, RIGHTARG = int, FUNCTION = public.planted_int_eq);
ALTER DATABASE labedit SET search_path = public, pg_catalog;
`

func TestLabEdit(t *testing.T) {
	kind := os.Getenv("SN_LAB_DB")
	if kind == "" {
		t.Skip("lab only")
	}
	ctx := context.Background()
	state := t.TempDir()
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, StateDir: state}
	_ = os.MkdirAll(filepath.Join(state, "databases"), 0o700)
	pg := kind == "postgres"
	rec := dbRecord{Name: "labedit", App: "lab"}
	if pg {
		rec.Engine = dbEnginePostgres
		v := os.Getenv("SN_LAB_PG_VERSION")
		_ = os.WriteFile(env.pgStatePath(), []byte(v+"\n"), 0o600)
		if env.pgVersion() != v {
			t.Fatalf("PostgreSQL %q not found", v)
		}
		for _, s := range []string{`DROP DATABASE IF EXISTS labedit WITH (FORCE);`, `DROP ROLE IF EXISTS labedit;`,
			`DROP ROLE IF EXISTS "` + dataLoginName("labedit") + `";`,
			`CREATE ROLE labedit LOGIN PASSWORD 'lab';`, `CREATE DATABASE labedit OWNER labedit TEMPLATE template0;`} {
			if _, err := env.pgSQL(ctx, "postgres", s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		if _, err := env.pgSQL(ctx, "labedit", "SET ROLE labedit;\n"+labEditPGSetup); err != nil {
			t.Fatal(err)
		}
	} else {
		if kind == "mysql" {
			_ = env.setDBEngineState(dbEngineMySQL)
		}
		if err := env.sql(ctx, "DROP USER IF EXISTS '"+dataLoginName("labedit")+"'@'localhost';\n"+labEditMySQLSetup); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(rec)
	_ = os.WriteFile(env.dbRecordPath("labedit"), b, 0o600)
	h := DBDataActions(env)
	schema := map[bool]string{true: "public", false: ""}[pg]
	run := func(typ string, p map[string]any) (any, time.Duration, error) {
		p["database"], p["postgres"], p["schema"] = "labedit", pg, schema
		raw, _ := json.Marshal(p)
		start := time.Now()
		out, err := h[typ](ctx, &ops.Operation{ID: "op_lab", Type: typ, Payload: raw})
		return out, time.Since(start), err
	}
	rows := func(table string) *dataRowsResult {
		t.Helper()
		out, _, err := run("db.data.rows", map[string]any{"table": table, "page": 0, "size": 50})
		if err != nil {
			t.Fatalf("rows %s: %v", table, err)
		}
		return out.(*dataRowsResult)
	}
	cell := func(r *dataRowsResult, id, col string) *string {
		t.Helper()
		ci, ki := -1, -1
		for i, c := range r.Columns {
			if c.Name == col {
				ci = i
			}
			if len(r.Edit.Key) > 0 && c.Name == r.Edit.Key[0] {
				ki = i
			}
		}
		for _, row := range r.Rows {
			if row[ki] != nil && *row[ki] == id {
				return row[ci]
			}
		}
		t.Fatalf("no row %s", id)
		return nil
	}
	writeLogins := func() string {
		t.Helper()
		var out string
		var err error
		if pg {
			out, err = env.pgSQL(ctx, "postgres", `SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles WHERE rolname LIKE 'sn\_wr\_%';`)
		} else {
			out, err = env.mysqlRead(ctx, env.dbEngine().Client, `SELECT COUNT(*) FROM mysql.user WHERE user LIKE 'sn\_wr\_%';`)
		}
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	update := func(table string, key, set, expect map[string]any) (time.Duration, error) {
		cols := []string{}
		for c := range set {
			cols = append(cols, c)
		}
		kc := []string{}
		for c := range key {
			kc = append(kc, c)
		}
		_, took, err := run("db.data.update", map[string]any{"table": table, "columns": cols, "key_columns": kc, "key": key, "set": set, "expect": expect})
		if n := writeLogins(); n != "0" {
			t.Fatalf("%s write logins left after a change", n)
		}
		return took, err
	}

	// What can be edited. MariaDB's JSON is LONGTEXT with a json_valid CHECK, so there it is text
	// (the server still refuses invalid JSON); MySQL's and PostgreSQL's json types are read only.
	r := rows("items")
	t.Logf("items edit: %+v", r.Edit)
	editable := map[string]bool{}
	for _, c := range r.Columns {
		editable[c.Name] = c.Editable
	}
	t.Logf("editable: %v", editable)
	if r.Edit.Reason != "" || strings.Join(r.Edit.Key, ",") != "id" || !editable["status"] || !editable["note"] || !editable["price"] || !editable["made"] ||
		editable["id"] || editable["ratio"] || (editable["data"] && kind != "mariadb") || editable["slug"] {
		t.Fatalf("items: %+v %v", r.Edit, editable)
	}
	made := cell(r, "1", "made")

	// The main path: two columns of row 1, with a hostile value; row 2 untouched.
	hostile := "x' OR '1'='1; --"
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"status": "refunded", "note": hostile},
		map[string]any{"status": "paid", "note": nil}); err != nil {
		t.Fatalf("edit: %v", err)
	}
	r = rows("items")
	if s := cell(r, "1", "status"); s == nil || *s != "refunded" {
		t.Fatalf("status %v", s)
	}
	if s := cell(r, "1", "note"); s == nil || *s != hostile {
		t.Fatalf("note %v", s)
	}
	if s := cell(r, "2", "status"); *s != "open" {
		t.Fatalf("row 2 changed: %v", *s)
	}
	t.Logf("edit: ok, row 2 untouched")

	// Old values must match what was shown: a date and a decimal round-trip as text.
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"made": "2026-11-21 08:00:00", "price": "20.00"},
		map[string]any{"made": *made, "price": *cell(r, "1", "price")}); err != nil {
		t.Fatalf("edit date and decimal: %v", err)
	}
	// Back to NULL.
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"note": nil}, map[string]any{"note": hostile}); err != nil {
		t.Fatalf("edit to NULL: %v", err)
	}

	// A stale old value: nothing changes.
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"status": "lost"}, map[string]any{"status": "paid"}); !errors.Is(err, errEditChanged) {
		t.Fatalf("stale: %v", err)
	}
	if s := cell(rows("items"), "1", "status"); *s != "refunded" {
		t.Fatalf("stale change written: %s", *s)
	}
	t.Logf("stale old value: refused, nothing written")
	// Case only (MySQL compares without case; the helper compares bytes).
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"status": "x"}, map[string]any{"status": "REFUNDED"}); !errors.Is(err, errEditChanged) {
		t.Fatalf("case-only old value: %v", err)
	}
	if _, err := update("items", map[string]any{"id": "99"}, map[string]any{"status": "x"}, map[string]any{"status": "paid"}); !errors.Is(err, errEditGone) {
		t.Fatalf("gone: %v", err)
	}
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"price": "abc"}, map[string]any{"price": "20.00"}); !errors.Is(err, errEditValue) {
		t.Fatalf("bad value: %v", err)
	}
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"ratio": "1"}, map[string]any{"ratio": "0.1"}); !errors.Is(err, errEditColumn) {
		t.Fatalf("float: %v", err)
	}
	if _, err := update("items", map[string]any{"id": "1"}, map[string]any{"slug": "x"}, map[string]any{"slug": "REFUNDED"}); !errors.Is(err, errEditColumn) {
		t.Fatalf("generated: %v", err)
	}
	t.Logf("gone, bad value, float, generated: refused")

	// No key: read only.
	if nk := rows("nokey"); nk.Edit.Reason != "no_key" {
		t.Fatalf("nokey: %+v", nk.Edit)
	}
	if _, err := update("nokey", map[string]any{"a": "1"}, map[string]any{"b": "y"}, map[string]any{"b": "x"}); !errors.Is(err, errEditNoKey) {
		t.Fatalf("nokey: %v", err)
	}
	// A unique NOT NULL key does.
	if uk := rows("ukey"); strings.Join(uk.Edit.Key, ",") != "code" {
		t.Fatalf("ukey: %+v", uk.Edit)
	}
	if _, err := update("ukey", map[string]any{"code": "b"}, map[string]any{"v": "TWO"}, map[string]any{"v": "two"}); err != nil {
		t.Fatalf("ukey: %v", err)
	}
	// Hostile names are names.
	weird := map[bool]string{true: `we"ird; --`, false: "we`ird; --"}[pg]
	col := map[bool]string{true: `co"l'; DROP TABLE public.items; --`, false: "co`l'\"; DROP TABLE labedit.items; --"}[pg]
	if _, err := update(weird, map[string]any{"id": "1"}, map[string]any{col: "new"}, map[string]any{col: "old"}); err != nil {
		t.Fatalf("hostile names: %v", err)
	}
	if len(rows("items").Rows) != 2 {
		t.Fatal("items gone")
	}
	t.Logf("no key refused; unique key and hostile names: ok")

	// A row another session holds: "busy" within about 2 seconds, nothing written.
	lock := exec.CommandContext(ctx, "mysql", "--batch") // #nosec G204 -- fixed lab command
	lockSQL := "BEGIN; SELECT id FROM labedit.items WHERE id = 1 FOR UPDATE; SELECT SLEEP(8); COMMIT;\n"
	if pg {
		lock = exec.CommandContext(ctx, pgBinDir(env.pgVersion())+"/psql", "-X", "-q", "-U", "postgres", "-d", "labedit") // #nosec G204 -- fixed lab command
		lockSQL = "BEGIN; SELECT id FROM public.items WHERE id OPERATOR(pg_catalog.=) 1 FOR UPDATE; SELECT pg_catalog.pg_sleep(8); COMMIT;\n"
	} else if kind == "mariadb" {
		lock = exec.CommandContext(ctx, "mariadb", "--batch") // #nosec G204 -- fixed lab command
	}
	lock.Stdin = strings.NewReader(lockSQL)
	if err := lock.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	took, err := update("items", map[string]any{"id": "1"}, map[string]any{"status": "x"}, map[string]any{"status": "refunded"})
	t.Logf("locked row: %v after %v", err, took)
	_ = lock.Wait()
	if !errors.Is(err, errEditLocked) || took > 6*time.Second {
		t.Fatalf("locked row: %v after %v", err, took)
	}
	if s := cell(rows("items"), "1", "status"); *s != "refunded" {
		t.Fatalf("locked change written: %s", *s)
	}

	// Clean up: the logins go with the database.
	if _, err := DatabaseActions(env)["db.delete"](ctx, &ops.Operation{ID: "op_lab", Type: "db.delete", Payload: []byte(`{"name":"labedit"}`)}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if n := writeLogins(); n != "0" {
		t.Fatalf("write logins left: %s", n)
	}
}

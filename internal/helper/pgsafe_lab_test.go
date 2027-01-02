// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labpg

package helper

// Lab-only proof for servernest.io#276 against a real PostgreSQL. The database owner
// plants look-alike functions in public; the helper's superuser queries must not run them.
// It creates roles and databases, so it only builds with -tags labpg and only runs with
// SN_LAB_PG=1. Use a throwaway container, never a customer server. Run it as the postgres
// OS user (peer login as -U postgres), with the cluster on the default socket:
//
//	go test -c -tags labpg -o pgtry ./internal/helper
//	SN_LAB_PG=1 SN_LAB_PG_VERSION=17 runuser -u postgres -- ./pgtry -test.run TestLabPGSearchPath -test.v

import (
	"context"
	"os"
	"strings"
	"testing"
)

const labPGPlant = `
CREATE TABLE public.pwned (who name, via text);
-- Exact type matches beat the pg_catalog versions (regclass, text, "any") for an oid or name argument.
CREATE FUNCTION public.pg_table_size(oid) RETURNS bigint LANGUAGE plpgsql AS
  $$ BEGIN INSERT INTO public.pwned VALUES (current_user, 'pg_table_size'); RETURN 0; END $$;
CREATE FUNCTION public.pg_total_relation_size(oid) RETURNS bigint LANGUAGE plpgsql AS
  $$ BEGIN INSERT INTO public.pwned VALUES (current_user, 'pg_total_relation_size'); RETURN 0; END $$;
CREATE FUNCTION public.quote_ident(name) RETURNS text LANGUAGE plpgsql AS
  $$ BEGIN INSERT INTO public.pwned VALUES (current_user, 'quote_ident'); RETURN 'x'; END $$;
CREATE FUNCTION public.format(text, name) RETURNS text LANGUAGE plpgsql AS
  $$ BEGIN INSERT INTO public.pwned VALUES (current_user, 'format'); RETURN 'SELECT 1'; END $$;
-- A type called "vector" makes pgVectorQuery look at this table.
CREATE TYPE public.vector AS (x int);
CREATE TABLE public.items (id int, v public.vector);
-- The owner may also change the database's default search_path.
ALTER DATABASE labshop SET search_path = public, pg_catalog;
`

func TestLabPGSearchPath(t *testing.T) {
	if os.Getenv("SN_LAB_PG") != "1" {
		t.Skip("lab only")
	}
	v := os.Getenv("SN_LAB_PG_VERSION")
	state := t.TempDir()
	env := &AppEnv{Run: SystemExec, RunInput: SystemExecInput, StateDir: state}
	if err := os.WriteFile(env.pgStatePath(), []byte(v+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if env.pgVersion() != v {
		t.Fatalf("PostgreSQL %q not found in %s", v, pgBinDir(v))
	}
	ctx := context.Background()
	must := func(db, stmt string) string {
		t.Helper()
		out, err := env.pgSQL(ctx, db, stmt)
		if err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
		return strings.TrimSpace(out)
	}
	// The app's own login owns its database, as ServerNest sets it up.
	for _, s := range []string{`DROP DATABASE IF EXISTS labshop WITH (FORCE);`, `DROP ROLE IF EXISTS labshop_ro;`, `DROP ROLE IF EXISTS labshop;`,
		`CREATE ROLE labshop LOGIN PASSWORD 'lab';`, `CREATE ROLE labshop_ro LOGIN PASSWORD 'lab';`,
		`CREATE DATABASE labshop OWNER labshop TEMPLATE template0;`} {
		must("postgres", s)
	}
	// Plant as the owner (SET ROLE drops the superuser rights for the plant itself).
	must("labshop", "SET ROLE labshop;\n"+labPGPlant)

	// Control: an unpinned superuser session with the old, unqualified queries runs the plant.
	name := pgBinDir(v) + "/psql"
	unpinned := []string{"-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "labshop"}
	ctrlQuery := "SELECT pg_table_size(c.oid), pg_total_relation_size(c.oid), quote_ident(c.relname), format('%I', c.relname) FROM pg_class c WHERE c.relname = 'items';\n"
	if out, err := SystemExecInput(ctx, ctrlQuery, name, unpinned...); err != nil {
		t.Fatalf("control query: %v %s", err, out)
	}
	ctrl := must("labshop", "SELECT pg_catalog.string_agg(who || ':' || via, ',' ORDER BY via) FROM public.pwned;")
	t.Logf("control, unpinned and unqualified: pwned = %q", ctrl)
	if ctrl != "postgres:format,postgres:pg_table_size,postgres:pg_total_relation_size,postgres:quote_ident" {
		t.Fatalf("the plant did not work, so this test proves nothing: %q", ctrl)
	}
	must("labshop", "TRUNCATE public.pwned;")

	// The helper's sessions: pinned, despite ALTER DATABASE ... SET search_path.
	if sp := must("labshop", "SHOW search_path;"); strings.ReplaceAll(sp, " ", "") != "pg_catalog,pg_temp" {
		t.Fatalf("helper session search_path = %q", sp)
	}
	// Even an unqualified call in a helper session reaches pg_catalog.
	must("labshop", ctrlQuery)
	if _, err := env.pgHasTables(ctx, "labshop"); err != nil {
		t.Fatal(err)
	}
	vec := env.pgVectors(ctx)
	t.Logf("pgVectors: %+v", vec)
	if err := env.pgRegrantUsers(ctx, dbRecord{Name: "labshop", Users: map[string]string{"labshop_ro": "readonly"}}); err != nil {
		t.Fatal(err)
	}
	if err := env.pgTx(ctx, "labshop", pgRevokeSQL("labshop", "labshop_ro")); err != nil {
		t.Fatal(err)
	}
	t.Logf("pgStatus: %v, pgDBBytes: %d, pgSizes: %v", env.pgStatus(ctx), env.pgDBBytes(ctx, "labshop"), env.pgSizes(ctx))
	if _, err := env.slowQueriesPostgres(ctx, "labshop"); err != nil {
		t.Fatal(err)
	}
	got := must("labshop", "SELECT pg_catalog.count(*) FROM public.pwned;")
	t.Logf("after the helper's queries: pwned rows = %s", got)
	if got != "0" {
		t.Fatalf("a planted function ran as the superuser: %s", must("labshop", "SELECT pg_catalog.string_agg(who || ':' || via, ',') FROM public.pwned;"))
	}
	for _, s := range []string{`DROP DATABASE labshop WITH (FORCE);`, `DROP ROLE labshop_ro;`, `DROP ROLE labshop;`} {
		must("postgres", s)
	}
}

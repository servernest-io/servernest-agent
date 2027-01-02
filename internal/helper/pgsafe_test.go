// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// Superuser sessions in a customer database must not run functions or operators
// the database owner planted in public (servernest.io#276, the CVE-2018-1058 pattern).

const pgTestPin = "options='-c search_path=pg_catalog,pg_temp'"

// pgTestDB is the database a superuser psql call connects to. It fails the test
// unless the call is the pinned "-U postgres -d <conninfo>" form.
func pgTestDB(t *testing.T, args []string) string {
	t.Helper()
	for i, a := range args {
		if a == "-d" && i+1 < len(args) {
			ci := args[i+1]
			if !strings.HasSuffix(ci, " "+pgTestPin) {
				t.Fatalf("superuser psql without the pinned search_path: %q", args)
			}
			db, ok := strings.CutPrefix(strings.TrimSuffix(ci, " "+pgTestPin), "dbname='")
			if !ok || !strings.HasSuffix(db, "'") {
				t.Fatalf("odd connection string: %q", ci)
			}
			return strings.TrimSuffix(db, "'")
		}
	}
	t.Fatalf("psql without -d: %q", args)
	return ""
}

func TestPGSuperuserCmdPinsSearchPath(t *testing.T) {
	for _, db := range []string{"postgres", "shop_db", "a"} {
		name, args := pgSuperuserCmd("18", db)
		if name != "/usr/lib/postgresql/18/bin/psql" {
			t.Fatalf("psql: %s", name)
		}
		got := strings.Join(args, " ")
		want := "-X -q -A -t -v ON_ERROR_STOP=1 -U postgres -d dbname='" + db + "' " + pgTestPin
		if got != want {
			t.Fatalf("pgSuperuserCmd(%q)\n got %s\nwant %s", db, got, want)
		}
		if pgTestDB(t, args) != db {
			t.Fatalf("database of %q", args)
		}
	}
	// libpq quoting: a quote or backslash can never end the value early.
	if got := pgConnQuote(`a'b\c`); got != `'a\'b\\c'` {
		t.Fatalf("pgConnQuote: %s", got)
	}
	if !strings.Contains(pgSuperuserConnInfo("x' options='-c search_path=public"), `dbname='x\' options=\'-c search_path=public' options=`) {
		t.Fatal("a database name could add its own options")
	}
}

// pgUnqualifiedCall finds a function call that does not name its schema. Keywords that
// look like calls are SQL syntax, not functions found through the search_path.
var (
	pgCallRe     = regexp.MustCompile(`(?i)(^|[^.\w"])([a-z_][a-z0-9_]*)\s*\(`)
	pgRelationRe = regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+([a-z_][a-z0-9_]*)(?:\s|;|\)|$)`)
	pgSyntax     = map[string]bool{"in": true, "exists": true, "coalesce": true, "greatest": true, "least": true, "nullif": true, "with": true, "values": true,
		// OPERATOR(pg_catalog.=) is the schema-qualified way to name an operator, not a call.
		"operator": true}
)

func pgUnqualified(stmt string) []string {
	var bad []string
	for _, m := range pgCallRe.FindAllStringSubmatch(stmt, -1) {
		if !pgSyntax[strings.ToLower(m[2])] {
			bad = append(bad, m[2]+"(")
		}
	}
	for _, m := range pgRelationRe.FindAllStringSubmatch(stmt, -1) {
		bad = append(bad, "FROM "+m[1])
	}
	return bad
}

func TestPGUnqualifiedFinder(t *testing.T) {
	for _, s := range []string{"SELECT pg_table_size(c.oid) FROM pg_catalog.pg_class c", "SELECT 1 FROM pg_class", "SELECT count(*) FROM pg_catalog.pg_class", "EXECUTE format('x')", "SELECT 1 FROM x JOIN pg_namespace n ON true"} {
		if len(pgUnqualified(s)) == 0 {
			t.Errorf("not caught: %s", s)
		}
	}
	if b := pgUnqualified("SELECT pg_catalog.count(*) FROM pg_catalog.pg_class c WHERE c.relkind IN ('r') AND EXISTS (SELECT 1)"); len(b) != 0 {
		t.Errorf("false alarm: %v", b)
	}
}

// Every query the helper sends as the superuser names pg_catalog (or the extension's schema).
func TestPGSuperuserQueriesQualified(t *testing.T) {
	queries := map[string]string{
		"pgStatusQuery":               pgStatusQuery,
		"pgHasTablesQuery":            pgHasTablesQuery,
		"pgSizesQuery":                pgSizesQuery,
		"pgSizeQuery (db transfer)":   pgSizeQuery,
		"pgVectorQuery":               pgVectorQuery,
		"pgStatStatementsSchemaQuery": pgStatStatementsSchemaQuery,
		"pgSlowQuery":                 pgSlowQuery("public", "shop_db"),
		"pgGrantSQL full":             pgGrantSQL("shop_db", "shop_db", "shop_ro", "full"),
		"pgGrantSQL readonly":         pgGrantSQL("shop_db", "shop_db", "shop_ro", "readonly"),
		"pgRevokeSQL":                 pgRevokeSQL("shop_db", "shop_ro"),
	}
	for name, q := range queries {
		if bad := pgUnqualified(q); len(bad) > 0 {
			t.Errorf("%s calls %v without pg_catalog:\n%s", name, bad, q)
		}
	}
}

// Drive the helper's PostgreSQL reads and grants and check every superuser psql call:
// pinned search_path, and every statement qualified.
func TestPGSuperuserCallsArePinned(t *testing.T) {
	_, env, _ := pgSys(t)
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18"}); err != nil {
		t.Fatal(err)
	}
	type call struct{ db, stmt string }
	var calls []call
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		if !strings.HasSuffix(name, "/psql") {
			return "", nil
		}
		db := pgTestDB(t, args)
		calls = append(calls, call{db, stdin})
		switch {
		case strings.Contains(stdin, "pg_extension x"):
			return "public\n", nil
		case strings.HasPrefix(stdin, "SELECT datname FROM"):
			return "shop_db\n", nil
		}
		return "0\n", nil
	}
	ctx := context.Background()
	env.pgStatus(ctx)
	env.pgDBBytes(ctx, "shop_db")
	if _, err := env.pgHasTables(ctx, "shop_db"); err != nil {
		t.Fatal(err)
	}
	env.pgSizes(ctx)
	env.pgVectors(ctx)
	if _, err := env.slowQueriesPostgres(ctx, "shop_db"); err != nil {
		t.Fatal(err)
	}
	if err := env.pgRegrantUsers(ctx, dbRecord{Name: "shop_db", Users: map[string]string{"shop_ro": "readonly"}}); err != nil {
		t.Fatal(err)
	}
	if err := env.pgTx(ctx, "shop_db", pgRevokeSQL("shop_db", "shop_ro")); err != nil {
		t.Fatal(err)
	}
	inCustomerDB := 0
	for _, c := range calls {
		if c.db != "postgres" {
			inCustomerDB++
		}
		if bad := pgUnqualified(c.stmt); len(bad) > 0 {
			t.Errorf("in %s: %v unqualified:\n%s", c.db, bad, c.stmt)
		}
	}
	// pgHasTables, pgVectors, the grants and the revoke all run inside shop_db.
	if len(calls) < 10 || inCustomerDB < 4 {
		t.Fatalf("too few calls checked (%d, %d in shop_db): %v", len(calls), inCustomerDB, calls)
	}
}

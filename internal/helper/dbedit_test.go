// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/sqlread"
)

// ---- a fake write session ----

type fakeWrite struct {
	targets   []sqlread.Target
	queries   []string
	args      [][]*string
	lockRows  [][]*string // what SELECT ... FOR UPDATE returns
	lockErr   error
	affected  int64
	execErr   error
	opened    int
	committed bool
	closed    int
}

type fakeWriteSession struct{ f *fakeWrite }

func (s fakeWriteSession) Query(_ context.Context, q string, args ...*string) ([][]*string, error) {
	s.f.queries = append(s.f.queries, q)
	s.f.args = append(s.f.args, args)
	if s.f.lockErr != nil {
		return nil, s.f.lockErr
	}
	return s.f.lockRows, nil
}

func (s fakeWriteSession) Exec(_ context.Context, q string, args ...*string) (int64, error) {
	s.f.queries = append(s.f.queries, q)
	s.f.args = append(s.f.args, args)
	return s.f.affected, s.f.execErr
}

func (s fakeWriteSession) Commit(context.Context) error { s.f.committed = true; return nil }
func (s fakeWriteSession) Close()                       { s.f.closed++ }

// editEnv is dataEnv plus a fake write session. The table "orders" has id (int, primary
// key), status (varchar), note (text, nullable), total (float), photo (blob), meta (json) and
// slug (generated).
func editEnv(t *testing.T, postgres bool) (*AppEnv, *fakeData, *fakeWrite) {
	t.Helper()
	env, fd := dataEnv(t)
	fw := &fakeWrite{affected: 1, lockRows: [][]*string{row("<nil>", "paid")}} // note, status (sorted)
	env.DataOpenWrite = func(_ context.Context, tg sqlread.Target) (sqlread.WriteSession, error) {
		fw.targets = append(fw.targets, tg)
		fw.opened++
		return fakeWriteSession{fw}, nil
	}
	if postgres {
		fd.editCols = [][]*string{
			row("orders", "r", "id", "1", "t", "N", "int4", "f"),
			row("orders", "r", "status", "2", "t", "S", "varchar", "f"),
			row("orders", "r", "note", "3", "f", "S", "text", "f"),
			row("orders", "r", "total", "4", "f", "N", "float8", "f"),
			row("orders", "r", "photo", "5", "f", "U", "bytea", "f"),
			row("orders", "r", "meta", "6", "f", "U", "jsonb", "f"),
			row("orders", "r", "slug", "7", "f", "S", "text", "t"),
		}
		fd.keys = [][]*string{row("orders_pkey", "t", "1", "1", "t")}
	} else {
		fd.editCols = [][]*string{
			row("orders", "BASE TABLE", "id", "1", "1", "", "int", "auto_increment"),
			row("orders", "BASE TABLE", "status", "2", "1", "", "varchar", ""),
			row("orders", "BASE TABLE", "note", "3", "0", "", "text", ""),
			row("orders", "BASE TABLE", "total", "4", "0", "", "double", ""),
			row("orders", "BASE TABLE", "photo", "5", "0", "", "blob", ""),
			row("orders", "BASE TABLE", "meta", "6", "0", "", "json", ""),
			row("orders", "BASE TABLE", "slug", "7", "0", "", "varchar", "VIRTUAL GENERATED"),
		}
		fd.keys = [][]*string{row("orders", "PRIMARY", "id", "1")}
	}
	return env, fd, fw
}

func updateOp(postgres bool, p map[string]any) *ops.Operation {
	base := map[string]any{"database": "shop", "postgres": false, "schema": "", "table": "orders",
		"columns": []string{"status", "note"},
		"key":     map[string]any{"id": "41"},
		"set":     map[string]any{"status": "refunded", "note": "asked by phone"},
		"expect":  map[string]any{"status": "paid", "note": nil},
	}
	if postgres {
		base["database"], base["postgres"], base["schema"] = "shoppg", true, "public"
	}
	for k, v := range p {
		if v == nil {
			delete(base, k)
			continue
		}
		base[k] = v
	}
	// The stored key column names follow the claim's key unless a test sets them.
	if _, set := p["key_columns"]; !set {
		kc := []string{}
		if km, ok := base["key"].(map[string]any); ok {
			for k := range km {
				kc = append(kc, k)
			}
		}
		slices.Sort(kc)
		base["key_columns"] = kc
	}
	return dataOp("db.data.update", base)
}

func runUpdate(env *AppEnv, op *ops.Operation) (any, error) {
	return DBDataActions(env)["db.data.update"](context.Background(), op)
}

// ---- the main path ----

// TestEditOneRow: the change runs as the write login, locks the row by its key, compares, then
// updates by key and old values, commits, and drops the login. Values are only parameters.
func TestEditOneRow(t *testing.T) {
	for _, pg := range []bool{false, true} {
		env, fd, fw := editEnv(t, pg)
		out, err := runUpdate(env, updateOp(pg, nil))
		if err != nil {
			t.Fatalf("pg=%v: %v", pg, err)
		}
		if r, ok := out.(*dataUpdateResult); !ok || r.Changed != 1 {
			t.Fatalf("pg=%v: result %#v", pg, out)
		}
		if !fw.committed || fw.closed != 1 || fw.opened != 1 {
			t.Fatalf("pg=%v: committed=%v closed=%d opened=%d", pg, fw.committed, fw.closed, fw.opened)
		}
		// The write login, never the read-only login, root or postgres.
		if len(fw.targets) != 1 || !strings.HasPrefix(fw.targets[0].User, "sn_wr_") || fw.targets[0].User != dataWriteLoginName(fw.targets[0].Database) {
			t.Fatalf("pg=%v: write target %+v", pg, fw.targets)
		}
		if fw.targets[0].Password == "" {
			t.Fatal("no password")
		}
		// The catalog was read with the read-only login.
		for _, tg := range fd.targets {
			if !strings.HasPrefix(tg.User, "sn_ro_") {
				t.Fatalf("catalog read as %q", tg.User)
			}
		}
		// Lock first, then update.
		if len(fw.queries) != 2 || !strings.HasSuffix(fw.queries[0], " LIMIT 2 FOR UPDATE") || !strings.HasPrefix(fw.queries[1], "UPDATE ") {
			t.Fatalf("pg=%v: statements %q", pg, fw.queries)
		}
		for i, q := range fw.queries {
			for _, v := range []string{"41", "refunded", "asked by phone", "paid"} {
				if strings.Contains(q, v) {
					t.Fatalf("pg=%v: value %q in SQL %q", pg, v, q)
				}
			}
			_ = i
		}
		// Update: set status, note; where key and old values (note was NULL).
		upd := fw.queries[1]
		if !strings.Contains(upd, "IS NULL") || !strings.Contains(upd, "WHERE t.") {
			t.Fatalf("pg=%v: update %q", pg, upd)
		}
		got := []string{}
		for _, a := range fw.args[1] {
			got = append(got, dataStr(a))
		}
		// Sorted set columns: note, status; then key; then the non-null old value.
		if want := []string{"asked by phone", "refunded", "41", "paid"}; !slices.Equal(got, want) {
			t.Fatalf("pg=%v: update args %q, want %q", pg, got, want)
		}
		// The login was made with only the grants, and dropped after.
		root := strings.Join(fd.rootSQL, "\n")
		login := dataWriteLoginName(fw.targets[0].Database)
		if !strings.Contains(root, login) {
			t.Fatalf("pg=%v: login not made: %s", pg, root)
		}
		last := fd.rootSQL[len(fd.rootSQL)-1]
		if pg && !strings.Contains(last, `DROP OWNED BY "`+login+`"; DROP ROLE "`+login+`"`) {
			t.Fatalf("pg: login not dropped last: %s", last)
		}
		if !pg && !strings.Contains(last, "DROP USER IF EXISTS '"+login+"'@'localhost'") {
			t.Fatalf("mysql: login not dropped last: %s", last)
		}
		// The password reaches the server on stdin only, never as an argument.
		for _, r := range fd.rootSQL {
			argv, _, _ := strings.Cut(r, "\n")
			if strings.Contains(argv, fw.targets[0].Password) {
				t.Fatalf("password in argv: %s", argv)
			}
		}
	}
}

// TestEditPostgresQualified: every statement of a PostgreSQL change names pg_catalog's
// operators and functions, and the grants run hex-decoded through pg_catalog.
func TestEditPostgresQualified(t *testing.T) {
	env, fd, fw := editEnv(t, true)
	if _, err := runUpdate(env, updateOp(true, nil)); err != nil {
		t.Fatal(err)
	}
	bare := regexp.MustCompile(`(^|[^._a-z])(left|decode|convert_from|octet_length|format)\(`)
	for _, q := range append(append([]string{}, fw.queries...), fd.rootSQL...) {
		if bare.MatchString(q) {
			t.Fatalf("unqualified function in %q", q)
		}
		// Assignments in SET are not operators; every comparison after WHERE is pg_catalog's.
		if _, where, ok := strings.Cut(q, " WHERE "); ok && regexp.MustCompile(` = \$`).MatchString(where) {
			t.Fatalf("bare = operator in %q", q)
		}
	}
	if !strings.Contains(fw.queries[1], `UPDATE "public"."orders" AS t SET "note" = $1, "status" = $2 WHERE t."id" OPERATOR(pg_catalog.=) $3`) {
		t.Fatalf("update %q", fw.queries[1])
	}
}

// ---- refusals: each guard, with nothing written ----

func TestEditRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pg    bool
		setup func(fd *fakeData)
		op    map[string]any
		want  error
	}{
		{"no key", false, func(fd *fakeData) { fd.keys = [][]*string{} }, nil, errEditNoKey},
		{"no key pg", true, func(fd *fakeData) { fd.keys = [][]*string{} }, nil, errEditNoKey},
		{"nullable unique only", false, func(fd *fakeData) { fd.keys = [][]*string{row("orders", "u_note", "note", "1")} }, nil, errEditNoKey},
		{"float key", false, func(fd *fakeData) { fd.keys = [][]*string{row("orders", "PRIMARY", "total", "1")} }, nil, errEditNoKey},
		{"prefix index", false, func(fd *fakeData) { fd.keys = [][]*string{row("orders", "PRIMARY", "status", "0")} }, nil, errEditNoKey},
		{"partial index pg", true, func(fd *fakeData) { fd.keys = [][]*string{row("orders_pkey", "f", "1", "1", "f")} }, nil, errEditNoKey},
		{"view", false, func(fd *fakeData) {
			for _, r := range fd.editCols {
				r[1] = sp("VIEW")
			}
		}, nil, errEditView},
		{"view pg", true, func(fd *fakeData) {
			for _, r := range fd.editCols {
				r[1] = sp("v")
			}
		}, nil, errEditView},
		{"partial key", false, func(fd *fakeData) {
			fd.keys = [][]*string{row("orders", "PRIMARY", "id", "1"), row("orders", "PRIMARY", "status", "1")}
		}, map[string]any{"columns": []string{"note"}, "set": map[string]any{"note": "x"}, "expect": map[string]any{"note": nil}}, errEditNotOne},
		{"extra key column", false, nil, map[string]any{"key": map[string]any{"id": "41", "total": "1"}}, errEditNotOne},
		{"other key column", false, nil, map[string]any{"key": map[string]any{"total": "1"}}, errEditNotOne},
		{"key in set", false, nil, map[string]any{"columns": []string{"id"}, "set": map[string]any{"id": "42"}, "expect": map[string]any{"id": "41"}}, errEditColumn},
		{"binary", false, nil, map[string]any{"columns": []string{"photo"}, "set": map[string]any{"photo": "x"}, "expect": map[string]any{"photo": nil}}, errEditColumn},
		{"bytea pg", true, nil, map[string]any{"columns": []string{"photo"}, "set": map[string]any{"photo": "x"}, "expect": map[string]any{"photo": nil}}, errEditColumn},
		{"json", false, nil, map[string]any{"columns": []string{"meta"}, "set": map[string]any{"meta": "{}"}, "expect": map[string]any{"meta": nil}}, errEditColumn},
		{"jsonb pg", true, nil, map[string]any{"columns": []string{"meta"}, "set": map[string]any{"meta": "{}"}, "expect": map[string]any{"meta": nil}}, errEditColumn},
		{"float", false, nil, map[string]any{"columns": []string{"total"}, "set": map[string]any{"total": "1"}, "expect": map[string]any{"total": nil}}, errEditColumn},
		{"float pg", true, nil, map[string]any{"columns": []string{"total"}, "set": map[string]any{"total": "1"}, "expect": map[string]any{"total": nil}}, errEditColumn},
		{"generated", false, nil, map[string]any{"columns": []string{"slug"}, "set": map[string]any{"slug": "x"}, "expect": map[string]any{"slug": nil}}, errEditColumn},
		{"generated pg", true, nil, map[string]any{"columns": []string{"slug"}, "set": map[string]any{"slug": "x"}, "expect": map[string]any{"slug": nil}}, errEditColumn},
		{"unknown column", false, nil, map[string]any{"columns": []string{"nope"}, "set": map[string]any{"nope": "x"}, "expect": map[string]any{"nope": nil}}, errDataChanged},
		{"look-alike column", false, nil, map[string]any{"columns": []string{"Status"}, "set": map[string]any{"Status": "x"}, "expect": map[string]any{"Status": "paid"}}, errDataChanged},
		{"trailing space", false, nil, map[string]any{"columns": []string{"status "}, "set": map[string]any{"status ": "x"}, "expect": map[string]any{"status ": "paid"}}, errDataChanged},
		{"look-alike table", false, nil, map[string]any{"table": "Orders"}, errDataChanged},
		{"not null to null", false, nil, map[string]any{"columns": []string{"status"}, "set": map[string]any{"status": nil}, "expect": map[string]any{"status": "paid"}}, errEditValue},
		{"system schema", true, nil, map[string]any{"schema": "pg_catalog"}, errDataPayload},
		{"other engine", false, nil, map[string]any{"database": "shoppg"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fd, fw := editEnv(t, tc.pg)
			if tc.setup != nil {
				tc.setup(fd)
			}
			_, err := runUpdate(env, updateOp(tc.pg, tc.op))
			if err == nil {
				t.Fatal("not refused")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			if fw.opened != 0 || len(fw.queries) != 0 || fw.committed {
				t.Fatalf("something reached the write session: opened=%d %q", fw.opened, fw.queries)
			}
			for _, r := range fd.rootSQL {
				if strings.Contains(r, "sn_wr_") && strings.Contains(r, "CREATE") {
					t.Fatalf("write login made for a refused change: %s", r)
				}
			}
		})
	}
}

// TestEditRowChecks: the row must still hold what the person saw, be there, be one row, and
// the update must hit exactly one row. Otherwise nothing is committed and the login is dropped.
func TestEditRowChecks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(fw *fakeWrite)
		want  error
		execs int
	}{
		{"changed value", func(fw *fakeWrite) { fw.lockRows = [][]*string{row("<nil>", "shipped")} }, errEditChanged, 0},
		{"changed case", func(fw *fakeWrite) { fw.lockRows = [][]*string{row("<nil>", "Paid")} }, errEditChanged, 0},
		{"changed trailing space", func(fw *fakeWrite) { fw.lockRows = [][]*string{row("<nil>", "paid ")} }, errEditChanged, 0},
		{"null became value", func(fw *fakeWrite) { fw.lockRows = [][]*string{row("", "paid")} }, errEditChanged, 0},
		{"gone", func(fw *fakeWrite) { fw.lockRows = [][]*string{} }, errEditGone, 0},
		{"two rows", func(fw *fakeWrite) { fw.lockRows = [][]*string{row("<nil>", "paid"), row("<nil>", "paid")} }, errEditNotOne, 0},
		{"update hit none", func(fw *fakeWrite) { fw.affected = 0 }, errEditChanged, 1},
		{"update hit two", func(fw *fakeWrite) { fw.affected = 2 }, errEditNotOne, 1},
		{"locked", func(fw *fakeWrite) { fw.lockErr = sqlread.ErrLocked }, errEditLocked, 0},
		{"timeout", func(fw *fakeWrite) { fw.lockErr = sqlread.ErrTimeout }, errEditTimeout, 0},
		{"bad value", func(fw *fakeWrite) { fw.execErr = sqlread.ErrValue }, errEditValue, 1},
		{"denied", func(fw *fakeWrite) { fw.execErr = sqlread.ErrDenied }, errEditLogin, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fd, fw := editEnv(t, false)
			tc.setup(fw)
			_, err := runUpdate(env, updateOp(false, nil))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			if fw.committed {
				t.Fatal("committed")
			}
			if fw.closed != 1 {
				t.Fatalf("closed %d times", fw.closed)
			}
			if got := len(fw.queries) - 1; got != tc.execs {
				t.Fatalf("%d updates ran, want %d", got, tc.execs)
			}
			last := fd.rootSQL[len(fd.rootSQL)-1]
			if !strings.Contains(last, "DROP USER IF EXISTS 'sn_wr_") {
				t.Fatalf("login not dropped: %s", last)
			}
		})
	}
}

// TestEditLoginFailureDrops: when the write login can't be made, nothing opens and the
// half-made login is dropped anyway.
func TestEditLoginFailureDrops(t *testing.T) {
	env, fd, fw := editEnv(t, false)
	inner := env.RunInput
	env.RunInput = func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		out, _ := inner(ctx, stdin, name, args...)
		if strings.Contains(stdin, "CREATE USER 'sn_wr_") {
			return out, errors.New("ERROR 1396")
		}
		return out, nil
	}
	if _, err := runUpdate(env, updateOp(false, nil)); !errors.Is(err, errEditLogin) {
		t.Fatalf("err %v", err)
	}
	if fw.opened != 0 {
		t.Fatal("opened a session")
	}
	if last := fd.rootSQL[len(fd.rootSQL)-1]; !strings.Contains(last, "DROP USER IF EXISTS 'sn_wr_") {
		t.Fatalf("not dropped: %s", last)
	}
}

// TestEditGrants: the write login gets SELECT on the one table and UPDATE on the changed
// columns only. The names travel hex-encoded: a hostile name never appears in the client's text.
func TestEditGrants(t *testing.T) {
	hostile := "x`; DROP DATABASE shop; -- \"'"
	for _, pg := range []bool{false, true} {
		env, fd, _ := editEnv(t, pg)
		fd.editCols = append(fd.editCols, row("orders", map[bool]string{true: "r", false: "BASE TABLE"}[pg], hostile, "8", "0", "S", map[bool]string{true: "text", false: "varchar"}[pg], map[bool]string{true: "f", false: ""}[pg]))
		op := updateOp(pg, map[string]any{"columns": []string{hostile}, "set": map[string]any{hostile: "v"}, "expect": map[string]any{hostile: nil}})
		fwRows := [][]*string{row("<nil>")}
		_ = fwRows
		env.DataOpenWrite = func(_ context.Context, tg sqlread.Target) (sqlread.WriteSession, error) {
			return fakeWriteSession{&fakeWrite{affected: 1, lockRows: [][]*string{row("<nil>")}}}, nil
		}
		if _, err := runUpdate(env, op); err != nil {
			t.Fatalf("pg=%v: %v", pg, err)
		}
		root := strings.Join(fd.rootSQL, "\n")
		if strings.Contains(root, "DROP DATABASE") {
			t.Fatalf("pg=%v: a name reached the client as text: %s", pg, root)
		}
		hexes := regexp.MustCompile(`(?:UNHEX|decode)\('([0-9a-f]+)'`).FindAllStringSubmatch(root, -1)
		grants := []string{}
		for _, h := range hexes {
			b, err := hex.DecodeString(h[1])
			if err != nil {
				t.Fatal(err)
			}
			grants = append(grants, string(b))
		}
		login := dataWriteLoginName(map[bool]string{true: "shoppg", false: "shop"}[pg])
		var want []string
		if pg {
			want = []string{
				`GRANT USAGE ON SCHEMA "public" TO "` + login + `"`,
				`GRANT SELECT ON TABLE "public"."orders" TO "` + login + `"`,
				`GRANT UPDATE ("x` + "`" + `; DROP DATABASE shop; -- ""'") ON TABLE "public"."orders" TO "` + login + `"`,
			}
		} else {
			want = []string{
				"GRANT SELECT ON `shop`.`orders` TO '" + login + "'@'localhost'",
				"GRANT UPDATE (`x``; DROP DATABASE shop; -- \"'`) ON `shop`.`orders` TO '" + login + "'@'localhost'",
			}
		}
		if !slices.Equal(grants, want) {
			t.Fatalf("pg=%v: grants\n%q\nwant\n%q", pg, grants, want)
		}
		if !pg && !strings.Contains(root, "WITH MAX_USER_CONNECTIONS 1") {
			t.Fatal("mysql: connection limit missing")
		}
		if pg && !strings.Contains(root, "NOINHERIT CONNECTION LIMIT 1 PASSWORD 'SCRAM-SHA-256$") {
			t.Fatalf("pg: role attributes: %s", root)
		}
	}
}

// ---- the payload ----

func TestEditPayloadRules(t *testing.T) {
	long := strings.Repeat("a", 2001)
	cut := strings.Repeat("a", 501)
	for _, tc := range []struct {
		name string
		op   map[string]any
	}{
		{"unknown field", map[string]any{"sql": "DROP TABLE x"}},
		{"no key", map[string]any{"key": map[string]any{}}},
		{"null key value", map[string]any{"key": map[string]any{"id": nil}}},
		{"cut key value", map[string]any{"key": map[string]any{"id": cut}}},
		{"no set", map[string]any{"columns": []string{}, "set": map[string]any{}, "expect": map[string]any{}}},
		{"columns differ from set", map[string]any{"columns": []string{"status", "other"}}},
		{"expect missing", map[string]any{"expect": map[string]any{"status": "paid"}}},
		{"key columns differ", map[string]any{"key_columns": []string{"other"}}},
		{"key columns repeated", map[string]any{"key": map[string]any{"id": "1", "x": "2"}, "key_columns": []string{"id", "id"}}},
		{"key columns missing", map[string]any{"key_columns": []string{}}},
		{"key in set", map[string]any{"columns": []string{"id"}, "set": map[string]any{"id": "42"}, "expect": map[string]any{"id": "41"}}},
		{"duplicate column", map[string]any{"columns": []string{"status", "status"}}},
		{"value too long", map[string]any{"set": map[string]any{"status": long, "note": "x"}}},
		{"old value cut", map[string]any{"expect": map[string]any{"status": cut, "note": nil}}},
		{"NUL", map[string]any{"set": map[string]any{"status": "a\x00b", "note": "x"}}},
		{"control in name", map[string]any{"columns": []string{"sta\ntus", "note"}, "set": map[string]any{"sta\ntus": "x", "note": "y"}, "expect": map[string]any{"sta\ntus": "x", "note": nil}}},
		{"value not a string", map[string]any{"set": map[string]any{"status": 5, "note": "x"}}},
		{"schema on mysql", map[string]any{"schema": "public"}},
		{"bad database", map[string]any{"database": "../etc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseUpdatePayload(updateOp(false, tc.op)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Too many columns, and too many bytes in all.
	cols, set, exp := []string{}, map[string]any{}, map[string]any{}
	for i := 0; i < 21; i++ {
		n := "c" + string(rune('a'+i))
		cols = append(cols, n)
		set[n], exp[n] = "x", nil
	}
	if _, err := parseUpdatePayload(updateOp(false, map[string]any{"columns": cols, "set": set, "expect": exp})); err == nil {
		t.Fatal("21 columns accepted")
	}
	cols, set, exp = cols[:20], map[string]any{}, map[string]any{}
	for _, n := range cols {
		set[n], exp[n] = strings.Repeat("é", 1000), strings.Repeat("é", 500) // 2000 + 1000 bytes each
	}
	if _, err := parseUpdatePayload(updateOp(false, map[string]any{"columns": cols, "set": set, "expect": exp})); err == nil {
		t.Fatal("over 32,000 bytes accepted")
	}
	if _, err := parseUpdatePayload(updateOp(false, nil)); err != nil {
		t.Fatalf("plain change refused: %v", err)
	}
}

func FuzzUpdatePayload(f *testing.F) {
	b, _ := json.Marshal(map[string]any{"database": "shop", "postgres": false, "schema": "", "table": "orders", "columns": []string{"a"},
		"key_columns": []string{"id"}, "key": map[string]any{"id": "1"}, "set": map[string]any{"a": "x"}, "expect": map[string]any{"a": nil}})
	f.Add(b)
	f.Add([]byte(`{"database":"shop","key":{"id":null},"set":{},"expect":{}}`))
	f.Add([]byte(`{"columns":["a","a"],"set":{"a":"\u0000"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := parseUpdatePayload(&ops.Operation{Type: "db.data.update", Payload: raw})
		if err != nil {
			return
		}
		if len(p.Key) == 0 || len(p.Set) == 0 || len(p.Set) > editMaxSet || len(p.Columns) != len(p.Set) || len(p.Expect) != len(p.Set) {
			t.Fatalf("accepted bad shape %+v", p)
		}
		for k, v := range p.Key {
			if v == nil || !dataName(k) {
				t.Fatalf("accepted key %q", k)
			}
			if _, clash := p.Set[k]; clash {
				t.Fatalf("key column %q in set", k)
			}
		}
		for _, c := range p.Columns {
			if _, ok := p.Set[c]; !ok {
				t.Fatalf("column %q not in set", c)
			}
			if v := p.Set[c]; v != nil && (strings.ContainsRune(*v, 0) || !utf8Valid(*v)) {
				t.Fatalf("accepted value %q", *v)
			}
		}
	})
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "") == s }

// ---- keys and types ----

func TestEditPickKey(t *testing.T) {
	info := &editInfo{table: true, cols: []editCol{
		{name: "id", notNull: true, kind: true, num: 1},
		{name: "email", notNull: true, kind: true, num: 2},
		{name: "code", notNull: false, kind: true, num: 3},
		{name: "ratio", notNull: true, kind: false, num: 4},
		{name: "tenant", notNull: true, kind: true, num: 5},
	}}
	for _, tc := range []struct {
		name string
		pg   [][]*string
		my   [][]*string
		want []string
	}{
		{"primary first", [][]*string{row("a_email", "f", "1", "2", "t"), row("pk", "t", "1", "1", "t")},
			[][]*string{row("t", "a_email", "email", "1"), row("t", "PRIMARY", "id", "1")}, []string{"id"}},
		{"unique not null", [][]*string{row("u_email", "f", "1", "2", "t")}, [][]*string{row("t", "u_email", "email", "1")}, []string{"email"}},
		{"composite", [][]*string{row("pk", "t", "2", "5 1", "t")}, [][]*string{row("t", "PRIMARY", "tenant", "1"), row("t", "PRIMARY", "id", "1")}, []string{"tenant", "id"}},
		{"include columns not key", [][]*string{row("pk", "t", "1", "1 2", "t")}, nil, []string{"id"}},
		{"nullable unique", [][]*string{row("u_code", "f", "1", "3", "t")}, [][]*string{row("t", "u_code", "code", "1")}, nil},
		{"float primary, unique fallback", [][]*string{row("pk", "t", "1", "4", "t"), row("u_email", "f", "1", "2", "t")},
			[][]*string{row("t", "PRIMARY", "ratio", "1"), row("t", "u_email", "email", "1")}, []string{"email"}},
		{"unusable index", [][]*string{row("u_email", "f", "1", "2", "f")}, [][]*string{row("t", "u_email", "<nil>", "1")}, nil},
		{"prefix index", nil, [][]*string{row("t", "u_email", "email", "0")}, nil},
		{"other table rows", nil, [][]*string{row("T", "PRIMARY", "id", "1")}, nil},
		{"system column", [][]*string{row("pk", "t", "1", "0", "t")}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.pg != nil {
				if got := pgPickKey(info, tc.pg); !slices.Equal(got, tc.want) {
					t.Fatalf("pg %q, want %q", got, tc.want)
				}
			}
			if tc.my != nil {
				if got := mysqlPickKey(info, tc.my, "t"); !slices.Equal(got, tc.want) {
					t.Fatalf("mysql %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func TestEditTypes(t *testing.T) {
	for _, tc := range []struct {
		cat, base string
		ok        bool
	}{
		{"S", "text", true}, {"S", "varchar", true}, {"N", "int4", true}, {"N", "numeric", true}, {"D", "timestamptz", true},
		{"B", "bool", true}, {"E", "mood", true}, {"U", "uuid", true}, {"I", "inet", true}, {"T", "interval", true},
		{"N", "float4", false}, {"N", "float8", false}, {"N", "money", false}, {"U", "json", false}, {"U", "jsonb", false},
		{"U", "bytea", false}, {"U", "xml", false}, {"A", "_int4", false}, {"C", "mytype", false}, {"G", "point", false},
		{"V", "bit", false}, {"R", "int4range", false},
	} {
		if got := pgEditType(tc.cat, tc.base); got != tc.ok {
			t.Errorf("pg %s/%s: %v", tc.cat, tc.base, got)
		}
	}
	for typ, ok := range map[string]bool{"varchar": true, "int": true, "decimal": true, "datetime": true, "enum": true,
		"float": false, "double": false, "real": false, "blob": false, "json": false, "bit": false, "geometry": false, "binary": false} {
		if mysqlEditTypes[typ] != ok {
			t.Errorf("mysql %s: %v", typ, !ok)
		}
	}
	for extra, gen := range map[string]bool{"VIRTUAL GENERATED": true, "STORED GENERATED": true, "PERSISTENT GENERATED": true,
		"DEFAULT_GENERATED": false, "DEFAULT_GENERATED on update CURRENT_TIMESTAMP": false, "auto_increment": false, "": false} {
		if mysqlComputed(extra) != gen {
			t.Errorf("extra %q: %v", extra, !gen)
		}
	}
}

// TestRowsCarryEditInfo: a page of rows says which key picks a row and which columns can be
// changed; the key column itself, binary and json columns can't.
func TestRowsCarryEditInfo(t *testing.T) {
	env, fd, _ := editEnv(t, false)
	fd.cols = [][]*string{
		row("orders", "id", "int(11)", "0", "1", "int"),
		row("orders", "status", "varchar(20)", "0", "0", "varchar"),
		row("orders", "photo", "blob", "1", "0", "blob"),
		row("orders", "meta", "json", "1", "0", "json"),
	}
	fd.rows = [][]*string{row("41", "paid", "3", "{}")}
	res, err := runRows(t, env, rowsOp(nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Edit == nil || !slices.Equal(res.Edit.Key, []string{"id"}) || res.Edit.Reason != "" {
		t.Fatalf("edit %+v", res.Edit)
	}
	got := map[string]bool{}
	for _, c := range res.Columns {
		got[c.Name] = c.Editable
	}
	if want := map[string]bool{"id": false, "status": true, "photo": false, "meta": false}; !mapsEqual(got, want) {
		t.Fatalf("editable %v, want %v", got, want)
	}
	// Without a key, nothing is editable and the reason says why.
	fd.keys = [][]*string{}
	res, err = runRows(t, env, rowsOp(nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Edit.Reason != "no_key" || len(res.Edit.Key) != 0 {
		t.Fatalf("edit %+v", res.Edit)
	}
	for _, c := range res.Columns {
		if c.Editable {
			t.Fatalf("%s editable without a key", c.Name)
		}
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), `"edit":{"key":[],"reason":"no_key"}`) {
		t.Fatalf("json %s", b)
	}
}

func mapsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// TestWriteLoginNameReserved: databases and users can't take the write logins' names.
func TestWriteLoginNameReserved(t *testing.T) {
	env, _, _ := editEnv(t, false)
	if !env.userNameTaken("sn_wr_abc") {
		t.Fatal("sn_wr_ name not reserved")
	}
	if n := dataWriteLoginName("shop"); !strings.HasPrefix(n, "sn_wr_") || len(n) > 32 || n == dataLoginName("shop") {
		t.Fatalf("login name %q", n)
	}
}

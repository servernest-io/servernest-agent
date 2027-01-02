// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

func slowOp(t *testing.T, p map[string]any) *ops.Operation {
	t.Helper()
	b, _ := json.Marshal(p)
	return &ops.Operation{ID: "op_sq", Type: "db.slowqueries.status", Payload: b}
}

// slowEnv is a fake with MariaDB installed and a scriptable RunInput.
func slowEnv(t *testing.T, run func(stmt string) (string, error)) *AppEnv {
	t.Helper()
	f, env := newFakeSys(t, true, false)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/mariadbd"), nil, 0o755)
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		return run(strings.TrimSpace(stdin))
	}
	return env
}

func TestSlowQueriesMySQL(t *testing.T) {
	env := slowEnv(t, func(s string) (string, error) {
		switch {
		case strings.HasPrefix(s, "SELECT @@performance_schema"):
			return "1\n", nil
		case strings.Contains(s, "setup_consumers"):
			return "YES\n", nil
		case strings.Contains(s, "events_statements_summary_by_digest"):
			if !strings.Contains(s, "SCHEMA_NAME = 'shop'") {
				t.Fatalf("query not scoped to the database: %s", s)
			}
			return "1204\t22140.500\t18.390\tSELECT * FROM `orders` WHERE `status` = ?\n" +
				"9331\t37002.000\t3.960\tUPDATE `sessions` SET `data` = ? WHERE `id` = ?\n", nil
		}
		return "", nil
	})
	out, err := SlowQueryActions(env)["db.slowqueries.status"](context.Background(), slowOp(t, map[string]any{"database": "shop"}))
	if err != nil {
		t.Fatal(err)
	}
	res := out.(*slowResult)
	if !res.Available || res.Source != "performance_schema" || res.Reason != "" {
		t.Fatalf("want available performance_schema, got %+v", res)
	}
	if len(res.Queries) != 2 {
		t.Fatalf("want 2 rows, got %d", len(res.Queries))
	}
	if res.Queries[0].Calls != 1204 || res.Queries[0].TotalMs != 22140.5 || res.Queries[0].MeanMs != 18.39 {
		t.Fatalf("row 0 parsed wrong: %+v", res.Queries[0])
	}
	if strings.ContainsAny(res.Queries[0].Query, "0123456789") {
		t.Fatalf("query text should carry no literal values: %q", res.Queries[0].Query)
	}
}

func TestSlowQueriesNotEnabled(t *testing.T) {
	env := slowEnv(t, func(s string) (string, error) {
		if strings.HasPrefix(s, "SELECT @@performance_schema") {
			return "0\n", nil // Performance Schema is off (MariaDB default)
		}
		t.Fatalf("no further query should run when the source is off: %s", s)
		return "", nil
	})
	out, err := SlowQueryActions(env)["db.slowqueries.status"](context.Background(), slowOp(t, map[string]any{"database": "shop"}))
	if err != nil {
		t.Fatal(err)
	}
	res := out.(*slowResult)
	if res.Available || res.Reason != "not_enabled" {
		t.Fatalf("want not_enabled, got %+v", res)
	}
}

func TestSlowQueriesRejectsBadName(t *testing.T) {
	env := slowEnv(t, func(s string) (string, error) {
		t.Fatalf("no query should run for a bad database name: %s", s)
		return "", nil
	})
	for _, bad := range []string{"", "mysql", "a", "drop table", "Shop", "x';--"} {
		if _, err := SlowQueryActions(env)["db.slowqueries.status"](context.Background(), slowOp(t, map[string]any{"database": bad})); err == nil {
			t.Fatalf("expected %q to be refused", bad)
		}
	}
}

func TestParseSlowRowsCapsAndSkips(t *testing.T) {
	var b strings.Builder
	for i := 0; i < slowTopN+5; i++ {
		b.WriteString("5\t10.000\t2.000\tSELECT ?\n")
	}
	b.WriteString("bad\trow\there\tkept-out\n") // non-numeric calls: skipped
	b.WriteString("-1\t1.0\t1.0\tSELECT ?\n")   // negative: skipped
	rows := parseSlowRows(b.String())
	if len(rows) != slowTopN {
		t.Fatalf("want cap of %d rows, got %d", slowTopN, len(rows))
	}
}

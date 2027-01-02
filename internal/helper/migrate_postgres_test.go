// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// migPG makes migSys's server have ServerNest's PostgreSQL v and a PostgreSQL database shop_db for the app.
func migPG(t *testing.T, env *AppEnv, v string) {
	t.Helper()
	_ = os.MkdirAll(env.StateDir, 0o700)
	_ = writeAtomic(env.pgStatePath(), v+"\n", 0o600)
	bin := filepath.Join(env.Root, pgBinDir(v), "postgres")
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	_ = os.WriteFile(bin, nil, 0o755)
	_ = os.MkdirAll(filepath.Join(env.StateDir, "databases"), 0o700)
	_ = os.WriteFile(env.dbRecordPath("shop_db"), []byte(`{"name":"shop_db","app":"shop","engine":"postgresql"}`), 0o600)
}

func TestMigratePGSource(t *testing.T) {
	f, env, h := migSys(t)
	migPG(t, env, "17")
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		if strings.Contains(stdin, "pg_database_size('shop_db')") {
			return "123456\n", nil
		}
		return "", nil
	}
	prep := func() map[string]any {
		out, err := h["migrate.source.prepare"](context.Background(), migOp("migrate.source.prepare", `{"id":"`+testMigID+`","app":"shop","files":false,"database":"shop_db"}`))
		if err != nil {
			t.Fatal(err)
		}
		return out.(map[string]any)
	}
	m := prep()
	if m["postgresql_version"] != "17" || m["database_bytes"] != int64(123456) {
		t.Fatalf("prepare: %v", m)
	}

	dump := goodPGDump
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasSuffix(name, "/pg_dump") {
			for i, a := range args {
				if a == "-f" {
					_ = os.WriteFile(args[i+1], []byte(dump), 0o600)
				}
			}
		}
		return run(ctx, name, args...)
	}
	// Stream runs for both ends of the pipe at once, so guard the list.
	var mu sync.Mutex
	var sent []string
	env.Stream = func(_ context.Context, in io.Reader, _ io.Writer, _ []string, name string, args ...string) (string, error) {
		mu.Lock()
		sent = append(sent, name+" "+strings.Join(args, " "))
		mu.Unlock()
		if in != nil {
			_, _ = io.Copy(io.Discard, in)
		}
		return "", nil
	}
	send := func() (any, error) {
		return h["migrate.source.send"](context.Background(), migOp("migrate.source.send",
			`{"id":"`+testMigID+`","app":"shop","database":"shop_db","host":"198.51.100.2","port":22,"user":"`+migrateUser(testMigID)+`","host_key":"`+testPubKey(t)+`"}`))
	}
	if _, err := send(); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.calls, "|")
	if !strings.Contains(calls, "/usr/lib/postgresql/17/bin/pg_dump -U postgres --no-owner --no-privileges") || strings.Contains(calls, "mariadb-dump") {
		t.Errorf("dump: %s", calls)
	}
	if !strings.Contains(strings.Join(sent, "|"), "tar -c -C "+filepath.Join(env.migrateSourceDir(testMigID), "dump")+" -f - database.sql") {
		t.Errorf("sent: %v", sent)
	}

	// A dump without the guard line is never sent.
	prep()
	dump = strings.Replace(goodPGDump, "\\restrict abc123\n", "", 1)
	sent = nil
	if _, err := send(); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("unsafe dump: %v", err)
	}
	for _, c := range sent {
		if strings.HasPrefix(c, "tar") {
			t.Fatalf("sent anyway: %v", sent)
		}
	}
}

func TestMigratePGDestOpenChecks(t *testing.T) {
	_, env, h := migSys(t)
	open := func(extra string) error {
		_, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, `,"database":"shop_db"`+extra)))
		if err == nil {
			_, _ = h["migrate.dest.close"](context.Background(), migOp("migrate.dest.close", `{"id":"`+testMigID+`"}`))
		}
		return err
	}
	// Strict values.
	for _, bad := range []string{`,"source_engine":"Oracle"`, `,"source_engine":"PostgreSQL"`, `,"source_engine":"PostgreSQL","source_version":"16"`,
		`,"source_engine":"MariaDB","source_version":"18"`} {
		if err := open(bad + `,"test":true`); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// No PostgreSQL yet: a test run is fine, the move installs it.
	if err := open(`,"source_engine":"PostgreSQL","source_version":"18","test":true`); err != nil {
		t.Fatal(err)
	}
	// An older PostgreSQL on the destination is refused, a newer one is fine.
	migPG(t, env, "17")
	if err := open(`,"source_engine":"PostgreSQL","source_version":"18"`); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("older destination: %v", err)
	}
	_ = os.Remove(env.pgStatePath())
	migPG(t, env, "18")
	if err := open(`,"source_engine":"PostgreSQL","source_version":"17"`); err != nil {
		t.Fatal(err)
	}
	// The destination's database must be PostgreSQL too.
	if err := open(`,"source_engine":"MariaDB"`); err == nil || !strings.Contains(err.Error(), "different database software") {
		t.Fatalf("MariaDB into PostgreSQL: %v", err)
	}
	// Keeping what is there: only into an empty database.
	env.RunInput = func(_ context.Context, stdin, _ string, _ ...string) (string, error) {
		if strings.Contains(stdin, "FROM pg_catalog.pg_class") {
			return "3\n", nil
		}
		return "", nil
	}
	if err := open(`,"source_engine":"PostgreSQL","source_version":"18","skip":true`); err == nil || !strings.Contains(err.Error(), "already has tables") {
		t.Fatalf("skip into a full database: %v", err)
	}
	if err := open(`,"source_engine":"PostgreSQL","source_version":"18"`); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
}

func TestMigratePGFinish(t *testing.T) {
	for _, c := range []struct {
		name, dump string
		skip, ok   bool
	}{
		{"overwrite", goodPGDump, false, true},
		{"skip", goodPGDump, true, true},
		{"command before guard", "\\! touch /tmp/x\n" + goodPGDump, false, false},
		{"quote hides guard", "SELECT '\n" + goodPGDump, false, false},
		{"no guard", strings.Replace(goodPGDump, "\\restrict abc123\n", "", 1), false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, env, h := migSys(t)
			migPG(t, env, "18")
			if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, `,"database":"shop_db","source_engine":"PostgreSQL","source_version":"18"`))); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.root, migrateStaging(testMigID), "database.sql"), []byte(c.dump), 0o644); err != nil {
				t.Fatal(err)
			}
			password := "s3cret-value-not-in-argv"
			run := env.Run
			env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "setpriv" && strings.Contains(strings.Join(args, " "), "cat") {
					return "DB_PASSWORD=" + password + "\n", nil
				}
				return run(ctx, name, args...)
			}
			var argv, stdin string
			var seenEnv []string
			env.RunStdin = func(_ context.Context, e []string, in io.Reader, name string, args ...string) (string, error) {
				b, _ := io.ReadAll(in)
				argv, stdin, seenEnv = name+" "+strings.Join(args, " "), string(b), e
				return "", nil
			}
			skip := "false"
			if c.skip {
				skip = "true"
			}
			_, err := h["migrate.dest.finish"](context.Background(), migOp("migrate.dest.finish", `{"id":"`+testMigID+`","app":"shop","database":"shop_db","skip":`+skip+`}`))
			if !c.ok {
				if err == nil || !strings.Contains(err.Error(), "does not look like") || argv != "" {
					t.Fatalf("unsafe dump: %v, psql: %q", err, argv)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"setpriv --reuid=", "--no-new-privs", "/usr/lib/postgresql/18/bin/psql -X", "--single-transaction", "-U shop_db -d shop_db -f -"} {
				if !strings.Contains(argv, want) {
					t.Errorf("psql lacks %q: %s", want, argv)
				}
			}
			if strings.Contains(argv, password) || !strings.Contains(strings.Join(seenEnv, " "), "PGPASSWORD="+password) {
				t.Error("password handling")
			}
			if strings.HasPrefix(stdin, pgClearOwn) == c.skip || !strings.Contains(stdin, "\\restrict abc123") {
				t.Errorf("stdin: %q", stdin)
			}
			if f.exists(migrateStaging(testMigID)) || f.users[migrateUser(testMigID)] {
				t.Error("left behind")
			}
		})
	}
}

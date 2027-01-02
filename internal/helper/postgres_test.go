// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

func TestPGRepoForEachSystem(t *testing.T) {
	cases := []struct {
		id, code, ver, v string
		ok, apt          bool
	}{
		{"debian", "bookworm", "12", "17", true, true},
		{"debian", "trixie", "13", "18", true, true},
		{"ubuntu", "noble", "24.04", "18", true, true},
		{"rocky", "", "10.1", "17", true, false},
		{"rhel", "", "10.0", "18", true, false},
		{"rhel", "", "9.6", "18", true, false},
		{"almalinux", "", "8.10", "17", true, false},
		{"centos", "", "9", "18", true, false},
		{"rocky", "", "7.9", "17", false, false},
		{"fedora", "", "43", "18", true, false},
		{"opensuse-leap", "", "16.0", "18", false, false},
		{"debian", "bookworm", "12", "16", false, false},
		{"debian", "bullseye", "11", "17", false, false},
	}
	for _, c := range cases {
		url, apt, ok := pgRepoFor(c.id, c.code, c.ver, c.v)
		if ok != c.ok || apt != c.apt {
			t.Errorf("%v: ok=%v apt=%v", c, ok, apt)
		}
		if ok && !strings.HasPrefix(url, "https://") {
			t.Errorf("%v: not https: %s", c, url)
		}
	}
}

// The verifier must be one PostgreSQL accepts: recompute it from the password.
func TestScramVerifier(t *testing.T) {
	v, err := scramVerifier("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	head, keys, ok := strings.Cut(strings.TrimPrefix(v, "SCRAM-SHA-256$"), "$")
	iterS, saltB64, _ := strings.Cut(head, ":")
	stored, server, _ := strings.Cut(keys, ":")
	iter, _ := strconv.Atoi(iterS)
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if !ok || err != nil || iter != 4096 || len(salt) != 16 {
		t.Fatalf("bad format: %s", v)
	}
	sp, _ := pbkdf2.Key(sha256.New, "s3cret", salt, iter, 32)
	mac := func(m string) []byte { h := hmac.New(sha256.New, sp); h.Write([]byte(m)); return h.Sum(nil) }
	sk := sha256.Sum256(mac("Client Key"))
	if stored != base64.StdEncoding.EncodeToString(sk[:]) || server != base64.StdEncoding.EncodeToString(mac("Server Key")) {
		t.Fatal("keys don't match the password")
	}
	if strings.Contains(v, "s3cret") {
		t.Fatal("password in the verifier")
	}
	if w, _ := scramVerifier("s3cret"); w == v {
		t.Fatal("salt is not random")
	}
}

func pgSys(t *testing.T) (*fakeSys, *AppEnv, *sqlLog) {
	t.Helper()
	f, env, l := mysqlSys(t)
	f.users["postgres"] = true // the package makes this user
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := run(ctx, name, args...)
		if err == nil && strings.Contains(strings.Join(args, " "), "install -y --no-install-recommends postgresql-") {
			p := filepath.Join(f.root, "/usr/lib/postgresql/18/bin/postgres")
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, nil, 0o755)
		}
		return out, err
	}
	env.RunEnv = func(ctx context.Context, envv []string, name string, args ...string) (string, error) {
		f.calls = append(f.calls, "env:"+strings.Join(envv, ",")+" "+name+" "+strings.Join(args, " "))
		return env.Run(ctx, name, args...)
	}
	return f, env, l
}

func TestCreatePostgresDatabase(t *testing.T) {
	f, env, l := pgSys(t)
	out, err := createDB(t, env, map[string]any{"postgresql_version": "18"})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["port"] != pgPort || m["engine"] != "PostgreSQL" {
		t.Fatalf("result %v", m)
	}

	src := f.read(t, pgAptSrc)
	for _, want := range []string{"URIs: https://apt.postgresql.org/pub/repos/apt", "Suites: bookworm-pgdg", "Signed-By: " + pgAptKeyFile} {
		if !strings.Contains(src, want) {
			t.Fatalf("source has no %q: %s", want, src)
		}
	}
	if f.read(t, pgAptKeyFile) != string(pgAptKey) {
		t.Fatal("key missing")
	}
	hba := f.read(t, "/etc/postgresql/18/main/pg_hba.conf")
	if !strings.Contains(hba, "peer map=servernest") || strings.Contains(hba, "trust") || strings.Contains(hba, "0.0.0.0") {
		t.Fatalf("pg_hba: %s", hba)
	}
	if !strings.Contains(f.read(t, "/etc/postgresql/18/main/pg_ident.conf"), "servernest   root       postgres") {
		t.Fatal("no root mapping")
	}
	calls := strings.Join(f.calls, "|")
	for _, want := range []string{"LC_ALL=C.UTF-8", "postgresql-18", "systemctl restart postgresql@18-main", "-pgsql"} {
		if !strings.Contains(calls, want) {
			t.Errorf("calls have no %q: %s", want, calls)
		}
	}
	if strings.Contains(calls, "mariadb") || strings.Contains(calls, "mysql-community") {
		t.Fatalf("MariaDB or MySQL was installed: %s", calls)
	}

	all := strings.Join(l.stmts, "\n")
	for _, want := range []string{`CREATE ROLE "shop_db" LOGIN PASSWORD 'SCRAM-SHA-256$4096:`, `OWNER "shop_db" TEMPLATE template0`,
		`REVOKE ALL ON DATABASE "shop_db" FROM PUBLIC;`, "REVOKE ALL ON DATABASE postgres FROM PUBLIC;", "listen_addresses = 'localhost'"} {
		if !strings.Contains(all, want) {
			t.Errorf("SQL has no %q:\n%s", want, all)
		}
	}

	// The plain password is only in the app's file, never in SQL.
	cred := f.read(t, credFile("shop", "shop_db"))
	if !strings.Contains(cred, "DB_CONNECTION=pgsql") || !strings.Contains(cred, "DB_PORT=5432") {
		t.Fatalf("credentials: %s", cred)
	}
	pw := strings.TrimPrefix(cred[strings.Index(cred, "DB_PASSWORD="):], "DB_PASSWORD=")
	if strings.Contains(all, strings.TrimSpace(pw)) {
		t.Fatal("plain password sent to PostgreSQL")
	}

	var rec dbRecord
	_ = json.Unmarshal([]byte(f.read(t, filepath.Join("state", "databases", "shop_db.json"))), &rec)
	if !rec.postgres() || env.pgVersion() != "18" {
		t.Fatalf("record %+v, version %q", rec, env.pgVersion())
	}
	// MariaDB or MySQL can still be chosen for other databases.
	if env.dbInstalled() || env.dbEngineState() != "" {
		t.Fatal("the MySQL-family engine was touched")
	}

	// A later database must use the same version.
	if _, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_two",
		"reveal_key": base64.StdEncoding.EncodeToString(make([]byte, 32)), "postgresql_version": "17"})); err == nil || !strings.Contains(err.Error(), "can't be changed") {
		t.Fatalf("version change allowed: %v", err)
	}

	// Removing drops the database and its login, nothing else.
	l.stmts = nil
	if _, err := DatabaseActions(env)["db.delete"](context.Background(), dbOp(t, map[string]any{"name": "shop_db"})); err != nil {
		t.Fatal(err)
	}
	all = strings.Join(l.stmts, "\n")
	if !strings.Contains(all, `DROP DATABASE IF EXISTS "shop_db" WITH (FORCE);`) || !strings.Contains(all, `DROP ROLE IF EXISTS "shop_db";`) || strings.Contains(all, "`") {
		t.Fatalf("delete SQL: %s", all)
	}
}

func TestPostgresRefusals(t *testing.T) {
	_, env, _ := pgSys(t)
	for _, c := range []map[string]any{
		{"postgresql_version": "16"},
		{"postgresql_version": "18", "mysql_version": "8.4"},
	} {
		if _, err := createDB(t, env, c); err == nil {
			t.Errorf("%v allowed", c)
		}
	}
	for _, n := range []string{"pg_stuff", "postgres", "template1"} {
		pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
		if _, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": n, "reveal_key": pub, "postgresql_version": "18"})); err == nil {
			t.Errorf("name %s allowed", n)
		}
	}
	// A PostgreSQL that ServerNest did not install is left alone.
	_ = os.MkdirAll(filepath.Join(env.Root, "/var/lib/postgresql/16"), 0o755)
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18"}); err == nil || !strings.Contains(err.Error(), "did not install") {
		t.Fatalf("foreign PostgreSQL used: %v", err)
	}
}

func TestPostgresExtraLogins(t *testing.T) {
	_, env, l := pgSys(t)
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18"}); err != nil {
		t.Fatal(err)
	}
	if r, err := env.migrateDBOwned("shop_db", "shop"); err != nil || !r.postgres() {
		t.Errorf("move refused: %v", err)
	}
	h := DatabaseActions(env)
	pub, priv, _ := box.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub[:])
	l.stmts = nil
	out, err := h["db.user.create"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "reporting", "access": "readonly", "reveal_key": key}))
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["sealed_password"].(string))
	pw, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok || len(pw) < 20 {
		t.Fatal("password not sealed to the key")
	}
	all := strings.Join(l.stmts, "\n")
	for _, want := range []string{`CREATE ROLE "reporting" LOGIN PASSWORD 'SCRAM-SHA-256$4096:`, "BEGIN;", `GRANT CONNECT ON DATABASE "shop_db" TO "reporting";`,
		`GRANT SELECT ON ALL TABLES IN SCHEMA %I TO "reporting"`, `ALTER DEFAULT PRIVILEGES FOR ROLE "shop_db" GRANT SELECT ON TABLES TO "reporting";`, "COMMIT;"} {
		if !strings.Contains(all, want) {
			t.Errorf("SQL has no %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, string(pw)) || strings.Contains(all, "INSERT") || strings.Contains(all, "GRANT \"shop_db\"") || strings.Contains(all, "`") {
		t.Fatalf("unsafe SQL:\n%s", all)
	}
	// Reserved and taken names are refused before PostgreSQL is asked.
	for _, u := range []string{"postgres", "pg_admin", "shop_db"} {
		if _, err := h["db.user.create"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": u, "access": "full", "reveal_key": key})); err == nil {
			t.Errorf("user %s allowed", u)
		}
	}

	// Access change: one transaction, old rights out, new ones in.
	l.stmts = nil
	if _, err := h["db.user.access"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "reporting", "access": "full"})); err != nil {
		t.Fatal(err)
	}
	if len(l.stmts) != 1 || !strings.HasPrefix(l.stmts[0], "BEGIN;\nREASSIGN OWNED BY \"reporting\" TO \"shop_db\";\nDROP OWNED BY \"reporting\";") ||
		!strings.Contains(l.stmts[0], "GRANT CONNECT, TEMPORARY") || !strings.Contains(l.stmts[0], `FOR ROLE "reporting" GRANT ALL ON TABLES TO "shop_db"`) {
		t.Fatalf("access SQL: %v", l.stmts)
	}
	// A failed change keeps the old level in the record.
	l.fail = "BEGIN;"
	if _, err := h["db.user.access"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "reporting", "access": "readwrite"})); err == nil {
		t.Fatal("expected failure")
	}
	l.fail = ""
	if rec, _ := env.readDB("shop_db"); rec.Users["reporting"] != "full" {
		t.Fatalf("record: %v", rec.Users)
	}

	// New password: hashed, never plain.
	l.stmts = nil
	if _, err := h["db.user.password"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "reporting", "reveal_key": key})); err != nil {
		t.Fatal(err)
	}
	if len(l.stmts) != 1 || !strings.HasPrefix(l.stmts[0], `ALTER ROLE "reporting" PASSWORD 'SCRAM-SHA-256$`) {
		t.Fatalf("password SQL: %v", l.stmts)
	}

	// After a restore or a move the extra logins get their access again.
	rec, _ := env.readDB("shop_db")
	l.stmts = nil
	if err := env.pgRegrantUsers(context.Background(), rec); err != nil || len(l.stmts) != 1 || !strings.Contains(l.stmts[0], `TO "reporting"`) {
		t.Fatalf("regrant: %v %v", err, l.stmts)
	}

	// Removing: rights and anything it made go first, then the login.
	l.stmts = nil
	if _, err := h["db.user.delete"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "reporting"})); err != nil {
		t.Fatal(err)
	}
	all = strings.Join(l.stmts, "\n")
	if !strings.Contains(all, `REASSIGN OWNED BY "reporting" TO "shop_db"`) || !strings.HasSuffix(all, `DROP ROLE IF EXISTS "reporting";`) {
		t.Fatalf("delete SQL: %s", all)
	}

	// Removing the database also removes its extra logins.
	if _, err := h["db.user.create"](context.Background(), dbOp(t, map[string]any{"database": "shop_db", "user": "writer", "access": "readwrite", "reveal_key": key})); err != nil {
		t.Fatal(err)
	}
	l.stmts = nil
	if _, err := h["db.delete"](context.Background(), dbOp(t, map[string]any{"name": "shop_db"})); err != nil {
		t.Fatal(err)
	}
	if all = strings.Join(l.stmts, "\n"); !strings.Contains(all, `DROP ROLE IF EXISTS "writer";`) || strings.Contains(all, "'writer'@") {
		t.Fatalf("db.delete SQL: %s", all)
	}
}

func TestBackupDumpsPostgres(t *testing.T) {
	f, env, _ := pgSys(t)
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18"}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if _, err := env.pgDump(context.Background(), "shop_db", "/x/shop_db.sql"); err != nil {
		t.Fatal(err)
	}
	if c := strings.Join(f.calls, "|"); !strings.Contains(c, "/usr/lib/postgresql/18/bin/pg_dump -U postgres --no-owner --no-privileges") {
		t.Fatalf("calls: %s", c)
	}
}

const goodPGDump = "--\n-- PostgreSQL database dump\n--\n\\restrict abc123\nSET client_encoding = 'UTF8';\nCREATE TABLE \"public\".\"t\" (id int);\n--\n" + pgDumpTrailer + "\n--\n\n\\unrestrict abc123\n"

func pgRestoreSetup(t *testing.T) *restoreFake {
	t.Helper()
	rf := restoreSetup(t)
	rf.dump = goodPGDump
	env := rf.env
	b, _ := json.Marshal(dbRecord{Name: "mydb", App: "myapp", Engine: dbEnginePostgres})
	_ = os.WriteFile(env.dbRecordPath("mydb"), b, 0o600)
	_ = writeAtomic(env.pgStatePath(), "18\n", 0o600)
	bin := filepath.Join(env.Root, pgBinDir("18"), "postgres")
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	_ = os.WriteFile(bin, nil, 0o755)
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.HasSuffix(name, "/pg_dump") {
			for i, a := range args {
				if a == "-f" {
					_ = os.WriteFile(args[i+1], []byte("-- current\n"+goodPGDump), 0o600)
				}
			}
		}
		return run(ctx, name, args...)
	}
	return rf
}

func TestRestorePostgres(t *testing.T) {
	rf := pgRestoreSetup(t)
	if _, err := rf.run(t, restoreOp(snap, "myapp", false, "mydb")); err != nil {
		t.Fatal(err)
	}
	// Login check, then the import: psql as the app's system user and login, password only in the environment.
	if len(rf.stdin) != 2 {
		t.Fatalf("psql calls: %v", rf.stdin)
	}
	imp := rf.stdin[1]
	for _, want := range []string{"setpriv --reuid=", "--no-new-privs", "/psql -X", "--single-transaction", "-U mydb -d mydb", "\\restrict abc123"} {
		if !strings.Contains(imp, want) {
			t.Errorf("import lacks %q: %s", want, imp)
		}
	}
	if strings.Contains(imp, "s3cret") || !strings.Contains(strings.Join(rf.envs[1], " "), "PGPASSWORD=s3cret-now") {
		t.Error("password handling")
	}
	if c := strings.Join(rf.f.calls, "|"); !strings.Contains(c, "/pg_dump -U postgres") || strings.Contains(c, "mariadb-dump") {
		t.Errorf("safety dump: %s", c)
	}
}

func TestRestorePostgresRefusesUnsafeDump(t *testing.T) {
	for _, d := range []string{
		"\\! touch /tmp/x\n" + goodPGDump,                         // a command before \restrict
		strings.Replace(goodPGDump, "\\restrict abc123\n", "", 1), // no \restrict at all
	} {
		rf := pgRestoreSetup(t)
		rf.dump = d
		if _, err := rf.run(t, restoreOp(snap, "myapp", false, "mydb")); err == nil || !strings.Contains(err.Error(), "does not look like") {
			t.Fatalf("unsafe dump: %v", err)
		}
		if len(rf.stdin) > 0 {
			t.Fatalf("psql ran: %v", rf.stdin)
		}
	}
}

func TestRestorePostgresRollsBack(t *testing.T) {
	rf := pgRestoreSetup(t)
	rf.dump = strings.Replace(goodPGDump, "CREATE TABLE", "-- RESTORED\nCREATE TABLE", 1)
	rf.failDB = "-- RESTORED"
	_, err := rf.run(t, restoreOp(snap, "myapp", false, "mydb"))
	if err == nil || !strings.Contains(err.Error(), "put back") || strings.Contains(err.Error(), "NOT") {
		t.Fatalf("want a clean rollback, got %v", err)
	}
	if !strings.Contains(rf.stdin[len(rf.stdin)-1], "-- current") {
		t.Errorf("safety dump was not loaded back: %v", rf.stdin)
	}
}

func TestCheckDumpAcceptsPostgres(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d.sql")
	_ = os.WriteFile(p, []byte(goodPGDump), 0o600)
	if _, err := checkDump(p); err != nil {
		t.Fatal(err)
	}
}

// The server page shows PostgreSQL next to MariaDB or MySQL, read with one fixed query.
func TestDBStatusShowsPostgres(t *testing.T) {
	_, env, l := pgSys(t)
	if _, err := createDB(t, env, map[string]any{"postgresql_version": "18"}); err != nil {
		t.Fatal(err)
	}
	answer, fail := "180006|100|4|2|9999\n", false
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		l.stmts = append(l.stmts, stdin)
		if fail {
			return "psql: error: connection refused", os.ErrNotExist
		}
		return answer, nil
	}
	status := func() map[string]any {
		st, err := DBSettingsActions(env)["db.settings.status"](context.Background(), &ops.Operation{ID: "s", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		m := st.(map[string]any)
		if m["installed"] != false {
			t.Fatalf("MariaDB shown as installed: %v", m)
		}
		pg, _ := m["postgresql"].(map[string]any)
		return pg
	}
	pg := status()
	if pg["version"] != "18.6" || pg["running"] != true || pg["databases"] != int64(2) || pg["size_bytes"] != int64(9999) || pg["connections"] != int64(4) || pg["max_connections"] != int64(100) {
		t.Fatalf("status: %v", pg)
	}
	if q := l.stmts[len(l.stmts)-1]; strings.Contains(q, "shop") || !strings.HasPrefix(q, "SELECT pg_catalog.current_setting") {
		t.Fatalf("query: %s", q)
	}
	// Odd answers are not passed on; a stopped PostgreSQL says so.
	answer = "170002|x|1|1|1\n"
	if pg = status(); pg["running"] != false || pg["version"] != "18" || pg["databases"] != nil {
		t.Fatalf("odd answer: %v", pg)
	}
	fail = true
	if pg = status(); pg["installed"] != true || pg["running"] != false {
		t.Fatalf("stopped: %v", pg)
	}
	// App stats count PostgreSQL databases too.
	fail, answer = false, "shop_db|2048\nbad name|1\n"
	if s := env.pgSizes(context.Background()); len(s) != 1 || s["shop_db"] != 2048 {
		t.Fatalf("sizes: %v", s)
	}
}

// #77: EL 8 hides PostgreSQL's own packages behind its "postgresql" module ("filtered out by
// modular filtering") unless the source says module_hotfixes; the key stays pinned and checked.
func TestPGRpmRepoBypassesModuleFilter(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	url, apt, ok := pgRepoFor("rocky", "", "8.10", "17")
	if !ok || apt {
		t.Fatalf("rocky 8: %v %v", ok, apt)
	}
	if err := env.addPGRepo(context.Background(), url, "", false); err != nil {
		t.Fatal(err)
	}
	repo := f.read(t, pgRpmRepo)
	for _, want := range []string{"baseurl=https://download.postgresql.org/pub/repos/yum/17/redhat/rhel-8-x86_64/\n", "gpgcheck=1\n", "repo_gpgcheck=1\n", "gpgkey=file://" + pgRpmKeyFile + "\n", "module_hotfixes=1\n"} {
		if !strings.Contains(repo, want) {
			t.Errorf("repo file misses %q:\n%s", want, repo)
		}
	}
}

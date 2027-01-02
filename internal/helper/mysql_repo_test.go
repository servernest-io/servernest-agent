// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestMySQLRepoForEachSystem(t *testing.T) {
	cases := []struct {
		id, code, ver, v, want, comp string
		apt, ok                      bool
	}{
		{"debian", "bookworm", "12", "8.4", "https://repo.mysql.com/apt/debian", "mysql-8.4-lts", true, true},
		{"debian", "trixie", "13", "9.7", "https://repo.mysql.com/apt/debian", "mysql-9.7-lts", true, true},
		{"ubuntu", "jammy", "22.04", "9.7", "https://repo.mysql.com/apt/ubuntu", "mysql-9.7-lts", true, true},
		{"ubuntu", "noble", "24.04", "8.4", "https://repo.mysql.com/apt/ubuntu", "mysql-8.4-lts", true, true},
		{"ubuntu", "resolute", "26.04", "8.4", "https://repo.mysql.com/apt/ubuntu", "mysql-8.4-lts", true, true},
		{"rocky", "", "10.2", "8.4", "https://repo.mysql.com/yum/mysql-8.4-community/el/10/x86_64/", "", false, true},
		{"almalinux", "", "10.2", "9.7", "https://repo.mysql.com/yum/mysql-9.7-community/el/10/x86_64/", "", false, true},
		{"fedora", "", "43", "9.7", "https://repo.mysql.com/yum/mysql-9.7-community/fc/43/x86_64/", "", false, true},
		{"debian", "bookworm", "12", "8.0", "", "", false, false}, // past its end of life
		{"debian", "bookworm", "12", "9.6", "", "", false, false}, // not a long-term version
		{"opensuse-leap", "", "16.0", "8.4", "", "", false, false},
		{"rhel", "", "10.2", "8.4", "", "", false, false},
		{"rocky", "", "9.6", "8.4", "https://repo.mysql.com/yum/mysql-8.4-community/el/9/x86_64/", "", false, true},
		{"almalinux", "", "8.10", "9.7", "https://repo.mysql.com/yum/mysql-9.7-community/el/8/x86_64/", "", false, true},
		{"centos", "", "9", "8.4", "https://repo.mysql.com/yum/mysql-8.4-community/el/9/x86_64/", "", false, true},
		{"rocky", "", "7.9", "8.4", "", "", false, false},
		{"centos", "", "8", "8.4", "", "", false, false}, // CentOS Stream 8: end of life
		{"debian", "trixie", "13", "8.4/../../evil", "", "", false, false},
	}
	for _, c := range cases {
		url, comp, apt, ok := mysqlRepoFor(c.id, c.code, c.ver, c.v)
		if url != c.want || comp != c.comp || apt != c.apt || ok != c.ok {
			t.Errorf("%+v: got %q %q %v %v", c, url, comp, apt, ok)
		}
	}
}

// mysqlSys is a fake Debian server. Installing MySQL's package makes its program appear.
func mysqlSys(t *testing.T) (*fakeSys, *AppEnv, *sqlLog) {
	t.Helper()
	f, env := newFakeSys(t, true, true)
	l := withSQL(f, env, false)
	if err := os.MkdirAll(filepath.Join(f.root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "etc/os-release"), []byte("ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(f.root, "proc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "proc/meminfo"), []byte("MemTotal: 4096000 kB\n"), 0o644)
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := run(ctx, name, args...)
		if err == nil && strings.Contains(strings.Join(args, " "), "install -y --no-install-recommends mysql-community-server") {
			_ = os.WriteFile(filepath.Join(f.root, mysqlBin), nil, 0o755)
		}
		return out, err
	}
	newApp(t, env, "shop")
	f.calls = nil
	return f, env, l
}

func createDB(t *testing.T, env *AppEnv, extra map[string]any) (any, error) {
	t.Helper()
	pub, _, _ := box.GenerateKey(rand.Reader)
	p := map[string]any{"app": "shop", "name": "shop_db", "reveal_key": base64.StdEncoding.EncodeToString(pub[:])}
	for k, v := range extra {
		p[k] = v
	}
	return DatabaseActions(env)["db.create"](context.Background(), dbOp(t, p))
}

func TestCreateDatabaseInstallsMySQL(t *testing.T) {
	f, env, l := mysqlSys(t)
	if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err != nil {
		t.Fatal(err)
	}
	src := f.read(t, mysqlAptSrc)
	for _, want := range []string{"URIs: https://repo.mysql.com/apt/debian", "Suites: bookworm", "Components: mysql-8.4-lts", "Signed-By: " + mysqlAptKey} {
		if !strings.Contains(src, want) {
			t.Fatalf("source has no %q: %s", want, src)
		}
	}
	if f.read(t, mysqlAptKey) != string(mysqlKey) || !strings.Contains(f.read(t, mysqlAptPin), "Pin: origin repo.mysql.com") {
		t.Fatal("key or pin missing")
	}
	conf := f.read(t, mysqlConf)
	for _, want := range []string{"bind-address = 127.0.0.1", "local-infile = 0", "mysqlx = 0", "skip-log-bin"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("config has no %q: %s", want, conf)
		}
	}
	calls := strings.Join(f.calls, "|")
	if !strings.Contains(calls, "mysql-community-server") || !strings.Contains(calls, "systemctl restart mysql|") && !strings.HasSuffix(calls, "systemctl restart mysql") {
		t.Fatalf("calls: %v", f.calls)
	}
	if strings.Contains(calls, "mariadb") {
		t.Fatalf("MariaDB was used: %v", f.calls)
	}
	if !strings.Contains(calls, "mysql --batch") || len(l.stmts) == 0 {
		t.Fatalf("no SQL through the mysql client: %v", f.calls)
	}
	if env.dbEngineState() != dbEngineMySQL || !env.dbEngine().MySQL || !env.dbInstalled() {
		t.Fatalf("state %q", env.dbEngineState())
	}
	if _, err := os.Stat(filepath.Join(f.root, mysqlTuneConf)); err != nil {
		t.Fatal("no tuning file")
	}
	if strings.Contains(f.read(t, mysqlTuneConf), "innodb_log_file_size") {
		t.Fatal("MySQL's name for this setting is innodb_redo_log_capacity")
	}
}

func TestMySQLConfigBeforePackages(t *testing.T) {
	f, env, _ := mysqlSys(t)
	run := env.Run
	seen := false
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "apt-get" && args[0] == "install" {
			seen = f.exists(mysqlConf)
		}
		return run(ctx, name, args...)
	}
	if _, err := createDB(t, env, map[string]any{"mysql_version": "9.7"}); err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("MySQL could start before its config was in place")
	}
}

func TestMySQLRefusals(t *testing.T) {
	t.Run("unknown version", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.0"}); err == nil {
			t.Fatal("8.0 is not on the list")
		}
		if f.exists(mysqlAptSrc) || env.dbEngineState() != "" {
			t.Fatal("nothing should be set up")
		}
	})
	t.Run("both engines", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4", "mariadb_version": "11.4"}); err == nil {
			t.Fatal("only one can be chosen")
		}
		if f.exists(mysqlAptSrc) || f.exists(mariadbAptSrc) {
			t.Fatal("nothing should be set up")
		}
	})
	t.Run("MariaDB already installed", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/mariadbd"), nil, 0o755)
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err == nil || !strings.Contains(err.Error(), "already has MariaDB") {
			t.Fatalf("err: %v", err)
		}
		if f.exists(mysqlAptSrc) {
			t.Fatal("no source should be written")
		}
	})
	t.Run("a MySQL ServerNest did not install", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		_ = os.WriteFile(filepath.Join(f.root, mysqlBin), nil, 0o755)
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err == nil || !strings.Contains(err.Error(), "did not install") {
			t.Fatalf("err: %v", err)
		}
		if f.exists(mysqlAptSrc) || env.dbEngineState() != "" {
			t.Fatal("nothing should be set up")
		}
	})
	t.Run("MariaDB version on a MySQL server", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err != nil {
			t.Fatal(err)
		}
		pub, _, _ := box.GenerateKey(rand.Reader)
		_, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_two",
			"reveal_key": base64.StdEncoding.EncodeToString(pub[:]), "mariadb_version": "11.4"}))
		if err == nil || f.exists(mariadbAptSrc) {
			t.Fatalf("err: %v", err)
		}
	})
}

func TestLaterDatabaseUsesInstalledMySQL(t *testing.T) {
	f, env, _ := mysqlSys(t)
	if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	pub, _, _ := box.GenerateKey(rand.Reader)
	if _, err := DatabaseActions(env)["db.create"](context.Background(), dbOp(t, map[string]any{"app": "shop", "name": "shop_two",
		"reveal_key": base64.StdEncoding.EncodeToString(pub[:])})); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.calls, "|")
	if strings.Contains(calls, "apt-get") || strings.Contains(calls, "mariadb") || !strings.Contains(calls, "mysql --batch") {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestFailedMySQLInstall(t *testing.T) {
	t.Run("packages missing: every trace goes", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		f.fail = "apt-get install"
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err == nil {
			t.Fatal("should fail")
		}
		if f.exists(mysqlAptSrc) || f.exists(mysqlAptKey) || f.exists(mysqlConf) || env.dbEngineState() != "" {
			t.Fatal("the failed choice was left behind")
		}
	})
	t.Run("packages in place: it can be tried again", func(t *testing.T) {
		f, env, _ := mysqlSys(t)
		f.fail = "systemctl restart mysql"
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err == nil {
			t.Fatal("should fail")
		}
		if env.dbEngineState() != dbEnginePending || env.dbInstalled() {
			t.Fatalf("state %q", env.dbEngineState())
		}
		f.fail = ""
		if _, err := createDB(t, env, map[string]any{"mysql_version": "8.4"}); err != nil {
			t.Fatal(err)
		}
		if env.dbEngineState() != dbEngineMySQL {
			t.Fatalf("state %q", env.dbEngineState())
		}
	})
}

// useRHEL switches to the Red Hat layout for one test.
func useRHEL(t *testing.T) {
	t.Helper()
	layout, conf, tune, service := rhelLayout, mysqlConf, mysqlTuneConf, mysqlService
	rhelLayout, mysqlConf, mysqlTuneConf, mysqlService = true, rhelMariadbConf, rhelTuneConf, "mysqld"
	t.Cleanup(func() { rhelLayout, mysqlConf, mysqlTuneConf, mysqlService = layout, conf, tune, service })
}

func rpmSys(t *testing.T, initFails bool) (*fakeSys, *AppEnv) {
	t.Helper()
	f, env := newFakeSys(t, true, false)
	_ = os.MkdirAll(filepath.Join(f.root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, mysqlRpmCnf), []byte("[mysqld]\ndatadir=/var/lib/mysql\n"), 0o644)
	_ = os.WriteFile(filepath.Join(f.root, mysqlBin), nil, 0o755)
	_ = env.setDBEngineState(dbEnginePending)
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == mysqlBin && len(args) > 0 && args[0] == "--initialize-insecure" {
			_ = os.MkdirAll(filepath.Join(f.root, mysqlDataDir), 0o750)
			_ = os.WriteFile(filepath.Join(f.root, mysqlDataDir, "ibdata1"), []byte("x"), 0o640)
			if initFails {
				f.calls = append(f.calls, name+" --initialize-insecure")
				return "[ERROR] test", errors.New("exit 1")
			}
		}
		return run(ctx, name, args...)
	}
	return f, env
}

func TestMySQLFirstStartOnRPM(t *testing.T) {
	useRHEL(t)
	f, env := rpmSys(t, false)
	if err := env.firstStartMySQLRPM(context.Background(), env.dbEngine()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read(t, mysqlRpmCnf), mysqlRpmInclude) {
		t.Fatal("my.cnf must read the folder with our config")
	}
	if f.exists(mysqlInitFile) {
		t.Fatal("the first-start file must be gone")
	}
	calls := strings.Join(f.calls, "|")
	order := []string{mysqlBin + " --initialize-insecure --user=mysql", "systemctl set-environment MYSQLD_OPTS=--init-file=" + mysqlInitFile,
		"systemctl enable mysqld", "systemctl restart mysqld", "systemctl unset-environment MYSQLD_OPTS"}
	last := -1
	for _, want := range order {
		i := strings.Index(calls, want)
		if i <= last {
			t.Fatalf("%q out of order: %v", want, f.calls)
		}
		last = i
	}
}

func TestMySQLFirstStartCleansUpAfterFailure(t *testing.T) {
	useRHEL(t)
	f, env := rpmSys(t, true)
	if err := env.firstStartMySQLRPM(context.Background(), env.dbEngine()); err == nil {
		t.Fatal("should fail")
	}
	// A half-made data folder would start with a root login that has no password.
	if f.exists(filepath.Join(mysqlDataDir, "ibdata1")) {
		t.Fatal("the half-made data folder was left behind")
	}
}

func TestMySQLFirstStartRefusesExistingData(t *testing.T) {
	useRHEL(t)
	f, env := rpmSys(t, false)
	_ = os.MkdirAll(filepath.Join(f.root, mysqlDataDir), 0o750)
	_ = os.WriteFile(filepath.Join(f.root, mysqlDataDir, "customer.ibd"), []byte("x"), 0o640)
	if err := env.firstStartMySQLRPM(context.Background(), env.dbEngine()); err == nil {
		t.Fatal("should refuse")
	}
	if !f.exists(filepath.Join(mysqlDataDir, "customer.ibd")) {
		t.Fatal("existing data must never be removed")
	}
	if strings.Contains(strings.Join(f.calls, "|"), "--initialize-insecure") {
		t.Fatal("must not initialize over existing data")
	}
}

func TestMySQLSettingsUseRedoCapacity(t *testing.T) {
	s := RecommendDB(4096, 2)
	got := dbConfig(s, dbEngine{MySQL: true})
	if strings.Contains(got, "innodb_log_file_size") || !strings.Contains(got, "innodb_redo_log_capacity = ") {
		t.Fatal(got)
	}
	if !strings.Contains(dbConfig(s, dbEngine{}), "innodb_log_file_size") {
		t.Fatal("MariaDB keeps its own name")
	}
	_, env, _ := mysqlSys(t)
	_ = env.setDBEngineState(dbEngineMySQL)
	var query string
	env.RunInput = func(_ context.Context, stdin, name string, _ ...string) (string, error) {
		query = name + " " + stdin
		return "268435456\t201326592\t100\t33554432\t33554432\t2000\t2.000000\t0", nil
	}
	live, ok := env.dbLive(context.Background())
	if !ok || live["innodb_log_file_size"] != 96 || live["innodb_buffer_pool_size"] != 256 {
		t.Fatalf("live %v %v", live, ok)
	}
	if !strings.HasPrefix(query, "mysql ") || !strings.Contains(query, "@@innodb_redo_log_capacity") || strings.Contains(query, "@@innodb_log_file_size") {
		t.Fatal(query)
	}
}

func TestMySQLStats(t *testing.T) {
	f, env, _ := mysqlSys(t)
	_ = os.WriteFile(filepath.Join(f.root, mysqlBin), nil, 0o755)
	_ = env.setDBEngineState(dbEngineMySQL)
	var query string
	env.RunInput = func(_ context.Context, stdin, name string, _ ...string) (string, error) {
		if name != "mysql" {
			return "", errors.New("wrong client")
		}
		query = stdin
		if strings.Contains(stdin, "table_schema") {
			return "shop_db\t1024\n", nil
		}
		return "Questions\t1000\nSlow_queries\t5\nThreads_connected\t4\nmax_connections\t151\nlong_query_time\t2.000000\nversion\t8.4.13\n", nil
	}
	now := time.Date(2026, 11, 8, 10, 0, 0, 0, time.UTC)
	s := &Stats{Env: env, Now: func() time.Time { return now }}
	s.SampleDB(context.Background())
	if !strings.Contains(query, "performance_schema.global_status") || !strings.Contains(query, "performance_schema.global_variables") || strings.Contains(query, "information_schema.GLOBAL") {
		t.Fatal(query)
	}
	now = now.Add(time.Minute)
	if d := s.SampleDB(context.Background()); d == nil || d.Engine != "MySQL" || d.Version != "8.4.13" || d.MaxConnections != 151 {
		t.Fatalf("db %+v", d)
	}
	if got := s.dbSizes(context.Background()); got["shop_db"] != 1024 || !strings.HasPrefix(query, "SET SESSION information_schema_stats_expiry = 0;") {
		t.Fatalf("%v %s", got, query)
	}
}

func TestMoveRefusedBetweenDifferentSoftware(t *testing.T) {
	f, env, _ := mysqlSys(t)
	_ = env.setDBEngineState(dbEngineMySQL)
	_ = os.WriteFile(filepath.Join(f.root, mysqlBin), nil, 0o755)
	open := func(engine string) error {
		_, err := MigrateActions(env)["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", `{"id":"`+testMigID+`","app":"shop","database":"shop_db","source_engine":"`+engine+`","source_ip":"192.0.2.1","public_key":"`+testPubKey(t)+`","need_bytes":1}`))
		return err
	}
	if err := open("MariaDB"); !errors.Is(err, errMigrateEngine) {
		t.Fatalf("MariaDB into MySQL: %v", err)
	}
	if err := open("MySQL"); errors.Is(err, errMigrateEngine) {
		t.Fatalf("MySQL into MySQL: %v", err)
	}
}

func TestBackupDumpUsesMySQLTools(t *testing.T) {
	f, env, _ := mysqlSys(t)
	_ = os.WriteFile(filepath.Join(f.root, mysqlBin), nil, 0o755)
	_ = env.setDBEngineState(dbEngineMySQL)
	eng := env.dbEngine()
	if eng.Dump != "mysqldump" || eng.Client != "mysql" || eng.Service != "mysql" || eng.Daemon != mysqlBin {
		t.Fatalf("%+v", eng)
	}
	f.calls = nil
	if _, err := env.runDump(context.Background(), "--quick", "shop_db"); err != nil {
		t.Fatal(err)
	}
	if want := "mysqldump --set-gtid-purged=OFF --quick shop_db"; len(f.calls) != 1 || f.calls[0] != want {
		t.Fatalf("calls: %v", f.calls)
	}
}

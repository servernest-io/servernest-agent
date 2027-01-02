// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

type dbFake struct {
	f        *fakeSys
	env      *AppEnv
	stmts    []string
	restarts int
	badUntil int // restarts up to this number fail
	sqlFail  string
}

const liveLine = "134217728\t100663296\t151\t16777216\t16777216\t2000\t10.000000\t0\n"

func dbSys(t *testing.T, memKB string, cpus int) *dbFake {
	t.Helper()
	f, env := newFakeSys(t, true, false)
	d := &dbFake{f: f, env: env}
	_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/mariadbd"), nil, 0o755)
	_ = os.MkdirAll(filepath.Join(f.root, "/proc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/proc/meminfo"), []byte("MemFree: 1 kB\nMemTotal:   "+memKB+" kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(f.root, "/proc/cpuinfo"), []byte(strings.Repeat("processor\t: 0\nmodel\t: x\n", cpus)), 0o644)
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && args[0] == "restart" {
			d.restarts++
			f.calls = append(f.calls, "systemctl restart mariadb")
			if d.restarts <= d.badUntil {
				return "Job failed", errors.New("exit 1")
			}
			return "", nil
		}
		return run(ctx, name, args...)
	}
	env.RunInput = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		s := strings.TrimSpace(stdin)
		d.stmts = append(d.stmts, s)
		if strings.HasPrefix(s, "SELECT @@") {
			return liveLine, nil
		}
		if d.sqlFail != "" && strings.Contains(s, d.sqlFail) {
			return "ERROR 1 at line 1: no", errors.New("exit 1")
		}
		return "", nil
	}
	dbUpRounds, dbUpWait = 1, 0
	return d
}

func dbSetOp(t *testing.T, p map[string]any) *ops.Operation {
	t.Helper()
	b, _ := json.Marshal(p)
	return &ops.Operation{ID: "op_d", Type: "db.settings.set", Payload: b}
}

func customDB() DBSettings {
	return DBSettings{"innodb_buffer_pool_size": 512, "innodb_log_file_size": 128, "max_connections": 60, "tmp_table_size": 32,
		"max_heap_table_size": 32, "table_open_cache": 800, "long_query_time": 3, "slow_query_log": 1}
}

func (d *dbFake) set(t *testing.T, p map[string]any) (map[string]any, error) {
	t.Helper()
	out, err := DBSettingsActions(d.env)["db.settings.set"](context.Background(), dbSetOp(t, p))
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func TestRecommendDBSizes(t *testing.T) {
	cases := []struct {
		mem, cpus, pool, conns int
	}{
		{512, 1, 128, 30},
		{1024, 1, 128, 30},
		{2048, 1, 640, 75},
		{4096, 2, 1408, 150},
		{16384, 4, 5632, 300},
		{65536, 16, 22912, 1000},
	}
	for _, c := range cases {
		s := RecommendDB(c.mem, c.cpus)
		if err := s.Validate(); err != nil {
			t.Fatalf("%d MB: %v", c.mem, err)
		}
		if s["innodb_buffer_pool_size"] != c.pool || s["max_connections"] != c.conns {
			t.Errorf("%d MB, %d CPU: %v", c.mem, c.cpus, s)
		}
		if c.mem >= 1024 && dbMemoryNeed(s) > c.mem {
			t.Errorf("%d MB: recommended values need %d MB", c.mem, dbMemoryNeed(s))
		}
		if s["innodb_log_file_size"]%2 != 0 || s["tmp_table_size"] != s["max_heap_table_size"] {
			t.Errorf("%v", s)
		}
	}
}

func TestDBSettingsValidate(t *testing.T) {
	good := customDB()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(DBSettings){
		func(s DBSettings) { s["init_file"] = 1 },
		func(s DBSettings) { delete(s, "max_connections") },
		func(s DBSettings) { s["max_connections"] = 1 },
		func(s DBSettings) { s["innodb_buffer_pool_size"] = 1 << 30 },
		func(s DBSettings) { s["slow_query_log"] = 2 },
		func(s DBSettings) { delete(s, "slow_query_log"); s["general_log_file"] = 1 },
	} {
		s := customDB()
		change(s)
		if s.Validate() == nil {
			t.Errorf("accepted %v", s)
		}
	}
}

func TestDBSetRefusesInjection(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	h := DBSettingsActions(d.env)["db.settings.set"]
	for _, p := range []string{
		`{"settings":{"init_file":1}}`,
		`{"settings":{"init_file":"/tmp/x"}}`,
		`{"settings":{"max_connections":"60\ninit_file=/tmp/x"}}`,
		`{"settings":{"max_connections":6.5}}`,
		`{"extra":true,"recommended":true}`,
		`{}`,
		`{"recommended":true,"settings":{"max_connections":60}}`,
	} {
		if _, err := h(context.Background(), &ops.Operation{ID: "x", Payload: json.RawMessage(p)}); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if d.f.exists(dbTuneConf) || d.restarts != 0 {
		t.Fatal("a refused change touched the server")
	}
}

func TestDBSetWritesOnlyListedOptions(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	out, err := d.set(t, map[string]any{"settings": customDB()})
	if err != nil {
		t.Fatal(err)
	}
	conf := d.f.read(t, dbTuneConf)
	for _, want := range []string{"[mysqld]\n", "innodb_buffer_pool_size = 512M\n", "max_connections = 60\n", "slow_query_log = 1\n", "long_query_time = 3\n"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q:\n%s", want, conf)
		}
	}
	if strings.Count(conf, "\n") != len(dbSpecs)+2 {
		t.Fatalf("unexpected lines:\n%s", conf)
	}
	if out["restarted"] != true || out["previous"] == nil || out["mode"] != "custom" {
		t.Fatalf("%v", out)
	}
	if d.restarts != 1 {
		t.Fatalf("restarts %d", d.restarts)
	}
}

func TestDBSetNoRestartForLiveSettings(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	if _, err := d.set(t, map[string]any{"settings": customDB()}); err != nil {
		t.Fatal(err)
	}
	d.restarts, d.stmts = 0, nil
	s := customDB()
	s["max_connections"] = 90
	s["tmp_table_size"] = 64
	out, err := d.set(t, map[string]any{"settings": s})
	if err != nil {
		t.Fatal(err)
	}
	if d.restarts != 0 || out["restarted"] != false {
		t.Fatalf("restarted: %v", out)
	}
	joined := strings.Join(d.stmts, "\n")
	if !strings.Contains(joined, "SET GLOBAL max_connections = 90;") || !strings.Contains(joined, "SET GLOBAL tmp_table_size = 67108864;") || strings.Contains(joined, "innodb_buffer_pool_size =") {
		t.Fatalf("%s", joined)
	}
	if !strings.Contains(d.f.read(t, dbTuneConf), "max_connections = 90") {
		t.Fatal("file not written")
	}
}

func TestDBSetRollsBackWhenRestartFails(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	if _, err := d.set(t, map[string]any{"settings": customDB()}); err != nil {
		t.Fatal(err)
	}
	old := d.f.read(t, dbTuneConf)
	d.restarts, d.badUntil = 0, 1
	s := customDB()
	s["innodb_buffer_pool_size"] = 1024
	_, err := d.set(t, map[string]any{"settings": s})
	if err == nil || !strings.Contains(err.Error(), "old ones were put back") {
		t.Fatalf("err: %v", err)
	}
	if d.f.read(t, dbTuneConf) != old || d.restarts != 2 {
		t.Fatalf("file not restored or restarts %d", d.restarts)
	}
	if st := d.env.loadDBTune(); st == nil || st.Settings["innodb_buffer_pool_size"] != 512 {
		t.Fatalf("state changed: %+v", st)
	}
}

func TestDBSetRollbackRemovesNewFile(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	d.badUntil = 2
	_, err := d.set(t, map[string]any{"settings": customDB()})
	if err == nil || !strings.Contains(err.Error(), "needs attention") {
		t.Fatalf("err: %v", err)
	}
	if d.f.exists(dbTuneConf) {
		t.Fatal("new file left behind")
	}
}

func TestDBSetRejectedByConfigTest(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	d.f.fail = "mariadbd --user=mysql"
	_, err := d.set(t, map[string]any{"settings": customDB()})
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("err: %v", err)
	}
	if d.f.exists(dbTuneConf) || d.restarts != 0 {
		t.Fatal("not rolled back")
	}
}

func TestDBSetRollsBackWhenSetGlobalFails(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	if _, err := d.set(t, map[string]any{"settings": customDB()}); err != nil {
		t.Fatal(err)
	}
	old := d.f.read(t, dbTuneConf)
	d.sqlFail, d.stmts = "SET GLOBAL max_connections = 90", nil
	s := customDB()
	s["max_connections"] = 90
	if _, err := d.set(t, map[string]any{"settings": s}); err == nil {
		t.Fatal("expected an error")
	}
	if d.f.read(t, dbTuneConf) != old {
		t.Fatal("file not restored")
	}
	if !strings.Contains(strings.Join(d.stmts, "\n"), "SET GLOBAL max_connections = 60;") {
		t.Fatalf("old value not set back: %v", d.stmts)
	}
}

func TestDBSetMemoryChecks(t *testing.T) {
	d := dbSys(t, "2097152", 1) // 2 GB
	s := customDB()
	s["max_connections"] = 1000
	if _, err := d.set(t, map[string]any{"settings": s}); err == nil || !strings.Contains(err.Error(), "could use about") {
		t.Fatalf("err: %v", err)
	}
	if d.f.exists(dbTuneConf) {
		t.Fatal("written without confirmation")
	}
	if _, err := d.set(t, map[string]any{"settings": s, "allow_over_memory": true}); err != nil {
		t.Fatal(err)
	}
	s["innodb_buffer_pool_size"] = 1900
	if _, err := d.set(t, map[string]any{"settings": s, "allow_over_memory": true}); err == nil || !strings.Contains(err.Error(), "90%") {
		t.Fatalf("err: %v", err)
	}
}

func TestDBRecommendedAndResize(t *testing.T) {
	d := dbSys(t, "4194304", 2)
	out, err := d.set(t, map[string]any{"recommended": true})
	if err != nil || out["mode"] != "recommended" || out["resized"] != false {
		t.Fatalf("%v %v", out, err)
	}
	// The same again changes nothing.
	d.restarts = 0
	out, err = d.set(t, map[string]any{"recommended": true})
	if err != nil || out["changed"] != false || d.restarts != 0 {
		t.Fatalf("%v %v", out, err)
	}
	_ = os.WriteFile(filepath.Join(d.f.root, "/proc/meminfo"), []byte("MemTotal: 16777216 kB\n"), 0o644)
	st, err := DBSettingsActions(d.env)["db.settings.status"](context.Background(), &ops.Operation{ID: "s", Payload: json.RawMessage(`{}`)})
	if err != nil || st.(map[string]any)["resized"] != true {
		t.Fatalf("%v %v", st, err)
	}
}

func TestDBStatusWithoutMariaDB(t *testing.T) {
	_, env := newFakeSys(t, true, false)
	st, err := DBSettingsActions(env)["db.settings.status"](context.Background(), &ops.Operation{ID: "s", Payload: json.RawMessage(`{}`)})
	if err != nil || st.(map[string]any)["installed"] != false {
		t.Fatalf("%v %v", st, err)
	}
	if _, err := DBSettingsActions(env)["db.settings.set"](context.Background(), dbSetOp(t, map[string]any{"recommended": true})); err == nil {
		t.Fatal("expected an error")
	}
}

func TestInstallWritesTuning(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	_ = os.MkdirAll(filepath.Join(f.root, "/proc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/proc/meminfo"), []byte("MemTotal: 4194304 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(f.root, "/proc/cpuinfo"), []byte("processor : 0\n"), 0o644)
	if err := env.ensureMariaDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read(t, dbTuneConf), "innodb_buffer_pool_size = 1408M") {
		t.Fatal(f.read(t, dbTuneConf))
	}
	if !strings.Contains(f.read(t, mariadbConf), "bind-address") {
		t.Fatal("security file changed")
	}
	if st := env.loadDBTune(); st == nil || st.Mode != "recommended" {
		t.Fatalf("%+v", st)
	}
}

func TestInstallFallsBackIfTunedStartFails(t *testing.T) {
	f, env := newFakeSys(t, true, false)
	_ = os.MkdirAll(filepath.Join(f.root, "/proc"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/proc/meminfo"), []byte("MemTotal: 4194304 kB\n"), 0o644)
	n := 0
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && args[0] == "restart" {
			if n++; n == 1 {
				return "bad", errors.New("exit 1")
			}
			return "", nil
		}
		return run(ctx, name, args...)
	}
	if err := env.ensureMariaDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.exists(dbTuneConf) {
		t.Fatal("tuning file left behind")
	}
}

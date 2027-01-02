// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

const testMigID = "01j00000000000000000000000"

func migOp(typ, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_m", Type: typ, Payload: json.RawMessage(payload)}
}

// migSys is a fake server with an SSH server, a host key and one app ("shop").
func migSys(t *testing.T) (*fakeSys, *AppEnv, map[string]ops.Handler) {
	t.Helper()
	f, env := sftpSys(t)
	createShop(t, env)
	env.RunInput = func(context.Context, string, string, ...string) (string, error) { return "", nil }
	var callsMu sync.Mutex // the two ends of a transfer run at the same time
	env.Stream = func(_ context.Context, stdin io.Reader, stdout io.Writer, _ []string, name string, args ...string) (string, error) {
		callsMu.Lock()
		f.calls = append(f.calls, name+" "+strings.Join(args, " "))
		callsMu.Unlock()
		if stdin != nil {
			_, _ = io.Copy(io.Discard, stdin)
		}
		return "", nil
	}
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/ssh"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/etc/ssh/ssh_host_ed25519_key.pub"), []byte(testPubKey(t)+" root@x\n"), 0o644)
	return f, env, MigrateActions(env)
}

func openPayload(t *testing.T, extra string) string {
	return `{"id":"` + testMigID + `","app":"shop","source_ip":"203.0.113.9","public_key":"` + testPubKey(t) + `","need_bytes":1000` + extra + `}`
}

func TestMigrateValidation(t *testing.T) {
	_, _, h := migSys(t)
	key := testPubKey(t)
	for name, c := range map[string][2]string{
		"bad id":         {"migrate.dest.open", `{"id":"../x","app":"shop","source_ip":"1.2.3.4","public_key":"` + key + `"}`},
		"bad app":        {"migrate.dest.open", `{"id":"` + testMigID + `","app":"../x","source_ip":"1.2.3.4","public_key":"` + key + `"}`},
		"bad ip":         {"migrate.dest.open", `{"id":"` + testMigID + `","app":"shop","source_ip":"1.2.3.4,0.0.0.0/0","public_key":"` + key + `"}`},
		"key opts":       {"migrate.dest.open", `{"id":"` + testMigID + `","app":"shop","source_ip":"1.2.3.4","public_key":"command=\"x\" ` + key + `"}`},
		"unknown":        {"migrate.dest.open", `{"id":"` + testMigID + `","app":"shop","source_ip":"1.2.3.4","public_key":"` + key + `","shell":true}`},
		"bad target":     {"migrate.source.send", `{"id":"` + testMigID + `","app":"shop","host":"a b","port":22,"user":"snmig-01j00000000000000000","host_key":"` + key + `"}`},
		"bad user":       {"migrate.source.send", `{"id":"` + testMigID + `","app":"shop","host":"1.2.3.4","port":22,"user":"root","host_key":"` + key + `"}`},
		"cr in host key": {"migrate.source.send", `{"id":"` + testMigID + `","app":"shop","host":"1.2.3.4","port":22,"user":"snmig-01j00000000000000000","host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA0\r00000000000000000000000000000000000000000"}`},
		"bad table":      {"migrate.source.send", `{"id":"` + testMigID + `","app":"shop","host":"1.2.3.4","port":22,"user":"snmig-01j00000000000000000","host_key":"` + key + `","skip_tables":["a; DROP"]}`},
	} {
		if _, err := h[c[0]](context.Background(), migOp(c[0], c[1])); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestMigrateDestOpenForcedCommand(t *testing.T) {
	f, env, h := migSys(t)
	out, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, `,"test":true`)))
	if err != nil {
		t.Fatal(err)
	}
	res := out.(map[string]any)
	if res["host_key"] == "" || res["user"] != migrateUser(testMigID) {
		t.Fatalf("result: %v", res)
	}
	user := migrateUser(testMigID)
	line := f.read(t, migrateKeyFile(user))
	for _, want := range []string{"restrict,", `from="203.0.113.9"`, `expiry-time="`, `command="ulimit -f`, "head -c", "tar -x -C /srv/apps/.migrate-" + testMigID} {
		if !strings.Contains(line, want) {
			t.Errorf("key line misses %q: %s", want, line)
		}
	}
	if strings.Contains(line, "PRIVATE") {
		t.Error("private key on the destination")
	}
	conf := f.read(t, migrateDropIn)
	for _, want := range []string{"Match User " + user, "PasswordAuthentication no", "AllowTcpForwarding no", "PermitTTY no", "AuthorizedKeysFile " + migrateKeysDir} {
		if !strings.Contains(conf, want) {
			t.Errorf("drop-in misses %q", want)
		}
	}
	// A second migration for the same app is refused while one is open.
	other := strings.Replace(openPayload(t, ""), testMigID, "01j00000000000000000000001", 1)
	if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", other)); err == nil {
		t.Error("second migration for the same app accepted")
	}
	if _, err := h["migrate.dest.close"](context.Background(), migOp("migrate.dest.close", `{"id":"`+testMigID+`"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(migrateKeyFile(user)) || f.exists(migrateStaging(testMigID)) || f.exists(migrateDropIn) {
		t.Error("left behind after close")
	}
	if f.users[user] {
		t.Error("temporary user not removed")
	}
	if len(env.migrateRecords()) != 0 {
		t.Error("record not removed")
	}
	if _, err := h["migrate.dest.close"](context.Background(), migOp("migrate.dest.close", `{"id":"`+testMigID+`"}`)); err != nil {
		t.Errorf("second close failed: %v", err)
	}
}

func TestMigrateKeyRemovedWhenOpenFails(t *testing.T) {
	f, env, h := migSys(t)
	f.fail = "sshd -t"
	if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, ""))); err == nil {
		t.Fatal("expected failure")
	}
	if f.exists(migrateKeyFile(migrateUser(testMigID))) || f.exists(migrateStaging(testMigID)) || f.users[migrateUser(testMigID)] {
		t.Error("left behind after a failed open")
	}
	_ = env
}

func TestMigrateDiskFull(t *testing.T) {
	_, _, h := migSys(t)
	huge := `,"need_bytes":1125899906842623`
	p := strings.Replace(openPayload(t, huge), `,"need_bytes":1000`, "", 1)
	if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", p)); err == nil || !strings.Contains(err.Error(), "disk space") {
		t.Fatalf("got %v", err)
	}
	out, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", strings.TrimSuffix(p, "}")+`,"test":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["fits"] != false {
		t.Error("test run should report it does not fit, not fail")
	}
}

func TestMigrateFinishCleansUpOnFailure(t *testing.T) {
	f, env, h := migSys(t)
	if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, ""))); err != nil {
		t.Fatal(err)
	}
	// The files never arrived, so finish fails; the login must still go.
	if _, err := h["migrate.dest.finish"](context.Background(), migOp("migrate.dest.finish", `{"id":"`+testMigID+`","app":"shop","files":true,"skip":false}`)); err == nil {
		t.Fatal("expected failure")
	}
	if f.exists(migrateKeyFile(migrateUser(testMigID))) || f.exists(migrateStaging(testMigID)) || len(env.migrateRecords()) != 0 || f.users[migrateUser(testMigID)] {
		t.Error("left behind after a failed finish")
	}
}

func TestSweepMigrations(t *testing.T) {
	f, env, h := migSys(t)
	if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, ""))); err != nil {
		t.Fatal(err)
	}
	SweepMigrations(context.Background(), env, time.Now())
	if !f.exists(migrateKeyFile(migrateUser(testMigID))) {
		t.Fatal("swept before expiry")
	}
	SweepMigrations(context.Background(), env, time.Now().Add(migrateTTL+time.Minute))
	if f.exists(migrateKeyFile(migrateUser(testMigID))) || len(env.migrateRecords()) != 0 {
		t.Error("expired migration not swept")
	}
}

func TestMigrateSourcePrepareAndSend(t *testing.T) {
	f, env, h := migSys(t)
	if err := os.WriteFile(filepath.Join(f.root, appsDir, "shop/public/index.php"), []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := h["migrate.source.prepare"](context.Background(), migOp("migrate.source.prepare", `{"id":"`+testMigID+`","app":"shop","files":true}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if !strings.HasPrefix(m["public_key"].(string), "ssh-ed25519 ") || m["files_bytes"].(int64) < 5 {
		t.Fatalf("prepare: %v", m)
	}
	key := filepath.Join(env.migrateSourceDir(testMigID), "id_key")
	if fi, err := os.Stat(key); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}

	hostKey := testPubKey(t)
	send := func(extra string) (any, error) {
		return h["migrate.source.send"](context.Background(), migOp("migrate.source.send",
			`{"id":"`+testMigID+`","app":"shop","files":true,"host":"198.51.100.2","port":22,"user":"`+migrateUser(testMigID)+`","host_key":"`+hostKey+`"`+extra+`}`))
	}
	// Host key pinning: the args and the known-hosts file.
	var seenKnown string
	base := env.Stream
	env.Stream = func(c context.Context, in io.Reader, o io.Writer, v []string, name string, args ...string) (string, error) {
		if name == "ssh" {
			for i, a := range args {
				if strings.HasPrefix(a, "UserKnownHostsFile=") {
					b, _ := os.ReadFile(strings.TrimPrefix(a, "UserKnownHostsFile="))
					seenKnown = string(b)
					_ = i
				}
			}
			joined := strings.Join(args, " ")
			for _, want := range []string{"StrictHostKeyChecking=yes", "BatchMode=yes", "IdentitiesOnly=yes", "-F /dev/null", "GlobalKnownHostsFile=/dev/null"} {
				if !strings.Contains(joined, want) {
					t.Errorf("ssh args miss %q", want)
				}
			}
		}
		return base(c, in, o, v, name, args...)
	}
	if _, err := send(`,"test":true`); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seenKnown, "servernest-migrate-destination "+hostKey) {
		t.Errorf("host key not pinned: %q", seenKnown)
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Error("one-time key left on the source")
	}
	// Used once: a second send has no key and is refused.
	if _, err := send(""); err == nil {
		t.Error("send without a prepared key accepted")
	}

	// Key removed on failure too, and files are read as the app user.
	if _, err := h["migrate.source.prepare"](context.Background(), migOp("migrate.source.prepare", `{"id":"`+testMigID+`","app":"shop","files":true}`)); err != nil {
		t.Fatal(err)
	}
	var tarArgs string
	env.Stream = func(_ context.Context, in io.Reader, _ io.Writer, _ []string, name string, args ...string) (string, error) {
		if name == "ssh" {
			if in != nil {
				_, _ = io.Copy(io.Discard, in)
			}
			return "Permission denied (publickey).", errors.New("exit 255")
		}
		tarArgs = name + " " + strings.Join(args, " ")
		return "", nil
	}
	_, err = send("")
	if err == nil || !strings.Contains(err.Error(), "refused the one-time login") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Error("one-time key left after a failed send")
	}
	if !strings.HasPrefix(tarArgs, "setpriv --reuid=") || !strings.Contains(tarArgs, "--exclude=./.servernest") {
		t.Errorf("tar not run as the app user: %s", tarArgs)
	}
}

func TestMigrateSourceReachabilityMessage(t *testing.T) {
	_, env, h := migSys(t)
	env.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("timeout") }
	if _, err := h["migrate.source.prepare"](context.Background(), migOp("migrate.source.prepare", `{"id":"`+testMigID+`","app":"shop","files":true}`)); err != nil {
		t.Fatal(err)
	}
	_, err := h["migrate.source.send"](context.Background(), migOp("migrate.source.send",
		`{"id":"`+testMigID+`","app":"shop","files":true,"test":true,"host":"198.51.100.2","port":22,"user":"`+migrateUser(testMigID)+`","host_key":"`+testPubKey(t)+`"}`))
	if err == nil || !strings.Contains(err.Error(), "could not connect") {
		t.Fatalf("got %v", err)
	}
}

func TestCleanStagingSymlinks(t *testing.T) {
	root := filepath.Join(t.TempDir(), "files")
	if err := os.MkdirAll(filepath.Join(root, "sub/deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(root, ".servernest"), 0o700)
	_ = os.WriteFile(filepath.Join(root, ".servernest/planted"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "sub/ok.txt"), []byte("x"), 0o4755)
	links := map[string]bool{ // true: stays
		"sub/abs":       false,
		"sub/escape":    false,
		"sub/fine":      true,
		"sub/deep/up":   true,
		"sub/tricky":    false, // ".." after a name
		"sub/deep/over": false, // climbs past the top
	}
	target := map[string]string{"sub/abs": "/etc/passwd", "sub/escape": "../../outside", "sub/fine": "ok.txt",
		"sub/deep/up": "../ok.txt", "sub/tricky": "deep/../../x", "sub/deep/over": "../../../y"}
	for n := range links {
		if err := os.Symlink(target[n], filepath.Join(root, n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(root, "sub/pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err := cleanStaging(root, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	for n, keep := range links {
		_, lerr := os.Lstat(filepath.Join(root, n))
		if keep && lerr != nil {
			t.Errorf("%s removed", n)
		}
		if !keep && lerr == nil {
			t.Errorf("%s kept", n)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "sub/pipe")); err == nil {
		t.Error("fifo kept")
	}
	if _, err := os.Lstat(filepath.Join(root, ".servernest")); err == nil {
		t.Error(".servernest kept")
	}
	if fi, _ := os.Stat(filepath.Join(root, "sub/ok.txt")); fi.Mode()&os.ModeSetuid != 0 {
		t.Error("setuid bit kept")
	}
	if removed < 5 {
		t.Errorf("removed %d", removed)
	}
}

func TestSafeLink(t *testing.T) {
	for _, c := range []struct {
		dir, link string
		ok        bool
	}{{"/r/a", "b", true}, {"/r/a", "../b", true}, {"/r", "./x/y", true}, {"/r/a", "/abs", false}, {"/r/a", "../../b", false}, {"/r/a", "x/../../y", false}, {"/r", "..", false}, {"/r/a", "", false}} {
		if got := safeLink("/r", c.dir, c.link); got != c.ok {
			t.Errorf("safeLink(%q,%q)=%v", c.dir, c.link, got)
		}
	}
}

func TestStripDefiners(t *testing.T) {
	in := "/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1 */;\n" +
		"CREATE DEFINER=`bob`@`%` PROCEDURE p() SELECT 1;\n" +
		"INSERT INTO `t` VALUES ('DEFINER=`a`@`b` stays in data');\n"
	r, w := io.Pipe()
	go stripDefiners(strings.NewReader(in), w)
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "`root`") || strings.Contains(s, "`bob`") {
		t.Errorf("definer kept: %s", s)
	}
	if !strings.Contains(s, "DEFINER=`a`@`b` stays") {
		t.Errorf("data changed: %s", s)
	}
}

func TestMigrateFinishImportsAsAppUser(t *testing.T) {
	f, env, h := migSys(t)
	if _, err := h["migrate.dest.open"](context.Background(), migOp("migrate.dest.open", openPayload(t, ""))); err != nil {
		t.Fatal(err)
	}
	// Data arrives through the fake: a dump plus the app's record and credentials.
	if err := os.WriteFile(filepath.Join(f.root, migrateStaging(testMigID), "database.sql"), []byte("CREATE TABLE t(i int);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(env.StateDir, "databases"), 0o700)
	_ = os.WriteFile(env.dbRecordPath("shop_db"), []byte(`{"name":"shop_db","app":"shop"}`), 0o600)
	password := "s3cret-value-not-in-argv"
	run := env.Run
	env.Run = func(c context.Context, name string, args ...string) (string, error) {
		if name == "setpriv" && strings.Contains(strings.Join(args, " "), "cat") {
			return "DB_PASSWORD=" + password + "\n", nil
		}
		return run(c, name, args...)
	}
	var seenEnv []string
	var argv string
	env.Stream = func(_ context.Context, in io.Reader, _ io.Writer, v []string, name string, args ...string) (string, error) {
		seenEnv, argv = v, name+" "+strings.Join(args, " ")
		if in != nil {
			_, _ = io.Copy(io.Discard, in)
		}
		return "", nil
	}
	if _, err := h["migrate.dest.finish"](context.Background(), migOp("migrate.dest.finish", `{"id":"`+testMigID+`","app":"shop","database":"shop_db"}`)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(argv, password) {
		t.Error("password in argv")
	}
	if !strings.Contains(strings.Join(seenEnv, " "), "MYSQL_PWD="+password) {
		t.Error("password not in env")
	}
	if !strings.Contains(argv, "--one-database") || !strings.HasPrefix(argv, "setpriv --reuid=") || !strings.Contains(argv, "shop_db") {
		t.Errorf("import args: %s", argv)
	}
}

// GNU tar exits with an error if --no-overwrite-dir is combined with either mode.
func TestTarModeArgs(t *testing.T) {
	for _, skip := range []bool{true, false} {
		if strings.Contains(strings.Join(tarModeArgs(skip), " "), "--no-overwrite-dir") {
			t.Errorf("skip=%v: flags tar refuses together", skip)
		}
	}
}

func TestDiskFreeWorksBeforeTheAppsFolderExists(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "srv"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (&AppEnv{Root: root}).diskFree(); err != nil {
		t.Fatalf("a new server has no apps folder: %v", err)
	}
}

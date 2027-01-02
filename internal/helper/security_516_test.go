// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

// outsideDir is a folder outside the app (think /etc) with files named like the ones the helper
// writes, so a followed link shows up as a changed mode, owner, content or file list.
type outsideDir struct {
	path string
	mode os.FileMode
	uid  uint32
	gid  uint32
	ents map[string]string
}

func newOutsideDir(t *testing.T) *outsideDir {
	t.Helper()
	d := &outsideDir{path: t.TempDir(), mode: 0o755, ents: map[string]string{}}
	for _, n := range []string{"database-shopdb.env", "redis.env", "memcached.env", "external-database.env", "passwd"} {
		d.ents[n] = "root-file " + n + "\n"
		if err := os.WriteFile(filepath.Join(d.path, n), []byte(d.ents[n]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(d.path, d.mode); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(d.path)
	if err != nil {
		t.Fatal(err)
	}
	d.uid, d.gid = st.Sys().(*syscall.Stat_t).Uid, st.Sys().(*syscall.Stat_t).Gid
	return d
}

func (d *outsideDir) check(t *testing.T, step string) {
	t.Helper()
	st, err := os.Stat(d.path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != d.mode {
		t.Errorf("%s: the outside folder's mode became %v, want %v", step, st.Mode().Perm(), d.mode)
	}
	if s := st.Sys().(*syscall.Stat_t); s.Uid != d.uid || s.Gid != d.gid {
		t.Errorf("%s: the outside folder's owner became %d:%d", step, s.Uid, s.Gid)
	}
	ents, err := os.ReadDir(d.path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	var want []string
	for n := range d.ents {
		want = append(want, n)
	}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("%s: the outside folder holds %v, want %v", step, names, want)
	}
	for n, c := range d.ents {
		if b, _ := os.ReadFile(filepath.Join(d.path, n)); string(b) != c {
			t.Errorf("%s: %s became %q", step, n, b)
		}
	}
}

// appWithPrivate makes the app "shop" with its home folder and returns its record.
func appWithPrivate(t *testing.T, f *fakeSys, e *AppEnv) appRecord {
	t.Helper()
	rec := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", SystemUser: "app-shop"}
	f.users["app-shop"] = true
	if err := os.MkdirAll(e.path(filepath.Join(appsDir, "shop", "public")), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := e.saveApp(rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

// A hacked website replaces .servernest with a link to a root folder. Every writer and remover of
// the app's private files must refuse, and leave the outside folder's mode, owner and files as
// they were (servernest.io#516, #520). Before the fix MkdirAll took the link, the path chmod made
// the folder 0700, the files were written into it and the removers deleted files in it.
func TestAppPrivateWritersRefuseSymlinkedFolder(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	rec := appWithPrivate(t, f, e)
	out := newOutsideDir(t)
	link := e.path(filepath.Join(appsDir, "shop", appPrivateDir))
	if err := os.Symlink(out.path, link); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"database credentials", func() error { return e.writeCredentials(rec, "shopdb", "shopdb", "pw", false) }},
		{"postgres credentials", func() error { return e.writeCredentials(rec, "shopdb", "shopdb", "pw", true) }},
		{"redis credentials", func() error { return e.writeRedisCredentials(rec, "pw") }},
		{"memcached info", func() error { return e.writeMemcachedInfo(rec) }},
		{"external database", func() error { return e.writeAppPrivate(rec, extDBFile("shop"), "DB_PASSWORD=x\n") }},
		{"external database remove", func() error {
			_, err := e.extDBRemove(ctx, &ops.Operation{Payload: []byte(`{"name":"shop"}`)})
			return err
		}},
		{"remove database file", func() error { return e.removeAppPrivate("shop", credFile("shop", "shopdb")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err == nil {
				t.Error("a .servernest link was accepted")
			}
			out.check(t, tc.name)
		})
	}
	// The removers that ignore errors must still not delete through the link.
	e.removeRedis(ctx, "shop")
	out.check(t, "removeRedis")
	e.removeMemcached(ctx, "shop")
	out.check(t, "removeMemcached")
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link itself was replaced or removed: %v", err)
	}
}

// A link inside the app's home (to its public folder) is refused too, and so is a .servernest
// that is a plain file: only a real directory is used.
func TestAppPrivateRefusesNonDirectory(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	rec := appWithPrivate(t, f, e)
	priv := e.path(filepath.Join(appsDir, "shop", appPrivateDir))
	if err := os.Symlink("public", priv); err != nil {
		t.Fatal(err)
	}
	if err := e.writeRedisCredentials(rec, "pw"); err == nil {
		t.Error("a .servernest link into the app's own folder was accepted")
	}
	if _, err := os.Lstat(e.path(filepath.Join(appsDir, "shop", "public", "redis.env"))); err == nil {
		t.Error("the file was written through the link")
	}
	_ = os.Remove(priv)
	if err := os.WriteFile(priv, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.writeMemcachedInfo(rec); err == nil {
		t.Error("a .servernest file was accepted as a folder")
	}
}

// The normal path still works: the folder is made 0700 for the app's user, each file is 0600,
// owned by the app's user, a regular file with the right content, and no temp file is left.
func TestAppPrivateWritesWithModeAndOwner(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	rec := appWithPrivate(t, f, e)
	dir := e.path(filepath.Join(appsDir, "shop", appPrivateDir))
	if err := e.writeCredentials(rec, "shopdb", "shopdb", "s3cret", false); err != nil {
		t.Fatal(err)
	}
	// An existing folder with loose modes gets 0700 again.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := e.writeRedisCredentials(rec, "rpw"); err != nil {
		t.Fatal(err)
	}
	if err := e.writeMemcachedInfo(rec); err != nil {
		t.Fatal(err)
	}
	if err := e.writeAppPrivate(rec, extDBFile("shop"), "DB_PASSWORD=x\n"); err != nil {
		t.Fatal(err)
	}
	// Writing again replaces the file.
	if err := e.writeCredentials(rec, "shopdb", "shopdb", "n3w", false); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("private folder: %v %v", st.Mode(), err)
	}
	uid, gid, _ := e.Lookup("app-shop")
	for name, want := range map[string]string{
		"database-shopdb.env":   "DB_PASSWORD=n3w\n",
		"redis.env":             "REDIS_PASSWORD=rpw\n",
		"memcached.env":         "MEMCACHED_PORT=0\n",
		"external-database.env": "DB_PASSWORD=x\n",
	} {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want a regular 0600 file", name, fi.Mode())
		}
		if s := fi.Sys().(*syscall.Stat_t); int(s.Uid) != uid || int(s.Gid) != gid {
			t.Errorf("%s: owner %d:%d, want %d:%d", name, s.Uid, s.Gid, uid, gid)
		}
		if b, _ := os.ReadFile(p); !strings.Contains(string(b), want) {
			t.Errorf("%s = %q, want it to contain %q", name, b, want)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, x := range ents {
		if strings.HasSuffix(x.Name(), ".tmp") {
			t.Errorf("temp file left: %s", x.Name())
		}
	}
	// Removing works through the same folder, and a missing file or folder is fine.
	if _, err := e.extDBRemove(context.Background(), &ops.Operation{Payload: []byte(`{"name":"shop"}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "external-database.env")); err == nil {
		t.Error("external-database.env was not removed")
	}
	if err := e.removeAppPrivate("shop", extDBFile("shop")); err != nil {
		t.Errorf("removing a missing file: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := e.removeAppPrivate("shop", extDBFile("shop")); err != nil {
		t.Errorf("removing from a missing folder: %v", err)
	}
}

func TestAppPrivateNameOnlyItsOwnFiles(t *testing.T) {
	for _, tc := range []struct {
		app, rel string
		ok       bool
	}{
		{"shop", credFile("shop", "shopdb"), true},
		{"shop", redisCredFile("shop"), true},
		{"shop", credFile("blog", "shopdb"), false},            // another app's folder
		{"shop", "/srv/apps/shop/.servernest/../x.env", false}, // not clean
		{"shop", "/srv/apps/shop/.servernest/sub/x.env", false},
		{"shop", "/srv/apps/shop/.servernest/.hidden", false},
		{"shop", "/srv/apps/shop/x.env", false},
		{"../shop", "/srv/apps/../shop/.servernest/x.env", false},
	} {
		if _, err := appPrivateName(tc.app, tc.rel); (err == nil) != tc.ok {
			t.Errorf("appPrivateName(%q, %q) err = %v, want ok=%v", tc.app, tc.rel, err, tc.ok)
		}
	}
}

// authd.pass is in a folder the wazuh group can write. A link planted there must not get another
// file overwritten on rotation, and its target's contents must never be copied into authd.pass
// (servernest.io#517).
func TestWazuhEnrolmentDoesNotFollowLinks(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["root"], f.users["wazuh"] = true, true
	mustWrite(t, e.path(wazuhAnalysisd), "")
	decoy := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(decoy, []byte("root:SECRET-HASH\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pass := e.path(wazuhPassFile)
	if err := os.MkdirAll(filepath.Dir(pass), 0o755); err != nil {
		t.Fatal(err)
	}
	plant := func() {
		_ = os.Remove(pass)
		if err := os.Symlink(decoy, pass); err != nil {
			t.Fatal(err)
		}
	}
	decoyOK := func(step string) {
		t.Helper()
		b, _ := os.ReadFile(decoy)
		fi, _ := os.Stat(decoy)
		if string(b) != "root:SECRET-HASH\n" || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: the decoy changed: %q %v", step, b, fi.Mode())
		}
	}
	plant()
	if err := e.wazuhSetEnrolment("new-pw"); err != nil {
		t.Fatal(err)
	}
	decoyOK("set")
	if fi, err := os.Lstat(pass); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Errorf("authd.pass is not a regular 0640 file: %v %v", fi.Mode(), err)
	}

	// Rotation with a failed restart puts the "old" file back: the link's target must not be
	// read and copied into authd.pass.
	plant()
	pub, _, err := box.GenerateKey(strings.NewReader(strings.Repeat("r", 64)))
	if err != nil {
		t.Fatal(err)
	}
	op := &ops.Operation{Payload: []byte(`{"reveal_key":"` + base64.StdEncoding.EncodeToString(pub[:]) + `"}`)}
	f.fail = "systemctl restart wazuh-manager"
	if _, err := e.wazuhEnrolRotate(context.Background(), op); err == nil {
		t.Fatal("a failed restart was reported as done")
	}
	decoyOK("rotate")
	if b, _ := os.ReadFile(pass); bytes.Contains(b, []byte("SECRET")) {
		t.Errorf("the link's target was copied into authd.pass: %q", b)
	}
}

// ossec.conf: a link to another file is neither read (its contents would end up in a file the
// wazuh group can read) nor written through (servernest.io#517).
func TestWazuhWebSyncDoesNotFollowLinkedConf(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	decoy := filepath.Join(t.TempDir(), "shadow")
	const secret = "<ossec_config>root:SECRET-HASH</ossec_config>\n"
	if err := os.WriteFile(decoy, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(s.root, wazuhConf)
	_ = os.Remove(conf)
	if err := os.Symlink(decoy, conf); err != nil {
		t.Fatal(err)
	}
	if err := s.env.wazuhWebSync(context.Background()); err == nil {
		t.Error("a linked ossec.conf was accepted")
	}
	if b, _ := os.ReadFile(decoy); string(b) != secret {
		t.Errorf("the decoy was written: %q", b)
	}
	if fi, err := os.Lstat(conf); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("ossec.conf was replaced: %v", err)
	}
}

// The normal ossec.conf write keeps a regular root:wazuh file with Wazuh's 0660 mode.
func TestWazuhWebSyncWritesFixedMode(t *testing.T) {
	s, _ := newWazuhWebSys(t)
	if err := s.env.wazuhWebSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(s.root, wazuhConf))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != wazuhConfMode {
		t.Fatalf("ossec.conf: %v %v, want a regular %v file", fi.Mode(), err, wazuhConfMode)
	}
	if !strings.Contains(s.conf(t), "servernest") {
		t.Errorf("the website block was not written: %q", s.conf(t))
	}
}

// Hardening reads its files without following a link either (servernest.io#517).
func TestWazuhHardenDoesNotFollowLinkedConf(t *testing.T) {
	_, e := hardenServer(t, "host: ['127.0.0.1']\nport: 55000\n")
	decoy := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(decoy, []byte("root:SECRET-HASH\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := e.path(wazuhAPIConf)
	_ = os.Remove(conf)
	if err := os.Symlink(decoy, conf); err != nil {
		t.Fatal(err)
	}
	if _, err := e.wazuhServerHarden(context.Background(), &ops.Operation{Payload: []byte(`{}`)}); err == nil {
		t.Error("a linked settings file was accepted")
	}
	if b, _ := os.ReadFile(decoy); string(b) != "root:SECRET-HASH\n" {
		t.Errorf("the decoy was written: %q", b)
	}
	if b, err := readRegularNoFollow(conf, 1<<20); err == nil && bytes.Contains(b, []byte("SECRET")) {
		t.Errorf("the link's target was copied into the settings file: %q", b)
	}
}

func TestReadRegularNoFollow(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	mustWrite(t, plain, "hello")
	if b, err := readRegularNoFollow(plain, 5); err != nil || string(b) != "hello" {
		t.Errorf("plain file: %q %v", b, err)
	}
	if _, err := readRegularNoFollow(plain, 4); err == nil {
		t.Error("a file over the cap was read (it must not be cut short)")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(plain, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(link, 100); err == nil {
		t.Error("a link was followed")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readRegularNoFollow(fifo, 100); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

// .htaccess is read through the app's home as an os.Root: a public folder that links out of the
// app, a linked .htaccess and a FIFO are all refused, and a FIFO never blocks (servernest.io#520).
func TestReadHtaccessStaysInApp(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	appWithPrivate(t, f, e)
	ht := e.path(filepath.Join(appsDir, "shop", "public", ".htaccess"))
	mustWrite(t, ht, "php_value x 1\n")
	if b, ok := e.readHtaccess("shop"); !ok || string(b) != "php_value x 1\n" {
		t.Fatalf("plain .htaccess: %q %v", b, ok)
	}

	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, ".htaccess"), "root-only\n")
	_ = os.Remove(ht)
	if err := os.Symlink(filepath.Join(outside, ".htaccess"), ht); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.readHtaccess("shop"); ok {
		t.Error("a linked .htaccess was read")
	}

	_ = os.Remove(ht)
	if err := syscall.Mkfifo(ht, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() { _, ok := e.readHtaccess("shop"); done <- ok }()
	select {
	case ok := <-done:
		if ok {
			t.Error("a FIFO was read as .htaccess")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO .htaccess blocked the read")
	}

	// The public folder itself linked out of the app's home.
	pub := e.path(filepath.Join(appsDir, "shop", "public"))
	if err := os.RemoveAll(pub); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, pub); err != nil {
		t.Fatal(err)
	}
	if b, ok := e.readHtaccess("shop"); ok {
		t.Errorf("a file outside the app was read through a linked public folder: %q", b)
	}
}

// sleeperPid reads the pid the test command prints and makes sure the sleeper is gone at the end.
func sleeperPid(t *testing.T, out string) int {
	t.Helper()
	f := strings.Fields(out)
	if len(f) == 0 {
		t.Fatalf("no pid in the output %q", out)
	}
	pid, err := strconv.Atoi(f[len(f)-1])
	if err != nil || pid <= 1 {
		t.Fatalf("no pid in the output %q", out)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	return pid
}

// gone waits a moment for a killed process to disappear.
func gone(pid int) bool {
	for i := 0; i < 40; i++ {
		if syscall.Kill(pid, 0) != nil {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// A command that leaves a child holding its output must not hold the helper: when the context
// ends, the whole process group is killed and the pipes are closed (servernest.io#520). Before,
// Wait kept waiting for the grandchild's stdout until it ended (here: 10 minutes).
func TestExecWrappersKillProcessGroup(t *testing.T) {
	args := []string{"-c", "sleep 600 & echo $! >&2; echo $!"}
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context) (string, error)
	}{
		{"SystemExec", func(ctx context.Context) (string, error) { return SystemExec(ctx, "/bin/sh", args...) }},
		{"SystemExecInput", func(ctx context.Context) (string, error) { return SystemExecInput(ctx, "", "/bin/sh", args...) }},
		{"SystemExecLarge", func(ctx context.Context) (string, error) { return SystemExecLarge(ctx, "/bin/sh", args...) }},
		{"SystemExecEnv", func(ctx context.Context) (string, error) { return SystemExecEnv(ctx, nil, "/bin/sh", args...) }},
		{"SystemExecStdin", func(ctx context.Context) (string, error) {
			return SystemExecStdin(ctx, nil, strings.NewReader(""), "/bin/sh", args...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			start := time.Now()
			type res struct {
				out string
				err error
			}
			done := make(chan res, 1)
			go func() { out, err := tc.run(ctx); done <- res{out, err} }()
			select {
			case r := <-done:
				if r.err == nil {
					t.Error("a command stopped by its timeout was reported as done")
				}
				if d := time.Since(start); d > 5*time.Second {
					t.Errorf("returned after %v, want within a few seconds", d)
				}
				if pid := sleeperPid(t, r.out); !gone(pid) {
					t.Errorf("the child it left behind (pid %d) still runs", pid)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the command held the helper past its timeout")
			}
		})
	}
}

// A grandchild that keeps stdout open after its parent exited normally is cut off by WaitDelay,
// even before the context ends.
func TestExecWrapperGrandchildAfterExit(t *testing.T) {
	t.Parallel()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	done := make(chan string, 1)
	go func() {
		out, _ := SystemExec(ctx, "/bin/sh", "-c", "sleep 600 & echo $!")
		done <- out
	}()
	select {
	case out := <-done:
		sleeperPid(t, out)
		if d := time.Since(start); d > execWaitDelay+5*time.Second {
			t.Errorf("returned after %v", d)
		}
	case <-time.After(execWaitDelay + 20*time.Second):
		t.Fatal("a grandchild holding stdout held the helper")
	}
}

// Output is capped while it is read, keeping the end (SystemExec) or the start (SystemExecLarge).
func TestTailBufferKeepsTheEnd(t *testing.T) {
	tb := &tailBuffer{max: 8}
	for i := 0; i < 1000; i++ {
		_, _ = tb.Write([]byte("abcdefg\n"))
		if len(tb.b) > 2*tb.max {
			t.Fatalf("buffer grew to %d bytes", len(tb.b))
		}
	}
	_, _ = tb.Write([]byte("0123456789END"))
	if got := tb.String(); got != "56789END" {
		t.Errorf("tail = %q, want %q", got, "56789END")
	}
	tb2 := &tailBuffer{max: 8}
	_, _ = tb2.Write([]byte("abc"))
	_, _ = tb2.Write([]byte("defghij"))
	if got := tb2.String(); got != "cdefghij" {
		t.Errorf("tail = %q, want %q", got, "cdefghij")
	}
}

// security.patch goes through the same strict decode as every other op: a repeated key or a key in
// another case is refused, since encoding/json would quietly take the last or match any case
// (servernest.io#520).
func TestPatchPayloadIsStrict(t *testing.T) {
	if _, err := parsePatchPayload([]byte(phpFix)); err != nil {
		t.Fatalf("a good payload was refused: %v", err)
	}
	for _, raw := range []string{
		`{"software":"php","software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}]}`,
		`{"Software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"Name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","fixed":"9.9","compare":"upstream"}]}`,
	} {
		if _, err := parsePatchPayload([]byte(raw)); err == nil {
			t.Errorf("payload %s accepted", raw)
		}
	}
}

// pg_hba.conf and pg_ident.conf get their postgres owner on the open temp file, and a link planted
// in the postgres-owned folder is replaced, not followed (servernest.io#520).
func TestWritePGAccessNoFollowAndOwner(t *testing.T) {
	f, e := newFakeSys(t, false, false)
	f.users["postgres"] = true
	dir := e.path(pgConfDir("17"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(t.TempDir(), "shadow")
	mustWrite(t, decoy, "root:SECRET-HASH\n")
	if err := os.Symlink(decoy, filepath.Join(dir, "pg_hba.conf")); err != nil {
		t.Fatal(err)
	}
	if err := e.writePGAccess("17"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(decoy); string(b) != "root:SECRET-HASH\n" {
		t.Errorf("the decoy was written: %q", b)
	}
	uid, gid, _ := e.Lookup("postgres")
	for _, n := range []string{"pg_hba.conf", "pg_ident.conf"} {
		fi, err := os.Lstat(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode %v, want a regular 0640 file", n, fi.Mode())
		}
		if s := fi.Sys().(*syscall.Stat_t); int(s.Uid) != uid || int(s.Gid) != gid {
			t.Errorf("%s: owner %d:%d", n, s.Uid, s.Gid)
		}
	}
}

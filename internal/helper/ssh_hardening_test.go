// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"servernest.io/agent/internal/ops"
)

const sshTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGQYiYk4cOykCvJhl9PjtMxmXeFWJ4IB5cGz3WzlYqi1 me@test"

// sshSys is a fake server with sshd, an admin with a key and sudo.
type sshSys struct {
	*fakeSys
	env      *AppEnv
	scan     sshScan
	t        string // sshd -T output, adjusted by the test
	testFail bool   // sshd -t fails
	failOn   map[string]bool
	bannerUp bool
}

func newSSHSys(t *testing.T) *sshSys {
	t.Helper()
	f, env := newFakeSys(t, false, false)
	s := &sshSys{fakeSys: f, env: env, failOn: map[string]bool{}, bannerUp: true,
		t:    "port 22\npermitrootlogin prohibit-password\npasswordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\nstrictmodes yes\nauthorizedkeysfile .ssh/authorized_keys\n",
		scan: sshScan{Accounts: []sshAccount{{Name: "root", HasKey: true}, {Name: "ops", UID: 1000, HasKey: true, Sudo: true, SudoNoPassword: true}, {Name: "plain", UID: 1001}}}}
	bin := filepath.Join(f.root, "/usr/sbin/sshd")
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	_ = os.WriteFile(bin, nil, 0o755)
	_ = os.MkdirAll(filepath.Join(f.root, sshDropDir), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, sshMainConf), []byte("# top\nInclude /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n"), 0o644)
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		f.calls = append(f.calls, c)
		if s.failOn[c] {
			return "test failure", errors.New("exit 1")
		}
		switch {
		case c == "sshd -t":
			if s.testFail {
				return "line 1: bad", errors.New("exit 255")
			}
		case c == "sshd -T":
			out := s.t
			if b, err := os.ReadFile(filepath.Join(f.root, sshHardenConf)); err == nil {
				if strings.Contains(string(b), "PasswordAuthentication no") {
					out = strings.Replace(out, "passwordauthentication yes", "passwordauthentication no", 1)
				}
				if strings.Contains(string(b), "PermitRootLogin no") {
					out = strings.Replace(out, "permitrootlogin prohibit-password", "permitrootlogin no", 1)
				}
			}
			return out, nil
		case strings.HasPrefix(c, "systemd-run --pipe"):
			b, _ := json.Marshal(s.scan)
			return string(b) + "\n", nil
		case c == "systemctl is-active ssh.service":
			return "active\n", nil
		}
		return "", nil
	}
	env.Run, env.RunLarge = run, run
	env.Dial = func(_ context.Context, _, _ string) (net.Conn, error) {
		if !s.bannerUp {
			return nil, errors.New("refused")
		}
		c1, c2 := net.Pipe()
		go func() { _, _ = c2.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n")); c2.Close() }()
		return c1, nil
	}
	s.env = env
	return s
}

func sshOp(id, payload string) *ops.Operation {
	return &ops.Operation{ID: id, Type: "ssh.set", Payload: json.RawMessage(payload)}
}

func sshSetOut(t *testing.T, s *sshSys, id, payload string) map[string]any {
	t.Helper()
	out, err := SSHHardeningActions(s.env)["ssh.set"](context.Background(), sshOp(id, payload))
	if err != nil {
		t.Fatal(err)
	}
	return out.(map[string]any)
}

func TestSSHConfigGeneration(t *testing.T) {
	c := sshHardenConfig(sshSettings{DisablePassword: true, DisableRoot: true})
	if !strings.Contains(c, "PasswordAuthentication no\n") || !strings.Contains(c, "KbdInteractiveAuthentication no\n") || !strings.Contains(c, "PermitRootLogin no\n") {
		t.Errorf("config:\n%s", c)
	}
	if c := sshHardenConfig(sshSettings{DisableRoot: true}); strings.Contains(c, "PasswordAuthentication") {
		t.Errorf("only root off:\n%s", c)
	}
	if c := sshHardenConfig(sshSettings{DisablePassword: true}); strings.Contains(c, "PermitRootLogin") {
		t.Errorf("only passwords off:\n%s", c)
	}
	if sshHardenConfig(sshSettings{}) != "" {
		t.Error("nothing wanted means no file")
	}
}

func TestSSHIncludeAndEarlierFiles(t *testing.T) {
	for _, tc := range []struct {
		conf   string
		inc    bool
		before int
	}{
		{"# c\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n", true, 0},
		{"PermitRootLogin yes\nInclude /etc/ssh/sshd_config.d/*.conf\n", true, 1},
		{"Port 22\n", false, 0},
		{"Match all\nInclude /etc/ssh/sshd_config.d/*.conf\n", false, 0},
	} {
		inc, before := sshIncludeState(tc.conf)
		if inc != tc.inc || len(before) != tc.before {
			t.Errorf("%q: %v %v", tc.conf, inc, before)
		}
	}
	s := newSSHSys(t)
	_ = os.WriteFile(filepath.Join(s.root, sshDropDir, "00-early.conf"), []byte("PasswordAuthentication yes\n"), 0o644)
	_ = os.WriteFile(filepath.Join(s.root, sshDropDir, "50-cloud-init.conf"), []byte("PasswordAuthentication yes\n"), 0o644)
	if got := s.env.sshEarlierFiles(); !slices.Equal(got, []string{"00-early.conf"}) {
		t.Errorf("earlier %v", got)
	}
	_, err := SSHHardeningActions(s.env)["ssh.set"](context.Background(), sshOp("op_1", `{"disable_password":true,"disable_root":false,"key_tested":true}`))
	if err == nil || !strings.Contains(err.Error(), "00-early.conf") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.root, sshHardenConf)); err == nil {
		t.Error("file written although an earlier file wins")
	}
}

func TestSSHLockoutChecks(t *testing.T) {
	eff := sshParseT("permitrootlogin prohibit-password\npubkeyauthentication yes\n")
	admin := sshAccount{Name: "ops", UID: 1000, HasKey: true, Sudo: true, SudoNoPassword: true}
	root := sshAccount{Name: "root", HasKey: true}
	cases := []struct {
		name string
		want sshSettings
		eff  sshEffective
		acc  []sshAccount
		ok   bool
	}{
		{"passwords off with an admin key", sshSettings{DisablePassword: true}, eff, []sshAccount{admin}, true},
		{"passwords off with only a root key", sshSettings{DisablePassword: true}, eff, []sshAccount{root}, true},
		{"passwords off, root key, but root barred", sshSettings{DisablePassword: true, DisableRoot: true}, eff, []sshAccount{root}, false},
		{"passwords off with no keys", sshSettings{DisablePassword: true}, eff, []sshAccount{{Name: "ops", UID: 1000}}, false},
		{"root off with a real admin", sshSettings{DisableRoot: true}, eff, []sshAccount{root, admin}, true},
		{"root off with only a root key", sshSettings{DisableRoot: true}, eff, []sshAccount{root}, false},
		{"root off, user has a key but no sudo", sshSettings{DisableRoot: true}, eff, []sshAccount{root, {Name: "dev", UID: 1001, HasKey: true}}, false},
		{"root off, sudo but no key", sshSettings{DisableRoot: true}, eff, []sshAccount{root, {Name: "dev", UID: 1001, Sudo: true, PasswordUsable: true}}, false},
		{"root off, sudo needs a password that does not exist", sshSettings{DisableRoot: true}, eff, []sshAccount{{Name: "dev", UID: 1001, HasKey: true, Sudo: true, Locked: true}}, false},
		{"root off, sudo with a real password", sshSettings{DisableRoot: true}, eff, []sshAccount{{Name: "dev", UID: 1001, HasKey: true, Sudo: true, PasswordUsable: true}}, true},
		{"key logins disabled", sshSettings{DisablePassword: true}, sshParseT("pubkeyauthentication no\n"), []sshAccount{admin}, false},
		{"two-step auth needs more than a key", sshSettings{DisablePassword: true}, sshParseT("authenticationmethods publickey,password\n"), []sshAccount{admin}, false},
		{"AllowUsers leaves out the admin", sshSettings{DisableRoot: true}, sshParseT("allowusers someone\n"), []sshAccount{admin}, false},
		{"DenyUsers bars the admin", sshSettings{DisableRoot: true}, sshParseT("denyusers ops\n"), []sshAccount{admin}, false},
		{"root key when root login already barred", sshSettings{DisablePassword: true}, sshParseT("permitrootlogin no\n"), []sshAccount{root}, false},
		{"nothing wanted is always fine", sshSettings{}, eff, nil, true},
	}
	for _, c := range cases {
		err := sshLockoutCheck(c.want, c.eff, c.acc)
		if (err == nil) != c.ok {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
}

func TestSSHParseSudo(t *testing.T) {
	yes, nopass := sshParseSudo("User ops may run the following commands on x:\n    (ALL : ALL) NOPASSWD: ALL\n")
	if !yes || !nopass {
		t.Error("full nopasswd")
	}
	if yes, np := sshParseSudo("    (ALL : ALL) ALL\n"); !yes || np {
		t.Error("full with password")
	}
	if yes, _ := sshParseSudo("    (ALL) /usr/bin/apt\n"); yes {
		t.Error("one tool is not full sudo")
	}
	if yes, _ := sshParseSudo("User x is not allowed to run sudo on host.\n"); yes {
		t.Error("not allowed")
	}
}

func TestSSHScanAccounts(t *testing.T) {
	s := newSSHSys(t)
	uid := os.Getuid()
	home := "/home/ops"
	writeKey := func(file, body string, mode os.FileMode) {
		f := filepath.Join(s.root, file)
		_ = os.MkdirAll(filepath.Dir(f), 0o755)
		_ = os.WriteFile(f, []byte(body), mode)
		_ = os.Chmod(f, mode)
	}
	writeKey(home+"/.ssh/authorized_keys", "# comment\n"+sshTestKey+"\n", 0o600)
	writeKey("/home/forced/.ssh/authorized_keys", `command="echo no" `+sshTestKey+"\n", 0o600)
	writeKey("/home/loose/.ssh/authorized_keys", sshTestKey+"\n", 0o666)
	writeKey("/home/app-shop/.ssh/authorized_keys", sshTestKey+"\n", 0o600)
	writeKey("/etc/passwd", strings.Join([]string{
		"ops:x:" + strconv.Itoa(uid) + ":" + strconv.Itoa(uid) + "::" + home + ":/bin/bash",
		"forced:x:1002:1002::/home/forced:/bin/bash",
		"loose:x:" + strconv.Itoa(uid) + ":" + strconv.Itoa(uid) + "::/home/loose:/bin/bash",
		"app-shop:x:1005:1005::/home/app-shop:/bin/bash",
		"nolog:x:1006:1006::/home/nolog:/usr/sbin/nologin",
		"www-data:x:33:33::/var/www:/bin/bash",
	}, "\n")+"\n", 0o644)
	writeKey("/etc/shadow", "ops:!:19000:0:99999:7:::\nforced:$y$hash:19000:0:99999:7:::\n", 0o600)
	writeKey("/etc/group", "sudo:x:27:ops\n", 0o644)
	sudoRun := s.env.Run
	s.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "sudo" {
			return "    (ALL : ALL) NOPASSWD: ALL\n", nil
		}
		return sudoRun(ctx, name, args...)
	}
	scan, err := s.env.ScanSSHAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]sshAccount{}
	for _, a := range scan.Accounts {
		byName[a.Name] = a
	}
	if _, ok := byName["app-shop"]; ok {
		t.Error("app accounts are not logins")
	}
	if _, ok := byName["nolog"]; ok {
		t.Error("nologin accounts are not logins")
	}
	if _, ok := byName["www-data"]; ok {
		t.Error("system accounts are not logins")
	}
	if a := byName["ops"]; !a.HasKey || !a.Sudo || !a.SudoNoPassword || !a.Locked || !slices.Contains(a.Groups, "sudo") {
		t.Errorf("ops %+v", a)
	}
	if byName["forced"].HasKey {
		t.Error("a key with a forced command must not count")
	}
	if byName["loose"].HasKey {
		t.Error("a world-writable key file is ignored by sshd and must not count")
	}
}

func TestSSHApplyConfirmAndNoLockout(t *testing.T) {
	s := newSSHSys(t)
	h := SSHHardeningActions(s.env)
	ctx := context.Background()
	if _, err := h["ssh.set"](ctx, sshOp("op_0", `{"disable_password":true,"disable_root":false,"key_tested":false}`)); err == nil || !strings.Contains(err.Error(), "tested") {
		t.Fatalf("no tick accepted: %v", err)
	}
	m := sshSetOut(t, s, "op_1", `{"disable_password":true,"disable_root":false,"key_tested":true}`)
	token, _ := m["confirm_token"].(string)
	if token == "" {
		t.Fatalf("out %v", m)
	}
	calls := strings.Join(s.calls, "\n")
	for _, want := range []string{"--unit=" + sshUndoUnit, "sshd -t", "systemctl reload ssh.service"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "restart ssh") {
		t.Error("restart used")
	}
	if strings.Index(calls, "--unit="+sshUndoUnit) > strings.Index(calls, "sshd -t") {
		t.Error("the undo must be armed before the check")
	}
	conf := s.read(t, sshHardenConf)
	if !strings.Contains(conf, "PasswordAuthentication no") {
		t.Errorf("config:\n%s", conf)
	}
	// A wrong token keeps nothing.
	if _, err := s.env.ConfirmChange(ctx, "op_1", strings.Repeat("a", 64)); err == nil {
		t.Error("wrong token")
	}
	// The gateway check passed but sshd stopped answering: not confirmed.
	s.bannerUp = false
	if _, err := s.env.ConfirmChange(ctx, "op_1", token); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("no sshd accepted: %v", err)
	}
	s.bannerUp = true
	if _, err := s.env.ConfirmChange(ctx, "op_1", token); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "systemctl stop "+sshUndoUnit+".timer") || !s.env.sshSaved().DisablePassword {
		t.Error("confirm did not stop the undo or save")
	}
	if err := s.env.SSHUndo(ctx, "late"); err != nil || s.read(t, sshHardenConf) != conf {
		t.Error("an undo after the confirm must do nothing")
	}
	// Same settings again: nothing to do, no tick needed.
	if m := sshSetOut(t, s, "op_2", `{"disable_password":true,"disable_root":false,"key_tested":false}`); m["changed"] != false {
		t.Errorf("out %v", m)
	}
	// Turning everything back on removes the file and needs no key checks.
	s.scan = sshScan{}
	if _, err := h["ssh.set"](ctx, sshOp("op_3", `{"disable_password":false,"disable_root":false,"key_tested":false}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, sshHardenConf)); err == nil {
		t.Error("file should be gone")
	}
}

func TestSSHUndoRestoresOldFile(t *testing.T) {
	s := newSSHSys(t)
	old := "PermitRootLogin yes\n"
	_ = os.WriteFile(filepath.Join(s.root, sshHardenConf), []byte(old), 0o644)
	sshSetOut(t, s, "op_1", `{"disable_password":true,"disable_root":false,"key_tested":true}`)
	if err := s.env.SSHUndo(context.Background(), "timer"); err != nil {
		t.Fatal(err)
	}
	if s.read(t, sshHardenConf) != old {
		t.Error("old file not restored")
	}
	last := s.calls[len(s.calls)-1]
	if last != "systemctl reload ssh.service" {
		t.Errorf("last call %q", last)
	}
	if _, err := os.Stat(s.env.sshPlanFile()); err == nil {
		t.Error("plan not cleared")
	}
	if b, err := os.ReadFile(s.env.sshLastUndo()); err != nil || !strings.Contains(string(b), "timer") {
		t.Errorf("last undo %s %v", b, err)
	}
	if s.env.sshSaved().DisablePassword {
		t.Error("the undone setting must not be saved")
	}
}

func TestSSHUndoWhenThereWasNoFile(t *testing.T) {
	s := newSSHSys(t)
	sshSetOut(t, s, "op_1", `{"disable_password":false,"disable_root":true,"key_tested":true}`)
	if err := s.env.SSHUndo(context.Background(), "restart"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, sshHardenConf)); err == nil {
		t.Error("should be gone")
	}
}

func TestSSHBadConfigNeverReloads(t *testing.T) {
	s := newSSHSys(t)
	s.testFail = true
	h := SSHHardeningActions(s.env)
	_, err := h["ssh.set"](context.Background(), sshOp("op_1", `{"disable_password":true,"disable_root":false,"key_tested":true}`))
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("got %v", err)
	}
	if slices.Contains(s.calls, "systemctl reload ssh.service") {
		t.Error("reloaded a bad config")
	}
	if _, err := os.Stat(filepath.Join(s.root, sshHardenConf)); err == nil {
		t.Error("kept a bad config")
	}
	if _, err := os.Stat(s.env.sshPlanFile()); err == nil {
		t.Error("plan left behind")
	}
}

func TestSSHOverrideRollsBack(t *testing.T) {
	s := newSSHSys(t)
	s.t = "port 22\npermitrootlogin prohibit-password\npasswordauthentication yes\npubkeyauthentication yes\n"
	saved := s.env.RunLarge
	wrapped := func(ctx context.Context, name string, args ...string) (string, error) {
		if name+" "+strings.Join(args, " ") == "sshd -T" {
			return s.t, nil // sshd keeps reporting "yes": something else wins
		}
		return saved(ctx, name, args...)
	}
	s.env.RunLarge = wrapped
	_, err := SSHHardeningActions(s.env)["ssh.set"](context.Background(), sshOp("op_1", `{"disable_password":true,"disable_root":false,"key_tested":true}`))
	if err == nil || !strings.Contains(err.Error(), "overrides") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.root, sshHardenConf)); err == nil {
		t.Error("kept a file that did not take effect")
	}
	if slices.Contains(s.calls, "systemctl reload ssh.service") {
		t.Error("reloaded")
	}
}

func TestSSHLockoutRefusedChangesNothing(t *testing.T) {
	s := newSSHSys(t)
	s.scan = sshScan{Accounts: []sshAccount{{Name: "root", HasKey: true}}}
	_, err := SSHHardeningActions(s.env)["ssh.set"](context.Background(), sshOp("op_1", `{"disable_password":false,"disable_root":true,"key_tested":true}`))
	if err == nil || !strings.Contains(err.Error(), "lock you out") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.root, sshHardenConf)); err == nil {
		t.Error("file written")
	}
	if slices.ContainsFunc(s.calls, func(c string) bool { return strings.Contains(c, "--unit="+sshUndoUnit) }) {
		t.Error("undo armed for a refused change")
	}
}

func TestSSHStatus(t *testing.T) {
	s := newSSHSys(t)
	st := s.env.sshStatus(context.Background())
	if st["password_login"] != true || st["root_login"] != "prohibit-password" || st["include_ok"] != true || st["pending"] != false {
		t.Errorf("status %v", st)
	}
	acc := st["accounts"].([]map[string]any)
	if len(acc) != 3 || acc[1]["name"] != "ops" || acc[1]["has_key"] != true {
		t.Errorf("accounts %v", acc)
	}
	for _, a := range acc {
		if _, ok := a["password_usable"]; ok {
			t.Error("password details must stay on the server")
		}
	}
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), "AAAAC3") {
		t.Error("keys must not leave the server")
	}
}

func TestSSHListenAddrs(t *testing.T) {
	got := sshListenAddrs(sshParseT("port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\nlistenaddress 10.0.0.5:22\n"))
	if !slices.Equal(got, []string{"127.0.0.1:2222", "[::1]:2222", "10.0.0.5:22"}) {
		t.Errorf("addrs %v", got)
	}
	if got := sshListenAddrs(sshParseT("port 22\n")); !slices.Equal(got, []string{"127.0.0.1:22"}) {
		t.Errorf("addrs %v", got)
	}
}

// openSUSE ships sshd_config in /usr/etc; /etc only wins when it exists.
func TestSSHMainFileVendorFallback(t *testing.T) {
	s := newSSHSys(t)
	if got := s.env.sshMainFile(); got != filepath.Join(s.root, sshMainConf) {
		t.Fatalf("with /etc file: %s", got)
	}
	_ = os.Remove(filepath.Join(s.root, sshMainConf))
	if got := s.env.sshMainFile(); got != filepath.Join(s.root, sshMainConf) {
		t.Fatalf("with neither file it should stay on /etc: %s", got)
	}
	vendor := filepath.Join(s.root, sshVendorConf)
	_ = os.MkdirAll(filepath.Dir(vendor), 0o755)
	_ = os.WriteFile(vendor, []byte("Include /etc/ssh/sshd_config.d/*.conf\nInclude /usr/etc/ssh/sshd_config.d/*.conf\n"), 0o640)
	if got := s.env.sshMainFile(); got != vendor {
		t.Fatalf("vendor file not used: %s", got)
	}
	st := s.env.sshStatus(context.Background())
	if st["include_ok"] != true {
		t.Fatalf("include_ok = %v, warnings %v", st["include_ok"], st["warnings"])
	}
}

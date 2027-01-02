// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shellSys(t *testing.T) (*fakeSys, *AppEnv) {
	f, env := sftpSys(t)
	_ = os.MkdirAll(filepath.Join(f.root, "/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, loginShell), nil, 0o755)
	createShop(t, env)
	return f, env
}

func shellDo(env *AppEnv, typ, payload string) (any, error) {
	return SFTPActions(env)[typ](context.Background(), phpOp(typ, payload))
}

const shopPayload = `{"name":"shop"}`

func TestShellOnAndOff(t *testing.T) {
	f, env := shellSys(t)
	if _, err := SFTPActions(env)["app.sftp.key.add"](context.Background(), phpOp("app.sftp.key.add",
		`{"name":"shop","id":"abcdefghij12","label":"Anna","key":"`+testPubKey(t)+`"}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"name":"shop","shell":"/bin/sh"}`, `{"name":"../x"}`, `{"name":"nope"}`} {
		if _, err := shellDo(env, "app.shell.enable", bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}

	f.calls = nil
	out, err := shellDo(env, "app.shell.enable", shopPayload)
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["shell"] != true {
		t.Fatalf("out %v", out)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "usermod --shell /bin/bash app-shop") {
		t.Fatalf("calls %v", f.calls)
	}
	if kf := f.read(t, sftpKeyFile("app-shop")); !strings.Contains(kf, "\nrestrict,pty ssh-ed25519 ") {
		t.Fatalf("key file %q", kf)
	}
	conf := f.read(t, sshdDropIn)
	block := "Match User app-shop\n\tForceCommand none\n\tChrootDirectory none\n\tPermitTTY yes\n"
	i, j := strings.Index(conf, block), strings.Index(conf, "\tChrootDirectory /srv/apps\n")
	if i < 0 || j < 0 || i > j {
		t.Fatalf("shell block must come before the shared one:\n%s", conf)
	}
	shared := strings.Index(conf, "\tAuthorizedKeysFile ")
	if strings.Contains(conf, "-d /shop") {
		t.Fatal("SFTP start folder would win over ForceCommand none")
	}
	// What must stay locked comes only from the shared block, and the shell block must not loosen it.
	for _, want := range []string{"\tAuthorizedKeysFile /etc/servernest-sftp/keys/%u\n", "\tPasswordAuthentication no\n",
		"\tKbdInteractiveAuthentication no\n", "\tAllowTcpForwarding no\n", "\tAllowAgentForwarding no\n", "\tX11Forwarding no\n", "\tPermitTunnel no\n"} {
		if !strings.Contains(conf[shared:], want) || strings.Contains(conf[i:shared], strings.Fields(want)[0]) {
			t.Errorf("%q not as required", want)
		}
	}
	if rec, _ := env.readApp("shop"); !rec.Shell {
		t.Fatal("record not saved")
	}

	// The status check rewrites the drop-in and must keep the shell block.
	if _, err := shellDo(env, "app.sftp.status", shopPayload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read(t, sshdDropIn), block) {
		t.Fatal("status lost the shell block")
	}

	f.calls = nil
	if out, err = shellDo(env, "app.shell.disable", shopPayload); err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["shell"] != false {
		t.Fatalf("out %v", out)
	}
	conf = f.read(t, sshdDropIn)
	if strings.Contains(conf, "ForceCommand none") || strings.Contains(conf, "PermitTTY yes") || !strings.Contains(conf, "ForceCommand internal-sftp -u 0027 -d /shop") {
		t.Fatalf("drop-in after off:\n%s", conf)
	}
	if kf := f.read(t, sftpKeyFile("app-shop")); strings.Contains(kf, "pty") || !strings.Contains(kf, "\nrestrict ssh-ed25519 ") {
		t.Fatalf("key file %q", kf)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"usermod --shell /usr/sbin/nologin app-shop", "loginctl terminate-user app-shop",
		"pkill -KILL -u app-shop -x sshd-session", "crontab -r -u app-shop"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing call %q in\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "pkill -KILL -u app-shop\n") {
		t.Error("must not kill PHP workers")
	}
	if a, b := strings.Index(calls, "usermod"), strings.Index(calls, "terminate-user"); a > b {
		t.Error("sessions must end after the login is closed")
	}
}

func TestShellEnableRollsBack(t *testing.T) {
	f, env := shellSys(t)
	before := f.read(t, sshdDropIn)
	f.fail = "sshd -t"
	f.calls = nil
	if _, err := shellDo(env, "app.shell.enable", shopPayload); err == nil {
		t.Fatal("accepted although sshd -t failed")
	}
	f.fail = ""
	if f.read(t, sshdDropIn) != before {
		t.Fatal("drop-in not restored")
	}
	if rec, _ := env.readApp("shop"); rec.Shell {
		t.Fatal("record not restored")
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "usermod --shell /usr/sbin/nologin app-shop") {
		t.Fatal("login shell not restored")
	}
}

func TestShellDisableFailsClosed(t *testing.T) {
	f, env := shellSys(t)
	if _, err := shellDo(env, "app.shell.enable", shopPayload); err != nil {
		t.Fatal(err)
	}
	f.fail = "sshd -t"
	f.calls = nil
	if _, err := shellDo(env, "app.shell.disable", shopPayload); err == nil {
		t.Fatal("error must be reported")
	}
	f.fail = ""
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"usermod --shell /usr/sbin/nologin app-shop", "loginctl terminate-user app-shop"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing call %q", want)
		}
	}
	if rec, _ := env.readApp("shop"); rec.Shell {
		t.Fatal("record still on")
	}
	// Running it again finishes the job.
	if _, err := shellDo(env, "app.shell.disable", shopPayload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.read(t, sshdDropIn), "ForceCommand none") {
		t.Fatal("shell block left")
	}
}

func TestShellRemovedWithApp(t *testing.T) {
	f, env := shellSys(t)
	if _, err := shellDo(env, "app.shell.enable", shopPayload); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if _, err := AppActions(env)["app.delete"](context.Background(), phpOp("app.delete", shopPayload)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "crontab -r -u app-shop") {
		t.Fatal("left a crontab behind")
	}
}

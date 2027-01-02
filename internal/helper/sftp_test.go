// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testPubKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " anna@laptop"
}

func sftpSys(t *testing.T) (*fakeSys, *AppEnv) {
	f, env := newFakeSys(t, true, true)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/sshd"), nil, 0o755)
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "sshd" && len(args) == 1 && args[0] == "-T" {
			return "port 2222\npermitrootlogin no\n", nil
		}
		return inner(ctx, name, args...)
	}
	return f, env
}

func TestParseSSHKey(t *testing.T) {
	good := testPubKey(t)
	k, err := parseSSHKey(good)
	if err != nil || k.Type != ssh.KeyAlgoED25519 || !strings.HasPrefix(k.Fingerprint, "SHA256:") || strings.Contains(k.Key, "anna") {
		t.Fatalf("good key: %+v %v", k, err)
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	spk, _ := ssh.NewPublicKey(&small.PublicKey)
	for name, bad := range map[string]string{
		"empty":       "",
		"two lines":   good + "\n" + good,
		"options":     `command="/bin/sh" ` + good,
		"from option": `from="1.2.3.4" ` + good,
		"private":     "-----BEGIN OPENSSH PRIVATE KEY-----",
		"garbage":     "ssh-ed25519 notbase64!!",
		"small rsa":   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spk))),
		"dsa":         "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
	} {
		if _, err := parseSSHKey(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSFTPKeys(t *testing.T) {
	f, env := sftpSys(t)
	createShop(t, env)
	conf := f.read(t, sshdDropIn)
	for _, want := range []string{"Match User app-shop\n", "\tChrootDirectory /srv/apps\n", "\tForceCommand internal-sftp -u 0027\n",
		"\tAuthorizedKeysFile /etc/servernest-sftp/keys/%u\n", "\tPasswordAuthentication no\n", "\tAllowTcpForwarding no\n", "\tPermitTTY no\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("drop-in misses %q", want)
		}
	}
	if strings.Contains(conf, "-d /shop") {
		t.Error("start folder set before any key")
	}
	if fi, _ := os.Stat(filepath.Join(f.root, appsDir)); fi.Mode().Perm() != 0o711 {
		t.Errorf("/srv/apps mode %v", fi.Mode().Perm())
	}

	h := SFTPActions(env)
	key := testPubKey(t)
	add := func(id, label, k string) (any, error) {
		return h["app.sftp.key.add"](context.Background(), phpOp("app.sftp.key.add",
			`{"name":"shop","id":"`+id+`","label":"`+label+`","key":"`+k+`","added_by":"owner@example.com"}`))
	}
	for _, bad := range []string{`{"name":"shop","id":"k1","label":"x","key":"` + key + `"}`, // id too short
		`{"name":"../x","id":"abcdefghij12","label":"x","key":"` + key + `"}`,
		`{"name":"shop","id":"abcdefghij12","label":"","key":"` + key + `"}`,
		`{"name":"shop","id":"abcdefghij12","label":"x","key":"` + key + `","shell":true}`} {
		if _, err := h["app.sftp.key.add"](context.Background(), phpOp("app.sftp.key.add", bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// sshd refuses the new settings: everything goes back.
	before := f.read(t, sshdDropIn)
	f.fail = "sshd -t"
	if _, err := add("abcdefghij14", "First", testPubKey(t)); err == nil {
		t.Fatal("accepted although sshd -t failed")
	}
	f.fail = ""
	if f.read(t, sshdDropIn) != before || f.exists(sftpKeyFile("app-shop")) {
		t.Fatal("not rolled back")
	}
	if rec, _ := env.readApp("shop"); rec.SFTP != nil {
		t.Fatal("record not rolled back")
	}

	out, err := add("abcdefghij12", "Anna laptop", key)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["port"] != 2222 || m["user"] != "app-shop" || m["folder"] != "/shop" || len(m["keys"].([]map[string]any)) != 1 {
		t.Fatalf("out %v", m)
	}
	kf := f.read(t, sftpKeyFile("app-shop"))
	if !strings.Contains(kf, "\nrestrict ssh-ed25519 ") || !strings.HasSuffix(kf, " sn:abcdefghij12\n") || strings.Contains(kf, "anna@laptop") {
		t.Fatalf("key file %q", kf)
	}
	conf = f.read(t, sshdDropIn)
	if i, j := strings.Index(conf, "ForceCommand internal-sftp -u 0027 -d /shop"), strings.Index(conf, "ChrootDirectory"); i < 0 || i > j {
		t.Fatalf("per-app block must come first:\n%s", conf)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"sshd -t", "systemctl try-reload-or-restart ssh.service"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing call %q", want)
		}
	}
	if _, err := add("abcdefghij13", "Again", key); err == nil || !strings.Contains(err.Error(), "already added") {
		t.Fatalf("duplicate key: %v", err)
	}

	// Removing the last key: file gone, sessions ended, start folder gone.
	f.calls = nil
	if _, err := h["app.sftp.key.remove"](context.Background(), phpOp("app.sftp.key.remove", `{"name":"shop","id":"abcdefghij12"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(sftpKeyFile("app-shop")) {
		t.Fatal("key file left")
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "pkill -KILL -u app-shop -x sshd-session") {
		t.Fatal("open sessions not ended")
	}
	if strings.Contains(f.read(t, sshdDropIn), "-d /shop") {
		t.Fatal("start folder left")
	}

	// Deleting the app removes it from the drop-in (the file goes with the last app).
	if _, err := add("abcdefghij15", "Anna", key); err != nil {
		t.Fatal(err)
	}
	if _, err := AppActions(env)["app.delete"](context.Background(), phpOp("app.delete", `{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(sshdDropIn) || f.exists(sftpKeyFile("app-shop")) {
		t.Fatal("SSH settings left after delete")
	}
}

func TestSFTPLogins(t *testing.T) {
	f, env := sftpSys(t)
	createShop(t, env)
	key := testPubKey(t)
	h := SFTPActions(env)
	out, err := h["app.sftp.key.add"](context.Background(), phpOp("app.sftp.key.add", `{"name":"shop","id":"abcdefghij12","label":"Anna","key":"`+key+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	fp := out.(map[string]any)["keys"].([]map[string]any)[0]["fingerprint"].(string)
	journal := `{"__REALTIME_TIMESTAMP":"1762588800000000","MESSAGE":"Accepted publickey for app-shop from 203.0.113.5 port 5122 ssh2: ED25519 ` + fp + `"}
{"__REALTIME_TIMESTAMP":"1762588900000000","MESSAGE":"Accepted publickey for app-shopx from 203.0.113.6 port 5122 ssh2: ED25519 ` + fp + `"}
{"__REALTIME_TIMESTAMP":"1762589000000000","MESSAGE":"Connection closed by authenticating user app-shop 198.51.100.7 port 4000 [preauth]"}
{"__REALTIME_TIMESTAMP":"1762589100000000","MESSAGE":"Accepted publickey for app-shop from 203.0.113.5 port 5123 ssh2: ED25519 SHA256:gone"}
not json`
	lines := strings.Split(journal, "\n")
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 { // some journalctl versions print newest first
		lines[i], lines[j] = lines[j], lines[i]
	}
	journal = strings.Join(lines, "\n")
	inner := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "journalctl" {
			return journal, nil
		}
		return inner(ctx, name, args...)
	}
	_ = os.WriteFile(filepath.Join(f.root, "/etc/ssh/ssh_host_ed25519_key.pub"), []byte(key+"\n"), 0o644)
	out, err = SFTPActions(env)["app.sftp.status"](context.Background(), phpOp("app.sftp.status", `{"name":"shop"}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	logins := m["logins"].([]sftpLogin)
	if len(logins) != 3 {
		t.Fatalf("logins %+v", logins)
	}
	if logins[0].Key != "a key that was removed" || !logins[0].OK || logins[1].OK || logins[1].IP != "198.51.100.7" || logins[2].Key != "Anna" {
		t.Fatalf("logins %+v", logins)
	}
	if hk := m["host_keys"].([]map[string]string); len(hk) != 1 || hk[0]["fingerprint"] != fp {
		t.Fatalf("host keys %v", hk)
	}
}

func TestSFTPWithoutSSHServer(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	createShop(t, env)
	if f.exists(sshdDropIn) {
		t.Fatal("drop-in written without sshd")
	}
	_, err := SFTPActions(env)["app.sftp.key.add"](context.Background(), phpOp("app.sftp.key.add",
		`{"name":"shop","id":"abcdefghij12","label":"Anna","key":"`+testPubKey(t)+`"}`))
	if err == nil || !strings.Contains(err.Error(), "no SSH server") {
		t.Fatalf("err %v", err)
	}
}

// A server where OpenSSH was never started has no host keys; they are made once.
func TestEnsureHostKeys(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	if err := env.ensureHostKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.calls, "ssh-keygen -A") {
		t.Fatalf("keys not made: %v", f.calls)
	}
	f.calls = nil
	_ = os.MkdirAll(filepath.Join(f.root, "/etc/ssh"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/etc/ssh/ssh_host_ed25519_key"), []byte("k"), 0o600)
	if err := env.ensureHostKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("keys exist, nothing should run: %v", f.calls)
	}
	f.fail = "ssh-keygen"
	_ = os.Remove(filepath.Join(f.root, "/etc/ssh/ssh_host_ed25519_key"))
	if err := env.ensureHostKeys(context.Background()); err == nil || !strings.Contains(err.Error(), "SSH server's keys") {
		t.Fatalf("want a plain error, got %v", err)
	}
}

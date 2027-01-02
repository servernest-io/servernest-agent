// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"

	"servernest.io/agent/internal/ops"
)

// fakeSSHServer answers SSH handshakes on 127.0.0.1 with the given host keys.
func fakeSSHServer(t *testing.T, signers ...ssh.Signer) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: false, PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, errors.New("no")
	}}
	for _, s := range signers {
		cfg.AddHostKey(s)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			})
		}
	})
	return ln.Addr().String()
}

func newHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// repoFake is a restic that knows repositories and which passwords open them.
type repoFake struct {
	calls []string
	envs  [][]string
	repos map[string]map[string]string // repository -> key ID -> password
	n     int
	fail  string
	// failRepo limits fail to one repository ("" = all).
	failRepo string
	// sameAs makes a repository address reach another one (an alias): repository -> real one.
	sameAs map[string]string
}

func (r *repoFake) run(t *testing.T) ExecEnv {
	return func(_ context.Context, env []string, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		r.calls = append(r.calls, c)
		r.envs = append(r.envs, env)
		var repo, pw string
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "RESTIC_REPOSITORY="); ok {
				repo = v
			}
			if v, ok := strings.CutPrefix(kv, "RESTIC_PASSWORD_FILE="); ok {
				b, err := os.ReadFile(v)
				if err != nil {
					return "Fatal: no password file", err
				}
				pw = string(b)
			}
		}
		if len(args) > 1 && args[0] == "-o" { // sftp.command
			args = args[2:]
		}
		sub := strings.Join(args, " ")
		if r.fail != "" && strings.HasPrefix(sub, r.fail) && (r.failRepo == "" || r.failRepo == repo) {
			return "subprocess ssh: bk@storage: Permission denied (publickey).\nFatal: unable to open repository", errors.New("exit 1")
		}
		if real, ok := r.sameAs[repo]; ok {
			repo = real
		}
		keys, exists := r.repos[repo]
		opens := ""
		for id, p := range keys {
			if p == pw {
				opens = id
			}
		}
		newID := func() string { r.n++; return fmt.Sprintf("%08x", 0xa0000000+r.n) }
		switch {
		case sub == "init":
			if exists {
				return "Fatal: create key in repository failed: repository master key and config already initialized", errors.New("exit 1")
			}
			r.repos[repo] = map[string]string{newID(): pw}
			return "created restic repository", nil
		case !exists:
			return "Fatal: unable to open config file", errors.New("exit 1")
		case opens == "":
			return "Fatal: wrong password or no key found", errors.New("exit 1")
		case strings.HasPrefix(sub, "cat config"):
			b, _ := json.Marshal(map[string]any{"version": 2, "id": fmt.Sprintf("%x", repo)})
			return string(b), nil
		case strings.HasPrefix(sub, "key list --json"):
			var list []map[string]any
			for id := range keys {
				list = append(list, map[string]any{"id": id, "current": id == opens})
			}
			b, _ := json.Marshal(list)
			return string(b), nil
		case strings.HasPrefix(sub, "key add --new-password-file "):
			b, err := os.ReadFile(strings.TrimPrefix(sub, "key add --new-password-file "))
			if err != nil {
				t.Errorf("new password file: %v", err)
				return "Fatal", err
			}
			keys[newID()] = string(b)
			return "saved new key", nil
		case strings.HasPrefix(sub, "key remove "):
			id := strings.TrimPrefix(sub, "key remove ")
			if id == opens {
				return "Fatal: refusing to remove key currently used to access repository", errors.New("exit 1")
			}
			delete(keys, id)
			return "removed key", nil
		}
		return "", nil
	}
}

type sftpLab struct {
	f     *fakeSys
	env   *AppEnv
	r     *repoFake
	h     map[string]ops.Handler
	host  ssh.Signer
	pub   string // this server's login key
	helpK *[32]byte
}

func newSFTPLab(t *testing.T) *sftpLab {
	t.Helper()
	f, env := newFakeSys(t, true, true)
	_ = os.MkdirAll(filepath.Join(f.root, "/usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/bin/restic"), nil, 0o755)
	l := &sftpLab{f: f, env: env, r: &repoFake{repos: map[string]map[string]string{}}, host: newHostSigner(t)}
	env.RunEnv = l.r.run(t)
	addr := fakeSSHServer(t, l.host)
	env.Resolve = func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "storage.example.com":
			return []string{"203.0.113.10"}, nil
		case "nas.lan":
			return []string{"192.168.5.20"}, nil
		case "evil.example.com":
			return []string{"169.254.169.254"}, nil
		}
		return nil, errors.New("not found")
	}
	env.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	l.h = BackupActions(env)
	out, err := l.h["backup.prepare"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"ssh_key":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	l.pub = m["ssh_public_key"].(string)
	hk, _ := base64.StdEncoding.DecodeString(m["public_key"].(string))
	l.helpK = new([32]byte)
	copy(l.helpK[:], hk)
	return l
}

func (l *sftpLab) seal(t *testing.T, v string) string {
	t.Helper()
	s, err := box.SealAnonymous(nil, []byte(v), l.helpK, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(s)
}

func (l *sftpLab) configure(t *testing.T, over map[string]any) (map[string]any, error) {
	t.Helper()
	rpub, _, _ := box.GenerateKey(rand.Reader)
	p := map[string]any{"type": "sftp", "host": "storage.example.com", "port": 23, "user": "u123456", "path": "backups",
		"prefix": "srv_x", "auth": "key", "host_key_fingerprint": ssh.FingerprintSHA256(l.host.PublicKey()),
		"reveal_key": base64.StdEncoding.EncodeToString(rpub[:])}
	for k, v := range over {
		if v == nil {
			delete(p, k)
		} else {
			p[k] = v
		}
	}
	b, _ := json.Marshal(p)
	out, err := l.h["backup.configure"](context.Background(), &ops.Operation{Payload: b})
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func TestBackupPrepareMakesOneSSHKey(t *testing.T) {
	l := newSFTPLab(t)
	pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(l.pub))
	if err != nil || pk.Type() != ssh.KeyAlgoED25519 || comment != "servernest-backup" {
		t.Fatalf("public key %q: %v", l.pub, err)
	}
	if fi, err := os.Stat(filepath.Join(l.env.StateDir, "backup/ssh_key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key file: %v %v", fi, err)
	}
	out, err := l.h["backup.prepare"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"ssh_key":true}`)})
	if err != nil || out.(map[string]any)["ssh_public_key"] != l.pub {
		t.Fatalf("second prepare must keep the key: %v %v", out, err)
	}
	// Without ssh_key nothing about SSH is returned (S3 storage), and unknown options are refused.
	out, _ = l.h["backup.prepare"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
	if _, ok := out.(map[string]any)["ssh_public_key"]; ok {
		t.Error("S3 prepare returned an SSH key")
	}
	if _, err := l.h["backup.prepare"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"x":1}`)}); err == nil {
		t.Error("unknown option accepted")
	}
}

func TestBackupSFTPHostKeyMustBeConfirmed(t *testing.T) {
	l := newSFTPLab(t)
	want := ssh.FingerprintSHA256(l.host.PublicKey())
	for _, fp := range []any{nil, "SHA256:" + strings.Repeat("A", 43)} {
		out, err := l.configure(t, map[string]any{"host_key_fingerprint": fp})
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := out["host_keys"].([]hostKey)
		if out["host_key_unconfirmed"] != true || len(keys) != 1 || keys[0].Fingerprint != want || keys[0].Type != ssh.KeyAlgoED25519 {
			t.Fatalf("result %v", out)
		}
		if out["confirmed_before"] != (fp != nil) {
			t.Errorf("confirmed_before = %v", out["confirmed_before"])
		}
		if len(l.r.calls) != 0 || l.f.exists("state/backup/known_hosts") || l.f.exists("state/backup/config.json") || l.f.exists("state/backup/restic.pass") {
			t.Fatal("nothing may change before the host key is confirmed")
		}
	}
}

func TestBackupSFTPKeyLogin(t *testing.T) {
	l := newSFTPLab(t)
	out, err := l.configure(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["new_password"] != true || out["created"] != true || out["repository"] != "sftp:u123456@storage.example.com:23/backups/srv_x" {
		t.Fatalf("result %v", out)
	}
	known := l.f.read(t, "state/backup/known_hosts")
	if !strings.HasPrefix(known, "[storage.example.com]:23 ssh-ed25519 ") || strings.Count(known, "\n") != 1 {
		t.Errorf("known_hosts %q", known)
	}
	if _, ok := l.r.repos["sftp:storage:backups/srv_x"]; !ok {
		t.Fatalf("repository not made: %v", l.r.repos)
	}
	kh, key := filepath.Join(l.env.StateDir, "backup/known_hosts"), filepath.Join(l.env.StateDir, "backup/ssh_key")
	// ssh connects to the address checked for this run; HostKeyAlias files the pinned key under the name (#281).
	wantCmd := "sftp.command=ssh -F /dev/null -p 23 -o HostKeyAlias=[storage.example.com]:23 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=" + kh +
		" -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no -o ConnectTimeout=30 -o ServerAliveInterval=60" +
		" -o ServerAliveCountMax=3 -o ForwardAgent=no -o ClearAllForwardings=yes -i " + key +
		" -o IdentitiesOnly=yes -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -s -l u123456 -- 203.0.113.10 sftp"
	for i, c := range l.r.calls {
		if !strings.HasPrefix(c, "restic -o "+wantCmd+" ") {
			t.Fatalf("call %q", c)
		}
		for _, kv := range l.r.envs[i] {
			if strings.HasPrefix(kv, "SSHPASS=") || strings.HasPrefix(kv, "AWS_") {
				t.Errorf("unexpected env %q", kv)
			}
		}
	}
	// Later actions use the same command.
	l.r.calls = nil
	if _, err := l.h["backup.snapshots"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err == nil {
		t.Log("snapshots answered")
	}
	if len(l.r.calls) != 1 || !strings.HasPrefix(l.r.calls[0], "restic -o "+wantCmd+" snapshots") {
		t.Errorf("snapshots call %v", l.r.calls)
	}
}

func TestBackupSFTPPasswordLogin(t *testing.T) {
	l := newSFTPLab(t)
	out, err := l.configure(t, map[string]any{"auth": "password", "sealed_secret": l.seal(t, "storage pass 1")})
	if err != nil {
		t.Fatal(err)
	}
	if out["created"] != true {
		t.Fatalf("result %v", out)
	}
	if !slices.Contains(l.f.calls, "apt-get install -y --no-install-recommends sshpass") {
		t.Errorf("sshpass not installed: %v", l.f.calls)
	}
	for i, c := range l.r.calls {
		if strings.Contains(c, "storage pass") || !strings.HasPrefix(c, "restic -o sftp.command=sshpass -e ssh -F /dev/null -p 23 ") ||
			!strings.Contains(c, " -o HostKeyAlias=[storage.example.com]:23 ") ||
			!strings.Contains(c, " -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -s -l u123456 -- 203.0.113.10 sftp ") {
			t.Fatalf("call %q", c)
		}
		if !slices.Contains(l.r.envs[i], "SSHPASS=storage pass 1") {
			t.Fatalf("password not in env: %v", l.r.envs[i])
		}
	}
	cfg := l.f.read(t, "state/backup/config.json")
	if fi, _ := os.Stat(filepath.Join(l.env.StateDir, "backup/config.json")); fi.Mode().Perm() != 0o600 || !strings.Contains(cfg, `"sftp_auth":"password"`) {
		t.Errorf("config %o %s", fi.Mode().Perm(), cfg)
	}
	// Key login takes no password.
	if _, err := l.configure(t, map[string]any{"sealed_secret": l.seal(t, "x")}); err == nil {
		t.Error("key login with a password accepted")
	}
}

func TestBackupSFTPRefusesBadSettings(t *testing.T) {
	l := newSFTPLab(t)
	for _, over := range []map[string]any{
		{"host": "-oProxyCommand=id"}, {"host": "a b"}, {"host": "a,b"}, {"host": "fe80::1%eth0"}, {"host": "[::1]"}, {"host": ""},
		{"user": "-l"}, {"user": "a b"}, {"user": "a,b"}, {"user": ""},
		{"path": "../etc"}, {"path": "a/../b"}, {"path": "a b"}, {"path": "a,b"}, {"path": "/"}, {"path": ".ssh"}, {"path": ""},
		{"prefix": "../x"}, {"port": 0}, {"port": 70000}, {"auth": "agent"}, {"host_key_fingerprint": "MD5:aa"},
		{"endpoint": "https://s3.example.com"}, {"bucket": "b"}, {"type": "ftp"}, {"extra": true},
		{"auth": "password", "sealed_secret": "bm90IHNlYWxlZA=="},
		{"auth": "password", "sealed_secret": l.seal(t, "line\nbreak")},
		{"host": "evil.example.com"},                       // cloud metadata
		{"host": "127.0.0.1"},                              // this server
		{"host": "nas.lan"},                                // private, not allowed
		{"host": "unknown.example.com"},                    // no address
		{"sealed_password": l.seal(t, "short")},            // own password too short
		{"sealed_password": l.seal(t, " leading space 1")}, // would not match what people type
	} {
		l.r.calls = nil
		if _, err := l.configure(t, over); err == nil {
			t.Errorf("accepted %v", over)
		}
		if len(l.r.calls) != 0 || l.f.exists("state/backup/known_hosts") || l.f.exists("state/backup/config.json") {
			t.Errorf("%v: something changed: %v", over, l.r.calls)
		}
	}
	// A private network is fine when the customer says so.
	if _, err := l.configure(t, map[string]any{"host": "nas.lan", "allow_private": true}); err != nil {
		t.Fatalf("private storage: %v", err)
	}
	// S3 payloads may not carry SFTP fields.
	op, _, _ := configurePayload(t, l.env, map[string]any{"host": "x.example.com"})
	if _, err := l.h["backup.configure"](context.Background(), op); err == nil {
		t.Error("S3 payload with SFTP fields accepted")
	}
}

func TestBackupSFTPLoginRefusedHasAdvice(t *testing.T) {
	l := newSFTPLab(t)
	l.r.fail = "cat config"
	l.r.repos["sftp:storage:backups/srv_x"] = map[string]string{"x": "y"} // so init also fails
	_, err := l.configure(t, nil)
	if err == nil || !strings.Contains(err.Error(), "refused the login") {
		t.Fatalf("err %v", err)
	}
	l.r.fail = "init"
	delete(l.r.repos, "sftp:storage:backups/srv_x")
	_, err = l.configure(t, nil)
	if err == nil || !strings.Contains(err.Error(), "refused the login") {
		t.Fatalf("err %v", err)
	}
	if l.f.exists("state/backup/restic.pass") || l.f.exists("state/backup/config.json") {
		t.Error("left a password or config behind")
	}
}

func TestBackupOwnPassword(t *testing.T) {
	l := newSFTPLab(t)
	own := "correct horse battery staple"
	out, err := l.configure(t, map[string]any{"sealed_password": l.seal(t, own)})
	if err != nil {
		t.Fatal(err)
	}
	if out["new_password"] != false || out["own_password"] != true || out["created"] != true || out["sealed_password"] != nil {
		t.Fatalf("result %v", out)
	}
	if l.f.read(t, "state/backup/restic.pass") != own || l.f.exists("state/backup/restic.pass.new") {
		t.Fatal("own password not installed")
	}
	for _, c := range l.r.calls {
		if strings.Contains(c, "horse") {
			t.Fatalf("password in argv: %s", c)
		}
	}
}

func TestBackupConnectToExistingRepository(t *testing.T) {
	l := newSFTPLab(t)
	// A rebuilt server: the folder has the old server's repository.
	l.r.repos["sftp:storage:backups/srv_x"] = map[string]string{"0ld0ld00": "the old password 123"}
	// Without the password it is refused, and nothing is left behind.
	if _, err := l.configure(t, nil); err == nil || !strings.Contains(err.Error(), "enter that repository's password") {
		t.Fatalf("err %v", err)
	}
	if l.f.exists("state/backup/restic.pass") {
		t.Fatal("generated password left behind")
	}
	// A wrong password is refused.
	if _, err := l.configure(t, map[string]any{"sealed_password": l.seal(t, "not the password")}); err == nil || !strings.Contains(err.Error(), "does not open it") {
		t.Fatalf("err %v", err)
	}
	if l.f.exists("state/backup/restic.pass") || l.f.exists("state/backup/restic.pass.new") {
		t.Fatal("wrong password left behind")
	}
	out, err := l.configure(t, map[string]any{"sealed_password": l.seal(t, "the old password 123")})
	if err != nil {
		t.Fatal(err)
	}
	if out["connected_existing"] != true || out["created"] != false || l.f.read(t, "state/backup/restic.pass") != "the old password 123" {
		t.Fatalf("result %v", out)
	}
	if len(l.r.repos["sftp:storage:backups/srv_x"]) != 1 {
		t.Error("connecting must not add keys")
	}
}

func TestBackupRekey(t *testing.T) {
	l := newSFTPLab(t)
	if _, err := l.configure(t, nil); err != nil {
		t.Fatal(err)
	}
	repo := l.r.repos["sftp:storage:backups/srv_x"]
	rekey := func(pw string) (any, error) {
		b, _ := json.Marshal(map[string]any{"sealed_password": l.seal(t, pw)})
		return l.h["backup.rekey"](context.Background(), &ops.Operation{Payload: b})
	}
	l.r.calls = nil
	out, err := rekey("my new long password")
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["old_key_removed"] != true {
		t.Fatalf("result %v", out)
	}
	var left []string
	for _, p := range repo {
		left = append(left, p)
	}
	if !slices.Equal(left, []string{"my new long password"}) {
		t.Fatalf("repository keys %v", repo)
	}
	if l.f.read(t, "state/backup/restic.pass") != "my new long password" || l.f.exists("state/backup/restic.pass.new") {
		t.Fatal("password file not switched")
	}
	for _, c := range l.r.calls {
		if strings.Contains(c, "my new long") {
			t.Fatalf("password in argv: %s", c)
		}
	}

	// Refusals: same password, too short, unknown fields, not sealed to us.
	otherPub, _, _ := box.GenerateKey(rand.Reader)
	wrong, _ := box.SealAnonymous(nil, []byte("sealed for another server"), otherPub, rand.Reader)
	for _, p := range []string{
		`{"sealed_password":"` + l.seal(t, "my new long password") + `"}`,
		`{"sealed_password":"` + l.seal(t, "short") + `"}`,
		`{"sealed_password":"` + l.seal(t, "my new long password") + `","x":1}`,
		`{"sealed_password":"` + base64.StdEncoding.EncodeToString(wrong) + `"}`,
		`{}`,
	} {
		if _, err := l.h["backup.rekey"](context.Background(), &ops.Operation{Payload: json.RawMessage(p)}); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if l.f.read(t, "state/backup/restic.pass") != "my new long password" || len(repo) != 1 {
		t.Fatal("a refused change changed something")
	}

	// If the old key can't be removed, the new password is still in use and the result says so.
	l.r.fail = "key remove"
	out, err = rekey("a third long password")
	if err != nil || out.(map[string]any)["old_key_removed"] != false || l.f.read(t, "state/backup/restic.pass") != "a third long password" {
		t.Fatalf("%v %v", out, err)
	}
	// If adding fails, nothing changes.
	l.r.fail = "key add"
	if _, err := rekey("a fourth long password"); err == nil || l.f.read(t, "state/backup/restic.pass") != "a third long password" {
		t.Fatalf("failed add: %v", err)
	}
}

func TestBackupRekeyNeedsSetup(t *testing.T) {
	l := newSFTPLab(t)
	b, _ := json.Marshal(map[string]any{"sealed_password": l.seal(t, "my new long password")})
	if _, err := l.h["backup.rekey"](context.Background(), &ops.Operation{Payload: b}); err == nil {
		t.Fatal("rekey without backups accepted")
	}
}

func TestParseCurrentKey(t *testing.T) {
	for in, want := range map[string]string{
		`[{"current":true,"id":"a5dadbb5"}]`:                                       "a5dadbb5",
		`[{"current":false,"id":"a5dadbb5"},{"current":true,"id":"3e629a62"}]`:     "3e629a62",
		`[{"current":true,"id":"a5dadbb5"},{"current":true,"id":"3e629a62"}]`:      "",
		`[{"current":true,"id":"--help"}]`:                                         "",
		`[{"current":false,"id":"a5dadbb5"}]`:                                      "",
		`not json`:                                                                 "",
		`[{"current":true,"id":"a5dadbb5208fb19af1e218a6fed622b3e219708841833f"}]`: "a5dadbb5208fb19af1e218a6fed622b3e219708841833f",
	} {
		got, err := parseCurrentKey(in)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("parseCurrentKey(%s) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestSFTPHostKeysAllTypes(t *testing.T) {
	l := newSFTPLab(t)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner, _ := ssh.NewSignerFromKey(ec)
	addr := fakeSSHServer(t, newHostSigner(t), ecSigner)
	l.env.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	keys, err := l.env.sftpHostKeys(context.Background(), "storage.example.com", 22, false)
	if err != nil || len(keys) != 2 || keys[0].Type != ssh.KeyAlgoED25519 || keys[1].Type != ssh.KeyAlgoECDSA256 {
		t.Fatalf("keys %v %v", keys, err)
	}
	// The customer may confirm any of them; only that one is trusted.
	if _, err := l.configure(t, map[string]any{"port": 22, "host_key_fingerprint": ssh.FingerprintSHA256(ecSigner.PublicKey())}); err != nil {
		t.Fatal(err)
	}
	if got := l.f.read(t, "state/backup/known_hosts"); !strings.HasPrefix(got, "storage.example.com ecdsa-sha2-nistp256 ") || strings.Count(got, "\n") != 1 {
		t.Errorf("known_hosts %q", got)
	}
	// Nothing listening: a clear error, and only one try.
	tries := 0
	l.env.Dial = func(context.Context, string, string) (net.Conn, error) { tries++; return nil, errors.New("refused") }
	if _, err := l.env.sftpHostKeys(context.Background(), "storage.example.com", 23, false); err == nil || !strings.Contains(err.Error(), "could not reach storage.example.com:23") || tries != 1 {
		t.Fatalf("err %v after %d tries", err, tries)
	}
}

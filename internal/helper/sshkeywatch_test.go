// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newTestKey(t *testing.T, comment string) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	if comment != "" {
		line += " " + comment
	}
	return line, ssh.FingerprintSHA256(pk)
}

// sshKeyEnv is a fake server with root, two login accounts, a system account and an app account.
func sshKeyEnv(t *testing.T) (*AppEnv, []string) {
	t.Helper()
	root := t.TempDir()
	env := &AppEnv{Root: root, StateDir: t.TempDir()}
	var calls []string
	env.RunLarge = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "sshd" {
			return "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n", nil
		}
		return "", errors.New("unexpected")
	}
	env.Run = env.RunLarge
	write(t, filepath.Join(root, "etc/passwd"), strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"app-shop:x:998:998::/srv/servernest/apps/shop:/usr/sbin/nologin",
		"alice:x:1000:1000:Alice:/home/alice:/bin/bash",
		"bob:x:1001:1001:Bob:/home/bob:/usr/sbin/nologin",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
		"Bad Name:x:1002:1002::/home/bad:/bin/sh",
	}, "\n")+"\n")
	return env, calls
}

func TestSSHKeyWatched(t *testing.T) {
	for _, c := range []struct {
		name string
		uid  int
		want bool
	}{
		{"root", 0, true}, {"alice", 1000, true}, {"daemon", 1, false}, {"www-data", 33, false},
		{"nobody", 65534, false}, {"app-shop", 1005, false}, {"Bad Name", 1000, false}, {"x", 70000, false},
	} {
		if got := sshKeyWatched(c.name, c.uid); got != c.want {
			t.Errorf("%s/%d: got %v", c.name, c.uid, got)
		}
	}
}

func TestScanSSHKeysOnlyFingerprints(t *testing.T) {
	env, _ := sshKeyEnv(t)
	rootKey, rootFP := newTestKey(t, "anna@laptop\x1b[31m")
	limited, limitedFP := newTestKey(t, "backup")
	aliceKey, aliceFP := newTestKey(t, "")
	daemonKey, _ := newTestKey(t, "daemon")
	appKey, _ := newTestKey(t, "app")
	write(t, env.path("/root/.ssh/authorized_keys"), "# my keys\n"+rootKey+"\nnot a key at all\n"+`from="10.0.0.1",command="/bin/true" `+limited+"\n"+rootKey+"\n")
	write(t, env.path("/home/alice/.ssh/authorized_keys2"), aliceKey+"\n")
	write(t, env.path("/usr/sbin/.ssh/authorized_keys"), daemonKey+"\n")
	write(t, env.path("/srv/servernest/apps/shop/.ssh/authorized_keys"), appKey+"\n")

	r, err := env.ScanSSHKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !r.Complete {
		t.Fatal("scan should be complete")
	}
	got := map[string]sshKeyAccount{}
	for _, a := range r.Accounts {
		got[a.User] = a
	}
	if len(got) != 3 || got["root"].User == "" || got["alice"].User == "" || got["bob"].User == "" {
		t.Fatalf("accounts: %+v", r.Accounts)
	}
	rk := got["root"].Keys
	if len(rk) != 2 || rk[0].Fingerprint != rootFP || rk[1].Fingerprint != limitedFP || rk[0].Type != "ssh-ed25519" {
		t.Fatalf("root keys (one copy each, keys with options count): %+v", rk)
	}
	if rk[0].Comment != "anna@laptop[31m" {
		t.Fatalf("comment not cleaned: %q", rk[0].Comment)
	}
	if a := got["alice"]; len(a.Keys) != 1 || a.Keys[0].Fingerprint != aliceFP || a.Keys[0].Comment != "" || a.Changed == "" {
		t.Fatalf("alice: %+v", a)
	}
	if b := got["bob"]; len(b.Keys) != 0 || b.Unreadable || b.Changed != "" {
		t.Fatalf("bob has no key file: %+v", b)
	}
	// The key itself never leaves the server.
	b, _ := json.Marshal(r)
	for _, k := range []string{rootKey, limited, aliceKey} {
		if strings.Contains(string(b), strings.Fields(k)[1]) {
			t.Fatal("key material in the scan output")
		}
	}
}

func TestScanSSHKeysUnreadable(t *testing.T) {
	env, _ := sshKeyEnv(t)
	// A folder, a pipe (must not hang) and a huge file are all "unreadable", not "no keys".
	_ = os.MkdirAll(env.path("/root/.ssh/authorized_keys"), 0o700)
	_ = os.MkdirAll(env.path("/home/alice/.ssh"), 0o700)
	if err := syscall.Mkfifo(env.path("/home/alice/.ssh/authorized_keys"), 0o600); err != nil {
		t.Skip("no fifo:", err)
	}
	write(t, env.path("/home/bob/.ssh/authorized_keys"), strings.Repeat("x", sshMaxKeyFile+10))
	done := make(chan sshKeyScan, 1)
	go func() { r, _ := env.ScanSSHKeys(context.Background()); done <- r }()
	select {
	case r := <-done:
		for _, a := range r.Accounts {
			if !a.Unreadable {
				t.Errorf("%s should be unreadable: %+v", a.User, a)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan hung on a pipe")
	}
}

func TestSSHKeysScanRunsInAReadOnlyRootUnit(t *testing.T) {
	env := &AppEnv{Root: t.TempDir(), StateDir: t.TempDir(), Self: "/usr/bin/servernest-agent"}
	var call string
	env.RunLarge = func(_ context.Context, name string, args ...string) (string, error) {
		call = name + " " + strings.Join(args, " ")
		return `{"accounts":[{"user":"root","keys":[]}],"complete":true}` + "\n", nil
	}
	r, err := env.sshKeysScan(context.Background())
	if err != nil || len(r.Accounts) != 1 || !r.Complete {
		t.Fatalf("%v %+v", err, r)
	}
	for _, want := range []string{"systemd-run", "ProtectHome=read-only", "NoNewPrivileges=yes", "ProtectSystem=strict", "RuntimeMaxSec=60", "/usr/bin/servernest-agent ssh-keys"} {
		if !strings.Contains(call, want) {
			t.Errorf("missing %q in %s", want, call)
		}
	}
}

type fakeKeyScan struct {
	r   sshKeyScan
	err error
}

func (f *fakeKeyScan) scan(context.Context) (sshKeyScan, error) {
	b, _ := json.Marshal(f.r) // a copy, like the real unit's output
	var r sshKeyScan
	_ = json.Unmarshal(b, &r)
	return r, f.err
}

func TestSSHKeyWatcherReportsChanges(t *testing.T) {
	env := &AppEnv{Root: t.TempDir(), StateDir: t.TempDir()}
	out := filepath.Join(t.TempDir(), "ssh-key-changes.json")
	now := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	k1 := sshKeyInfo{Fingerprint: "SHA256:one", Type: "ssh-ed25519", Comment: "anna@laptop"}
	k2 := sshKeyInfo{Fingerprint: "SHA256:two", Type: "ssh-rsa"}
	k3 := sshKeyInfo{Fingerprint: "SHA256:three", Type: "ssh-ed25519", Comment: "deploy"}
	f := &fakeKeyScan{r: sshKeyScan{Complete: true, Accounts: []sshKeyAccount{{User: "root", Keys: []sshKeyInfo{k1}}, {User: "alice", Keys: []sshKeyInfo{k3}}}}}
	w := &SSHKeyWatcher{Env: env, Out: out, GID: os.Getgid(), Now: func() time.Time { return now }, Scan: f.scan}
	ctx := context.Background()

	// The first check only remembers what is there.
	if err := w.Tick(ctx); err != nil || len(w.changes) != 0 {
		t.Fatalf("first: %v %+v", err, w.changes)
	}
	if st, err := os.Stat(out); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("output file: %v", err)
	}

	// A key appears for root (file changed at 10:03), one is gone for alice.
	now = now.Add(5 * time.Minute)
	f.r.Accounts = []sshKeyAccount{{User: "root", Keys: []sshKeyInfo{k1, k2}, Changed: "2026-11-17T10:03:00Z"}, {User: "alice", Keys: []sshKeyInfo{}}}
	if err := w.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.changes) != 2 {
		t.Fatalf("changes: %+v", w.changes)
	}
	add, rem := w.changes[0], w.changes[1]
	if add.Action != SSHKeyAdded || add.User != "root" || add.Fingerprint != "SHA256:two" || add.Type != "ssh-rsa" || add.At != "2026-11-17T10:03:00Z" || add.Found != "2026-11-17T10:05:00Z" {
		t.Fatalf("added: %+v", add)
	}
	if rem.Action != SSHKeyRemoved || rem.User != "alice" || rem.Fingerprint != "SHA256:three" || rem.Comment != "deploy" || rem.At != "2026-11-17T10:05:00Z" {
		t.Fatalf("removed: %+v", rem)
	}

	// Nothing new: nothing added. The same changes keep their IDs.
	now = now.Add(5 * time.Minute)
	if err := w.Tick(ctx); err != nil || len(w.changes) != 2 {
		t.Fatalf("repeat: %v %+v", err, w.changes)
	}

	// The agent reads what was found in the last few minutes.
	sent := ReadSSHKeyChanges(out, now, 15*time.Minute)
	if len(sent) != 2 || sent[0].ID != add.ID {
		t.Fatalf("agent side: %+v", sent)
	}
	if len(ReadSSHKeyChanges(out, now.Add(time.Hour), 15*time.Minute)) != 0 {
		t.Fatal("old changes are not resent")
	}

	// An unreadable key file keeps the last list: no "removed".
	now = now.Add(5 * time.Minute)
	f.r.Accounts = []sshKeyAccount{{User: "root", Keys: []sshKeyInfo{}, Unreadable: true}, {User: "alice", Keys: []sshKeyInfo{}}}
	if err := w.Tick(ctx); err != nil || len(w.changes) != 2 {
		t.Fatalf("unreadable: %v %+v", err, w.changes)
	}

	// A list that stopped early keeps the accounts it didn't reach.
	now = now.Add(5 * time.Minute)
	f.r = sshKeyScan{Complete: false, Accounts: []sshKeyAccount{{User: "alice", Keys: []sshKeyInfo{}}}}
	if err := w.Tick(ctx); err != nil || len(w.changes) != 2 {
		t.Fatalf("incomplete: %v %+v", err, w.changes)
	}

	// A deleted account took its keys with it.
	now = now.Add(5 * time.Minute)
	f.r.Complete = true
	if err := w.Tick(ctx); err != nil || len(w.changes) != 4 {
		t.Fatalf("deleted account: %v %+v", err, w.changes)
	}
	for _, c := range w.changes[2:] {
		if c.User != "root" || c.Action != SSHKeyRemoved {
			t.Fatalf("deleted account: %+v", c)
		}
	}

	// A failed check changes nothing.
	f.err = errors.New("unit failed")
	if err := w.Tick(ctx); err == nil || len(w.changes) != 4 {
		t.Fatalf("failed check: %v", err)
	}

	// After a restart the recent changes are still there.
	w2 := &SSHKeyWatcher{Env: env, Now: func() time.Time { return now }, Scan: (&fakeKeyScan{r: f.r}).scan}
	f.err = nil
	if err := w2.Tick(ctx); err != nil || len(w2.changes) != 4 {
		t.Fatalf("restart: %v %+v", err, w2.changes)
	}
}

func TestSSHKeyWatcherTimes(t *testing.T) {
	env := &AppEnv{Root: t.TempDir(), StateDir: t.TempDir()}
	now := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	f := &fakeKeyScan{r: sshKeyScan{Complete: true, Accounts: []sshKeyAccount{{User: "root", Keys: []sshKeyInfo{}}}}}
	w := &SSHKeyWatcher{Env: env, Now: func() time.Time { return now }, Scan: f.scan}
	_ = w.Tick(context.Background())
	now = now.Add(5 * time.Minute)
	// A change time in the future or long before the last check is not believed: "now" is used.
	// A new account's keys count as added.
	f.r.Accounts = []sshKeyAccount{
		{User: "root", Keys: []sshKeyInfo{{Fingerprint: "SHA256:a", Type: "ssh-ed25519"}}, Changed: "2030-01-01T00:00:00Z"},
		{User: "alice", Keys: []sshKeyInfo{{Fingerprint: "SHA256:b", Type: "ssh-ed25519"}}, Changed: "2020-01-01T00:00:00Z"},
	}
	_ = w.Tick(context.Background())
	if len(w.changes) != 2 || w.changes[0].At != "2026-11-17T10:05:00Z" || w.changes[1].At != "2026-11-17T10:05:00Z" || w.changes[1].User != "alice" {
		t.Fatalf("%+v", w.changes)
	}
}

func TestSSHKeyWatcherCapsABurst(t *testing.T) {
	env := &AppEnv{Root: t.TempDir(), StateDir: t.TempDir()}
	now := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	f := &fakeKeyScan{r: sshKeyScan{Complete: true, Accounts: []sshKeyAccount{{User: "root", Keys: []sshKeyInfo{}}}}}
	w := &SSHKeyWatcher{Env: env, Now: func() time.Time { return now }, Scan: f.scan}
	_ = w.Tick(context.Background())
	var many []sshKeyInfo
	for i := range 80 {
		many = append(many, sshKeyInfo{Fingerprint: "SHA256:k" + string(rune('A'+i)), Type: "ssh-ed25519"})
	}
	f.r.Accounts[0].Keys = many
	now = now.Add(5 * time.Minute)
	_ = w.Tick(context.Background())
	if len(w.changes) != sshKeyChangesPerTick {
		t.Fatalf("got %d", len(w.changes))
	}
}

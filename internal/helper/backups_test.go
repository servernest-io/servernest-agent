// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

type resticFake struct {
	calls   []string
	envs    [][]string
	repo    bool // repository exists (ours)
	foreign bool // a repository exists that our password can't open
	fail    string
}

func withRestic(f *fakeSys, env *AppEnv) *resticFake {
	r := &resticFake{}
	_ = os.MkdirAll(filepath.Join(f.root, "/usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(f.root, "/usr/bin/restic"), nil, 0o755)
	// Every storage name is looked up and checked before restic runs (servernest.io#281).
	env.Resolve = func(context.Context, string) ([]string, error) { return []string{"203.0.113.20"}, nil }
	env.RunEnv = func(_ context.Context, e []string, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		r.calls = append(r.calls, c)
		r.envs = append(r.envs, e)
		if r.fail != "" && strings.HasPrefix(c, r.fail) {
			return "Fatal: something", errors.New("exit 1")
		}
		switch {
		case strings.HasPrefix(c, "restic cat config"):
			if !r.repo || r.foreign {
				return "Fatal: unable to open config file", errors.New("exit 1")
			}
		case strings.HasPrefix(c, "restic init"):
			if r.repo || r.foreign {
				return "Fatal: create key in repository failed: repository master key and config already initialized", errors.New("exit 1")
			}
			r.repo = true
		case strings.HasPrefix(c, "restic backup"):
			return `{"message_type":"summary","files_new":3,"total_files_processed":10,"total_bytes_processed":2048,"data_added":512,"snapshot_id":"abc123def456"}` + "\n", nil
		case strings.HasPrefix(c, "restic snapshots"):
			return `[{"short_id":"aaa","time":"2026-11-07T01:00:00Z"},{"short_id":"bbb","time":"2026-11-08T01:00:00Z","summary":{"total_files_processed":10,"total_bytes_processed":2048}}]`, nil
		}
		return "", nil
	}
	return r
}

func configurePayload(t *testing.T, env *AppEnv, over map[string]any) (*ops.Operation, *[32]byte, *[32]byte) {
	t.Helper()
	out, err := BackupActions(env)["backup.prepare"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	hk, _ := base64.StdEncoding.DecodeString(out.(map[string]any)["public_key"].(string))
	var helperPub [32]byte
	copy(helperPub[:], hk)
	sealed, _ := box.SealAnonymous(nil, []byte("very-secret-key-123"), &helperPub, rand.Reader)
	rpub, rpriv, _ := box.GenerateKey(rand.Reader)
	p := map[string]any{"endpoint": "https://s3.eu-central-1.amazonaws.com", "bucket": "acme-backups", "prefix": "servernest/srv_x",
		"region": "eu-central-1", "access_key_id": "AKIAEXAMPLE123", "sealed_secret": base64.StdEncoding.EncodeToString(sealed),
		"reveal_key": base64.StdEncoding.EncodeToString(rpub[:])}
	for k, v := range over {
		p[k] = v
	}
	b, _ := json.Marshal(p)
	return &ops.Operation{Payload: b}, rpub, rpriv
}

func TestBackupConfigureAndRun(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withSQL(f, env, true)
	r := withRestic(f, env)
	h := BackupActions(env)
	op, rpub, rpriv := configurePayload(t, env, nil)
	out, err := h["backup.configure"](context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	sealed, _ := base64.StdEncoding.DecodeString(m["sealed_password"].(string))
	pw, ok := box.OpenAnonymous(nil, sealed, rpub, rpriv)
	if !ok || string(pw) != f.read(t, "state/backup/restic.pass") {
		t.Fatal("repository password not sealed correctly")
	}
	if fi, _ := os.Stat(filepath.Join(f.root, "state/backup/config.json")); fi.Mode().Perm() != 0o600 {
		t.Error("config not 0600")
	}
	// Secrets only in the environment, never in argv.
	for i, c := range r.calls {
		if strings.Contains(c, "very-secret") || strings.Contains(c, string(pw)) {
			t.Fatalf("secret in argv: %s", c)
		}
		if !strings.Contains(strings.Join(r.envs[i], "\n"), "AWS_SECRET_ACCESS_KEY=very-secret-key-123") {
			t.Fatal("secret missing from env")
		}
	}
	if !strings.Contains(strings.Join(r.envs[0], "\n"), "RESTIC_REPOSITORY=s3:https://s3.eu-central-1.amazonaws.com/acme-backups/servernest/srv_x") {
		t.Errorf("repo env: %v", r.envs[0])
	}

	// Reconfigure keeps the password (no new one to show).
	op2, _, _ := configurePayload(t, env, nil)
	out2, err := h["backup.configure"](context.Background(), op2)
	if err != nil || out2.(map[string]any)["new_password"] != false || out2.(map[string]any)["sealed_password"] != nil {
		t.Fatalf("reconfigure: %v %v", out2, err)
	}

	// A backup dumps ServerNest databases, backs up apps + dumps, then applies retention.
	newApp(t, env, "shop")
	_ = os.MkdirAll(filepath.Join(env.StateDir, "databases"), 0o700)
	_ = os.WriteFile(filepath.Join(env.StateDir, "databases", "shop_db.json"), []byte(`{"name":"shop_db","app":"shop"}`), 0o600)
	f.calls = nil
	res, err := h["backup.run"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"keep_daily":5,"keep_weekly":2,"keep_monthly":3}`)})
	if err != nil {
		t.Fatal(err)
	}
	rm := res.(map[string]any)
	if rm["snapshot_id"] != "abc123def456" || rm["bytes_added"] != int64(512) {
		t.Fatalf("summary %v", rm)
	}
	if !strings.Contains(strings.Join(f.calls, "|"), "mariadb-dump --single-transaction --quick --routines --triggers --events --result-file="+filepath.Join(env.StateDir, "backup/dumps/shop_db.sql")+" shop_db") {
		t.Errorf("dump call: %v", f.calls)
	}
	var backupCall, forgetCall string
	for _, c := range r.calls {
		if strings.HasPrefix(c, "restic backup") {
			backupCall = c
		}
		if strings.HasPrefix(c, "restic forget") {
			forgetCall = c
		}
	}
	if !strings.Contains(backupCall, "--exclude /srv/apps/*/tmp") || !strings.HasSuffix(backupCall, "/srv/apps "+filepath.Join(env.StateDir, "backup/dumps")) {
		t.Errorf("backup call: %s", backupCall)
	}
	if !strings.Contains(forgetCall, "--prune") || !strings.Contains(forgetCall, "--keep-daily 5 --keep-weekly 2 --keep-monthly 3") {
		t.Errorf("forget call: %s", forgetCall)
	}
	if f.exists("state/backup/dumps") {
		t.Error("dumps left behind")
	}

	snaps, err := h["backup.snapshots"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	list := snaps.(map[string]any)["snapshots"].([]map[string]any)
	if len(list) != 2 || list[0]["id"] != "bbb" {
		t.Fatalf("snapshots newest first: %v", list)
	}
}

func TestBackupRefusesOtherRepositoryAndBadInput(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	r := withRestic(f, env)
	r.foreign = true // someone else's repository with a password we don't have
	h := BackupActions(env)
	op, _, _ := configurePayload(t, env, nil)
	if _, err := h["backup.configure"](context.Background(), op); err == nil || !strings.Contains(err.Error(), "choose another folder") {
		t.Fatalf("err %v", err)
	}
	if f.exists("state/backup/restic.pass") || f.exists("state/backup/config.json") {
		t.Fatal("left a password or config behind")
	}

	otherPub, _, _ := box.GenerateKey(rand.Reader)
	wrong, _ := box.SealAnonymous(nil, []byte("secret-for-another-server"), otherPub, rand.Reader)
	for _, over := range []map[string]any{
		{"endpoint": "http://s3.example.com"},
		{"endpoint": "https://user:pw@s3.example.com"},
		{"endpoint": "https://s3.example.com/path"},
		{"endpoint": "file:///etc"},
		{"bucket": "Bad_Bucket"},
		{"prefix": "../escape"},
		{"prefix": "/abs"},
		{"access_key_id": "x"},
		{"sealed_secret": base64.StdEncoding.EncodeToString(wrong)},
		{"extra": 1},
	} {
		r.calls = nil
		op, _, _ := configurePayload(t, env, over)
		if _, err := h["backup.configure"](context.Background(), op); err == nil {
			t.Errorf("accepted %v", over)
		}
		if len(r.calls) != 0 {
			t.Errorf("%v: restic ran: %v", over, r.calls)
		}
	}
	// Private-network storage may use http (the data is encrypted by restic).
	r.foreign = false
	op, _, _ = configurePayload(t, env, map[string]any{"endpoint": "http://192.168.5.60:9000"})
	if _, err := h["backup.configure"](context.Background(), op); err != nil {
		t.Fatalf("lab endpoint: %v", err)
	}
	if _, err := h["backup.run"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"keep_daily":0,"keep_weekly":0,"keep_monthly":0}`)}); err == nil {
		t.Error("keeping nothing must be refused")
	}
}

func TestBackupNotConfigured(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	withRestic(f, env)
	if _, err := BackupActions(env)["backup.run"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("must refuse without settings")
	}
}

func TestBackupUnreachableStorage(t *testing.T) {
	f, env := newFakeSys(t, true, true)
	r := withRestic(f, env)
	env.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
	op, _, _ := configurePayload(t, env, map[string]any{"endpoint": "http://192.168.5.60:9000"})
	r.calls = nil
	_, err := BackupActions(env)["backup.configure"](context.Background(), op)
	if err == nil || !strings.Contains(err.Error(), "could not reach 192.168.5.60:9000") {
		t.Fatalf("err %v", err)
	}
	if len(r.calls) != 0 || f.exists("state/backup/restic.pass") {
		t.Fatal("nothing may happen when storage is unreachable")
	}
}

// Found by FuzzValidEndpoint (#131): an empty "?" or "#" parsed as no query or fragment, but stayed in
// the text that becomes the restic repository address.
func TestValidEndpointExactForm(t *testing.T) {
	for _, ok := range []string{"https://s3.example.com", "https://s3.example.com:9000", "https://s3.example.com/", "http://10.0.0.5:9000", "http://[fd00::1]:9000"} {
		if err := validEndpoint(ok, true); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://s3.example.com#", "https://s3.example.com?", "https://\xb1", "https://s3.example.com/#x", "HTTPS://s3.example.com", "https://s3_example.com%41"} {
		if validEndpoint(bad, true) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestBackupRunSavesTheWazuhSettingsOnAWazuhServer(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	r := withRestic(f, env)
	h := BackupActions(env)
	op, _, _ := configurePayload(t, env, nil)
	if _, err := h["backup.configure"](context.Background(), op); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, env.path(wazuhAnalysisd), "")
	mustWrite(t, env.path("/var/ossec/etc/client.keys"), "001 web1 any key")
	mustWrite(t, env.path("/var/ossec/logs/alerts/alerts.json"), "an alert")
	archive := filepath.Join(env.StateDir, "backup/dumps", wazuhBackupName)
	var names []string
	run := env.RunEnv
	env.RunEnv = func(ctx context.Context, e []string, name string, args ...string) (string, error) {
		if name == "restic" && len(args) > 0 && args[0] == "backup" {
			fi, err := os.Stat(archive)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("no root-only Wazuh archive when the backup ran: %v", err)
			}
			fh, _ := os.Open(archive)
			gz, _ := gzip.NewReader(fh)
			tr := tar.NewReader(gz)
			for {
				hd, err := tr.Next()
				if err != nil {
					break
				}
				names = append(names, hd.Name)
			}
			fh.Close()
		}
		return run(ctx, e, name, args...)
	}
	res, err := h["backup.run"](context.Background(), &ops.Operation{Payload: json.RawMessage(`{"keep_daily":5,"keep_weekly":2,"keep_monthly":3}`)})
	if err != nil {
		t.Fatal(err)
	}
	if res.(map[string]any)["wazuh_settings"] != true {
		t.Fatalf("result %v", res)
	}
	if !slices.Contains(names, "var/ossec/etc/client.keys") {
		t.Fatalf("keys not saved: %q", names)
	}
	for _, n := range names {
		if strings.Contains(n, "logs") {
			t.Fatalf("alerts were saved: %q", n)
		}
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Fatal("the archive was left behind")
	}
	_ = r
}

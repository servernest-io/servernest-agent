// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"servernest.io/agent/internal/ops"
)

const copyRepo = "sftp:storage:second/srv_x"

// configureCopy sets up the second place on an SFTP lab whose main place is already set up.
func (l *sftpLab) configureCopy(t *testing.T, over map[string]any) (map[string]any, error) {
	t.Helper()
	return l.configure(t, mergeOver(map[string]any{"target": "copy", "path": "second", "reveal_key": nil}, over))
}

func mergeOver(base, over map[string]any) map[string]any {
	for k, v := range over {
		base[k] = v
	}
	return base
}

func runOp(t *testing.T, h map[string]ops.Handler, typ, payload string) (map[string]any, error) {
	t.Helper()
	out, err := h[typ](context.Background(), &ops.Operation{Payload: json.RawMessage(payload)})
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func TestBackupCopyNeedsMainPlaceFirst(t *testing.T) {
	l := newSFTPLab(t)
	if _, err := l.configureCopy(t, nil); err == nil || !strings.Contains(err.Error(), "main storage first") {
		t.Fatalf("copy without main place: %v", err)
	}
	if l.f.exists("state/backup/config-copy.json") || len(l.r.repos) != 0 {
		t.Fatal("a refused copy left something behind")
	}
}

func TestBackupCopyUsesSamePasswordAndOwnFiles(t *testing.T) {
	l := newSFTPLab(t)
	if _, err := l.configure(t, nil); err != nil {
		t.Fatal(err)
	}
	pass := l.f.read(t, "state/backup/restic.pass")
	mainHosts := l.f.read(t, "state/backup/known_hosts")
	out, err := l.configureCopy(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["sealed_password"] != nil || out["new_password"] != false || out["created"] != true {
		t.Fatalf("copy result %v", out)
	}
	// One password opens both places; it is not made again or sent anywhere.
	if l.f.read(t, "state/backup/restic.pass") != pass {
		t.Fatal("the copy changed the password file")
	}
	keys := l.r.repos[copyRepo]
	if len(keys) != 1 || !slices.Contains(mapValues(keys), pass) {
		t.Fatalf("copy repository keys %v", keys)
	}
	if fi, err := os.Stat(filepath.Join(l.f.root, "state/backup/config-copy.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("copy config: %v", err)
	}
	if !l.f.exists("state/backup/known_hosts-copy") || l.f.read(t, "state/backup/known_hosts") != mainHosts {
		t.Fatal("the copy must have its own host key file and leave the main one alone")
	}

	// A run to the copy goes to the copy repository and keeps "keep forever" points.
	l.r.calls, l.r.envs = nil, nil
	if _, err := runOp(t, l.h, "backup.run", `{"target":"copy","keep_last":3,"keep_daily":7,"keep_weekly":4,"keep_monthly":6}`); err != nil {
		t.Fatal(err)
	}
	var forget string
	for i, c := range l.r.calls {
		if !strings.Contains(strings.Join(l.r.envs[i], "\n"), "RESTIC_REPOSITORY="+copyRepo) {
			t.Fatalf("call to the wrong place: %s %v", c, l.r.envs[i])
		}
		if strings.Contains(c, "forget") {
			forget = c
		}
		if strings.Contains(c, "known_hosts ") || !strings.Contains(c, "known_hosts-copy") {
			t.Fatalf("copy must use its own known_hosts: %s", c)
		}
	}
	if !strings.Contains(forget, "--keep-tag servernest-keep") || !strings.Contains(forget, "--keep-last 3") {
		t.Fatalf("forget %s", forget)
	}

	// A main run still goes to the main place, also with keep forever.
	l.r.calls, l.r.envs = nil, nil
	if _, err := runOp(t, l.h, "backup.run", `{"keep_daily":7,"keep_weekly":4,"keep_monthly":6}`); err != nil {
		t.Fatal(err)
	}
	for i, c := range l.r.calls {
		if !strings.Contains(strings.Join(l.r.envs[i], "\n"), "RESTIC_REPOSITORY=sftp:storage:backups/srv_x") {
			t.Fatalf("main run went elsewhere: %s", c)
		}
		if strings.Contains(c, "forget") && (!strings.Contains(c, "--keep-tag servernest-keep") || strings.Contains(c, "--keep-last")) {
			t.Fatalf("main forget %s", c)
		}
	}

	// Turning the copy off removes only the copy's settings.
	if _, err := runOp(t, l.h, "backup.copy.off", `{}`); err != nil {
		t.Fatal(err)
	}
	if l.f.exists("state/backup/config-copy.json") || l.f.exists("state/backup/known_hosts-copy") || !l.f.exists("state/backup/config.json") {
		t.Fatal("copy.off removed the wrong files")
	}
	if _, err := runOp(t, l.h, "backup.run", `{"target":"copy"}`); err == nil || !strings.Contains(err.Error(), "second storage place") {
		t.Fatalf("run to a removed copy: %v", err)
	}
	if _, err := runOp(t, l.h, "backup.copy.off", `{"x":1}`); err == nil {
		t.Fatal("copy.off takes no options")
	}
}

func mapValues(m map[string]string) []string {
	var v []string
	for _, x := range m {
		v = append(v, x)
	}
	return v
}

func TestBackupCopyRefusesPasswordsAndForeignRepository(t *testing.T) {
	l := newSFTPLab(t)
	if _, err := l.configure(t, nil); err != nil {
		t.Fatal(err)
	}
	rpub, _, _ := box.GenerateKey(rand.Reader)
	for _, over := range []map[string]any{
		{"reveal_key": base64.StdEncoding.EncodeToString(rpub[:])}, // nothing is shown for the copy
		{"sealed_password": l.seal(t, "a long own password")},      // the copy can't get its own password
		{"target": "elsewhere"},
		{"target": "../copy"},
	} {
		if _, err := l.configureCopy(t, over); err == nil {
			t.Errorf("accepted %v", over)
		}
	}
	if l.f.exists("state/backup/config-copy.json") {
		t.Fatal("a refused copy was saved")
	}
	// A folder that already holds a repository our password can't open is refused, with advice.
	l.r.repos[copyRepo] = map[string]string{"deadbeef": "someone else's password"}
	if _, err := l.configureCopy(t, nil); err == nil || !strings.Contains(err.Error(), "delete that folder at your storage provider") ||
		!strings.Contains(err.Error(), "set another folder for the second storage place") {
		t.Fatalf("foreign copy repository: %v", err)
	}
	if l.f.exists("state/backup/config-copy.json") {
		t.Fatal("a foreign repository was taken as the copy")
	}
}

func TestBackupRekeyChangesBothPlaces(t *testing.T) {
	l := newSFTPLab(t)
	if _, err := l.configure(t, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.configureCopy(t, nil); err != nil {
		t.Fatal(err)
	}
	old := l.f.read(t, "state/backup/restic.pass")
	rekey := func(pw string) (map[string]any, error) {
		b, _ := json.Marshal(map[string]any{"sealed_password": l.seal(t, pw)})
		return runOp(t, l.h, "backup.rekey", string(b))
	}

	// If the second place can't take the new password, neither place changes.
	l.r.fail, l.r.failRepo = "key add", copyRepo
	if _, err := rekey("my new long password"); err == nil || !strings.Contains(err.Error(), "second storage place") {
		t.Fatalf("copy add failure: %v", err)
	}
	if l.f.read(t, "state/backup/restic.pass") != old {
		t.Fatal("password file changed although the copy failed")
	}
	for repo, keys := range l.r.repos {
		if len(keys) != 1 || slices.Contains(mapValues(keys), "my new long password") {
			t.Fatalf("%s keeps the new password after the undo: %v", repo, keys)
		}
	}

	l.r.fail, l.r.failRepo = "", ""
	out, err := rekey("my new long password")
	if err != nil || out["old_key_removed"] != true || out["places"] != 2 {
		t.Fatalf("%v %v", out, err)
	}
	for repo, keys := range l.r.repos {
		if !slices.Equal(mapValues(keys), []string{"my new long password"}) {
			t.Fatalf("%s keys %v", repo, keys)
		}
	}
}

// keepFake is a restic with restore points that can be tagged.
type keepFake struct {
	calls []string
	snaps []resticSnapshot
	fail  bool
	n     int
}

func fakeSnapshotID(n int) string { return fmt.Sprintf("%08x", n) + strings.Repeat("c", 56) }

func (k *keepFake) run(_ context.Context, _ []string, name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	k.calls = append(k.calls, c)
	switch {
	case strings.HasPrefix(c, "restic snapshots"):
		b, _ := json.Marshal(k.snaps)
		return string(b), nil
	case strings.HasPrefix(c, "restic tag"):
		if k.fail {
			return "Fatal: unable to create lock", errors.New("exit 1")
		}
		id := args[len(args)-1]
		for i := range k.snaps {
			if k.snaps[i].ID == id {
				if args[1] == "--add" {
					k.snaps[i].Tags = append(k.snaps[i].Tags, args[2])
				} else {
					k.snaps[i].Tags = slices.DeleteFunc(k.snaps[i].Tags, func(t string) bool { return t == args[2] })
				}
				k.n++
				k.snaps[i].ID = fakeSnapshotID(0xf0000000 + k.n) // restic writes it again with a new ID
				k.snaps[i].ShortID = k.snaps[i].ID[:8]
			}
		}
	}
	return "", nil
}

func keepLab(t *testing.T, n, kept int) (*keepFake, map[string]ops.Handler) {
	t.Helper()
	f, env := newFakeSys(t, true, true)
	withRestic(f, env)
	op, _, _ := configurePayload(t, env, nil)
	h := BackupActions(env)
	if _, err := h["backup.configure"](context.Background(), op); err != nil {
		t.Fatal(err)
	}
	k := &keepFake{}
	for i := range n {
		id := fakeSnapshotID(0xa0 + i)
		s := resticSnapshot{ID: id, ShortID: id[:8], Tags: []string{"servernest"}}
		if i < kept {
			s.Tags = append(s.Tags, keepTag)
		}
		k.snaps = append(k.snaps, s)
	}
	env.RunEnv = k.run
	return k, h
}

func TestBackupKeepForever(t *testing.T) {
	k, h := keepLab(t, 3, 0)
	target := k.snaps[1]
	out, err := runOp(t, h, "backup.keep", `{"snapshot":"`+target.ShortID+`","keep":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.calls, "restic tag --add servernest-keep "+target.ID) {
		t.Fatalf("calls %v", k.calls)
	}
	rows := out["snapshots"].([]map[string]any)
	keptRows := 0
	for _, r := range rows {
		if r["kept"] == true {
			keptRows++
		}
	}
	if len(rows) != 3 || keptRows != 1 {
		t.Fatalf("rows %v", rows)
	}

	// Asking again changes nothing; stopping removes the tag.
	k.calls = nil
	newID := k.snaps[1].ShortID
	if _, err := runOp(t, h, "backup.keep", `{"snapshot":"`+newID+`","keep":true}`); err != nil || slices.ContainsFunc(k.calls, func(c string) bool { return strings.HasPrefix(c, "restic tag") }) {
		t.Fatalf("second keep: %v %v", err, k.calls)
	}
	if _, err := runOp(t, h, "backup.keep", `{"snapshot":"`+newID+`","keep":false}`); err != nil {
		t.Fatal(err)
	}
	if k.snaps[1].kept() {
		t.Fatal("still kept")
	}
}

func TestBackupKeepForeverRefusals(t *testing.T) {
	k, h := keepLab(t, maxKept+1, maxKept)
	free := k.snaps[maxKept].ShortID
	if _, err := runOp(t, h, "backup.keep", `{"snapshot":"`+free+`","keep":true}`); err == nil || !strings.Contains(err.Error(), "stop keeping one first") {
		t.Fatalf("limit: %v", err)
	}
	// Stopping is always allowed, also at the limit.
	if _, err := runOp(t, h, "backup.keep", `{"snapshot":"`+k.snaps[0].ShortID+`","keep":false}`); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		`{"snapshot":"12345678","keep":true}`, // not in the storage
		`{"snapshot":"--remove","keep":true}`,
		`{"snapshot":"` + free + `","keep":true,"target":"other"}`,
		`{"snapshot":"` + free + `","keep":true,"x":1}`,
		`{"snapshot":"` + free + `","keep":true,"target":"copy"}`, // no second place here
	} {
		k.calls = nil
		if _, err := runOp(t, h, "backup.keep", p); err == nil {
			t.Errorf("accepted %s", p)
		}
		if slices.ContainsFunc(k.calls, func(c string) bool { return strings.HasPrefix(c, "restic tag") }) {
			t.Errorf("%s: tagged something", p)
		}
	}
	k.fail = true
	if _, err := runOp(t, h, "backup.keep", `{"snapshot":"`+k.snaps[0].ShortID+`","keep":true}`); err == nil {
		t.Fatal("a failed tag must fail")
	}
}

func TestTargetPayloadAndRows(t *testing.T) {
	for p, want := range map[string]string{`{}`: "", `{"target":""}`: "", `{"target":"copy"}`: "copy"} {
		if got, err := targetPayload(&ops.Operation{Payload: json.RawMessage(p)}); err != nil || got != want {
			t.Errorf("%s: %q %v", p, got, err)
		}
	}
	for _, p := range []string{`{"target":"main"}`, `{"target":"copy","x":1}`, `{"target":1}`, `[]`} {
		if _, err := targetPayload(&ops.Operation{Payload: json.RawMessage(p)}); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	// The list shows the newest 60, plus every kept one even when it is older.
	var snaps []resticSnapshot
	for i := range 80 {
		s := resticSnapshot{ShortID: strings.Repeat("a", 6) + string(rune('a'+i/26)) + string(rune('a'+i%26))}
		if i == 0 {
			s.Tags = []string{keepTag}
		}
		snaps = append(snaps, s)
	}
	rows := snapshotRows(snaps)
	if len(rows) != 61 || rows[60]["id"] != snaps[0].ShortID || rows[60]["kept"] != true || rows[0]["id"] != snaps[79].ShortID {
		t.Fatalf("rows %d %v", len(rows), rows[60])
	}
}

// An address for the copy that reaches the main repository (another name, IP or port) is refused:
// the repository IDs match (servernest.io#225 review L1).
func TestBackupCopyRefusesTheMainRepositoryUnderAnotherName(t *testing.T) {
	l := newSFTPLab(t)
	if _, err := l.configure(t, nil); err != nil {
		t.Fatal(err)
	}
	var mainRepo string
	for repo := range l.r.repos {
		mainRepo = repo
	}
	l.r.sameAs = map[string]string{copyRepo: mainRepo}
	_, err := l.configureCopy(t, nil)
	if err == nil || !strings.Contains(err.Error(), "same backup repository as the main storage") {
		t.Fatalf("alias of the main repository: %v", err)
	}
	if l.f.exists("state/backup/config-copy.json") {
		t.Fatal("the main repository was saved as the copy")
	}
	// A really separate place still works.
	l.r.sameAs = nil
	if _, err := l.configureCopy(t, nil); err != nil {
		t.Fatal(err)
	}
}

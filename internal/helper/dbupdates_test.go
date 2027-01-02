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

func TestAptPolicy(t *testing.T) {
	cur, cand := aptPolicy("mariadb-server:\n  Installed: 1:11.8.5+maria~deb12\n  Candidate: 1:11.8.6+maria~deb12\n  Version table:\n")
	if cur != "1:11.8.5+maria~deb12" || cand != "1:11.8.6+maria~deb12" {
		t.Fatal(cur, cand)
	}
}

func dbUpdateEnv(t *testing.T, policy string) (*AppEnv, *[]string) {
	t.Helper()
	root := t.TempDir()
	calls := &[]string{}
	env := &AppEnv{Root: root, StateDir: filepath.Join(root, "state")}
	env.Run = func(_ context.Context, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		*calls = append(*calls, c)
		switch {
		case name == "apt-cache":
			return policy, nil
		case strings.Contains(c, "is-active"):
			return "active\n", nil
		}
		return "", nil
	}
	for _, f := range []string{mariadbAptSrc, "/usr/sbin/mariadbd", "/usr/bin/mariadb"} {
		p := filepath.Join(root, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, nil, 0o755)
	}
	return env, calls
}

func TestDBUpdateApplyOnlyTouchesTheDatabase(t *testing.T) {
	env, calls := dbUpdateEnv(t, "x:\n  Installed: 1\n  Candidate: 2\n")
	h := DBUpdateActions(env)
	if _, err := h["db.updates.apply"](context.Background(), phpOp("db.updates.apply", `{"extra":"x"}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	out, err := h["db.updates.apply"](context.Background(), phpOp("db.updates.apply", `{}`))
	if err != nil {
		t.Fatal(err, *calls)
	}
	if out.(map[string]any)["changed"] != true {
		t.Fatal(out)
	}
	got := strings.Join(*calls, "\n")
	if !strings.Contains(got, "--only-upgrade") || !strings.Contains(got, "install mariadb-server") || !strings.Contains(got, "systemctl restart mariadb") {
		t.Fatal(got)
	}
}

func TestDBUpdateNothingToDo(t *testing.T) {
	env, calls := dbUpdateEnv(t, "x:\n  Installed: 2\n  Candidate: 2\n")
	if _, err := DBUpdateActions(env)["db.updates.apply"](context.Background(), phpOp("db.updates.apply", `{}`)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(*calls, "\n"), "restart") {
		t.Fatal("restarted with nothing to install")
	}
}

func TestDBUpdatesIncludePostgres(t *testing.T) {
	env, calls := dbUpdateEnv(t, "x:\n  Installed: 1\n  Candidate: 2\n")
	_ = writeAtomic(env.pgStatePath(), "18\n", 0o600)
	for _, f := range []string{pgAptSrc, pgBinDir("18") + "/postgres"} {
		p := filepath.Join(env.Root, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, nil, 0o755)
	}
	out, err := DBUpdateActions(env)["db.updates.apply"](context.Background(), phpOp("db.updates.apply", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	items := out.(map[string]any)["items"].([]dbUpdateItem)
	if len(items) != 2 || items[0].Engine != "MariaDB" || items[1].Engine != "PostgreSQL" || !items[1].Changed {
		t.Fatalf("items %+v", items)
	}
	got := strings.Join(*calls, "\n")
	if !strings.Contains(got, "install postgresql-18 postgresql-client-18") || !strings.Contains(got, "systemctl restart postgresql@18-main") {
		t.Fatal(got)
	}
}

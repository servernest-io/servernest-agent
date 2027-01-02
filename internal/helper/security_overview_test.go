// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSecurityOverviewReadsEverything(t *testing.T) {
	s := newSSHSys(t) // has sshd and every command the other status checks need
	h := SecurityActions(s.env)
	out, err := h["security.status"](context.Background(), auOp("security.status", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	for _, k := range []string{"firewall", "fail2ban", "auto_updates", "ssh", "clamav", "apparmor", "selinux"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if _, err := h["security.status"](context.Background(), auOp("security.status", `{"x":1}`)); err == nil {
		t.Error("options accepted")
	}
}

func TestAppArmorStatus(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	if st := env.aaStatus(); st["available"] != false || st["enabled"] != false {
		t.Errorf("no apparmor: %v", st)
	}
	write := func(p, body string) {
		full := filepath.Join(f.root, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	write(aaEnabledFile, "Y\n")
	write(aaProfilesFile, "/usr/sbin/a (enforce)\n/usr/sbin/b (enforce)\n/usr/sbin/c (complain)\n")
	st := env.aaStatus()
	if st["enabled"] != true || st["enforce"] != 2 || st["complain"] != 1 {
		t.Errorf("status %v", st)
	}
}

func TestSELinuxStatus(t *testing.T) {
	f, env := newFakeSys(t, false, false)
	if st := env.seStatus(); st["available"] != false || st["mode"] != "disabled" {
		t.Errorf("no selinux: %v", st)
	}
	full := filepath.Join(f.root, seEnforceFile)
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	for body, want := range map[string]string{"1\n": "enforcing", "0": "permissive", "x": "unknown"} {
		_ = os.WriteFile(full, []byte(body), 0o644)
		if st := env.seStatus(); st["available"] != true || st["mode"] != want {
			t.Errorf("%q: %v", body, st)
		}
	}
}

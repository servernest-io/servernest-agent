// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Tests for the review of servernest.io#286: fail closed, mixed families, never another
// branch, and an undo that really brings the service back.

// Debian's 8.2 already at the security version: the suite is there and nothing newer waits.
const policyDebianSecurityCurrent = `php8.2-fpm:
  Installed: 8.2.28-1~deb12u1
  Candidate: 8.2.28-1~deb12u1
  Version table:
 *** 8.2.28-1~deb12u1 500
        500 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages
        100 /var/lib/dpkg/status
     8.2.26-1~deb12u1 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
`

func statusBranch(t *testing.T, env *AppEnv, branch string) phpBranchStatus {
	t.Helper()
	out, err := runPHPOp(t, env, "php.security.status", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range out.(phpSecStatus).Branches {
		if b.Branch == branch {
			return b
		}
	}
	t.Fatalf("no branch %s in %+v", branch, out)
	return phpBranchStatus{}
}

func TestPHPSecurityStatusAptFailsClosed(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name, policy, installed string
		busy, recentLists       bool
		want                    *bool
	}{
		{"security update waits", policyDebianSecurity, "8.2.26-1~deb12u1", false, false, &yes},
		{"security suite, nothing newer", policyDebianSecurityCurrent, "8.2.28-1~deb12u1", false, false, &no},
		{"no security suite at all: unknown", policyDebianPointRelease, "8.2.26-1~deb12u1", false, false, nil},
		{"lists not refreshed and old: unknown", policyDebianSecurityCurrent, "8.2.28-1~deb12u1", true, false, nil},
		{"lists not refreshed but recent", policyDebianSecurityCurrent, "8.2.28-1~deb12u1", true, true, &no},
		{"old lists still show a pending fix", policyDebianSecurity, "8.2.26-1~deb12u1", true, false, &yes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, env := newFakePkgs(t, "apt")
			f.installed["php8.2-fpm"] = instPkg{"php8.2-fpm", tc.installed, "php8.2", "amd64"}
			if tc.busy {
				f.activeJobs = "active\n"
			}
			if tc.recentLists {
				mustWrite(t, filepath.Join(f.root, "var/lib/apt/lists/x_InRelease"), "")
			} else if tc.busy {
				lists := filepath.Join(f.root, "var/lib/apt/lists")
				mustWrite(t, filepath.Join(lists, "x_InRelease"), "")
				old := time.Now().Add(-3 * 24 * time.Hour)
				if err := os.Chtimes(lists, old, old); err != nil {
					t.Fatal(err)
				}
			}
			run := env.Run
			env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "apt-cache" && args[0] == "policy" && args[len(args)-1] == "php8.2-fpm" {
					return tc.policy, nil
				}
				return run(ctx, name, args...)
			}
			b := statusBranch(t, env, "8.2")
			if b.Origin != "distro" || !reflect.DeepEqual(b.Security, tc.want) {
				t.Errorf("origin %s security %v, want %v", b.Origin, ptrBool(b.Security), ptrBool(tc.want))
			}
		})
	}
}

func ptrBool(b *bool) string {
	if b == nil {
		return "unknown"
	}
	if *b {
		return "true"
	}
	return "false"
}

func TestPHPSecurityStatusDnfWithoutAdvisories(t *testing.T) {
	_, env := newFakePkgs(t, "dnf")
	run := env.Run
	asked := 0
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "dnf" && len(args) > 1 && args[1] == "updateinfo" {
			asked++
			return "", nil // repositories without updateinfo: dnf lists nothing at all
		}
		return run(ctx, name, args...)
	}
	if b := statusBranch(t, env, "8.3"); b.Origin != "distro" || b.Security != nil {
		t.Errorf("no advisories means unknown, not up to date: %+v", b)
	}
	if asked != 1 {
		t.Errorf("updateinfo asked %d times", asked)
	}
}

func TestPHPSecurityMixedFamilies(t *testing.T) {
	f, env := newFakePkgs(t, "dnf")
	// The system's PHP 8.3 (php-fpm) and Remi's 8.3 (php83-php-fpm) side by side.
	f.installed["php83-php-fpm"] = instPkg{"php83-php-fpm", "8.3.18-1.el9.remi", "php83-php", "x86_64"}
	f.offered["php83-php-fpm"] = "8.3.20-1.el9.remi"
	if b := statusBranch(t, env, "8.3"); !b.Mixed || b.Security != nil || b.Candidate != "" {
		t.Errorf("mixed branch reported as %+v", b)
	}
	f.calls = nil
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "not_started" || o.Reason != "mixed_sources" || f.ran("systemd-run") {
		t.Fatalf("mixed families must not be updated: %s (%s) %v", o.Result, o.Reason, f.calls)
	}
}

func TestPHPSecurityUpdateUndoesAnotherBranch(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	// A sibling from the same source that would land on 8.4: the check after the upgrade undoes it.
	f.offered["php8.3-mysql"] = "8.4.1-1+deb12u1"
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "undone" || !strings.Contains(o.Error, "another PHP version") || !strings.Contains(o.Error, "php8.3-mysql") {
		t.Fatalf("result %s error %q", o.Result, o.Error)
	}
	if got := f.installed["php8.3-mysql"].Version; got != "8.3.26-1+deb12u1" {
		t.Errorf("php8.3-mysql is %s after the undo", got)
	}
}

func TestPHPSecurityUpdateFPMConfigBreaksAfterUpgrade(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "php-fpm8.3" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			if f.upgraded {
				return "ERROR: failed to load configuration file", errors.New("exit status 78")
			}
			return "", nil
		}
		return run(ctx, name, args...)
	}
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "undone" || o.After == nil || o.After.Config != "php_fpm_config" || o.AfterUndo == nil || !o.AfterUndo.OK {
		t.Fatalf("result %s after %+v after undo %+v", o.Result, o.After, o.AfterUndo)
	}
	// No reload with the broken config; after the undo the unit is reloaded (or restarted) for real.
	if f.ran("systemctl try-reload-or-restart") || !f.ran("systemctl reload-or-restart -- php8.3-fpm.service") {
		t.Errorf("calls %v", f.calls)
	}
}

func TestPHPSecurityUpdateServiceStaysDownAfterUndo(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.downAfter["php8.3-fpm.service"] = true
	f.stuck["php8.3-fpm.service"] = true
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "undo_failed" || o.Undone || !strings.Contains(o.UndoError, "php8.3-fpm.service") {
		t.Fatalf("result %s undo error %q", o.Result, o.UndoError)
	}
}

func TestPHPSecurityUpdateUndoFails(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.brokenAfter = true
	f.undoFails = true
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "undo_failed" || o.Undone || o.UndoError == "" {
		t.Fatalf("result %s undo error %q", o.Result, o.UndoError)
	}
}

func TestStrictJSON(t *testing.T) {
	type pkg struct {
		Name string `json:"name"`
	}
	type payload struct {
		Branch   string            `json:"branch"`
		Packages []pkg             `json:"packages"`
		Labels   map[string]string `json:"labels"`
	}
	typ := reflect.TypeOf(&payload{})
	for _, ok := range []string{`{"branch":"8.3"}`, `{"branch":"8.3","packages":[{"name":"a"},{"name":"b"}],"labels":{"x":"1"}}`, ` {"branch":"8.3"} `} {
		if err := strictJSON([]byte(ok), typ); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"branch":"8.3","branch":"8.4"}`,
		`{"Branch":"8.3"}`,
		`{"branch":"8.3"} {}`,
		`{"branch":"8.3"}]`,
		`{"packages":[{"name":"a","name":"b"}]}`,
		`{"packages":[{"Name":"a"}]}`,
		`{"labels":{"x":"1","x":"2"}}`,
		`{"other":1}`,
		``,
		strings.Repeat(`[`, 40) + strings.Repeat(`]`, 40),
	} {
		if err := strictJSON([]byte(bad), typ); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func FuzzStrictJSON(f *testing.F) {
	type payload struct {
		Branch string `json:"branch"`
	}
	for _, s := range []string{`{"branch":"8.3"}`, `{"branch":"8.3","branch":"8.4"}`, `[{}]`, `{`} {
		f.Add(s)
	}
	typ := reflect.TypeOf(&payload{})
	f.Fuzz(func(t *testing.T, s string) {
		_ = strictJSON([]byte(s), typ) // must not panic
	})
}

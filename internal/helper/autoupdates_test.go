// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

type auSys struct {
	*fakeSys
	env      *AppEnv
	dump     string
	dumpFail bool
	failOn   map[string]bool
	// beforeDump is what apt-config prints while ServerNest's file isn't there yet (another panel's rules).
	beforeDump string
	// enabled answers "systemctl is-enabled <unit>".
	enabled map[string]bool
}

func auOp(t, payload string) *ops.Operation {
	return &ops.Operation{ID: "op_1", Type: t, Payload: json.RawMessage(payload)}
}

func newAuSys(t *testing.T, installed bool) *auSys {
	t.Helper()
	f, env := newFakeSys(t, false, false)
	s := &auSys{fakeSys: f, env: env, failOn: map[string]bool{}, enabled: map[string]bool{}}
	bin := filepath.Join(f.root, auBin)
	_ = os.MkdirAll(filepath.Dir(bin), 0o755)
	if installed {
		_ = os.WriteFile(bin, nil, 0o755)
	}
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		f.calls = append(f.calls, c)
		if s.failOn[c] {
			return "E: test failure", errors.New("exit 1")
		}
		switch {
		case c == "apt-config dump":
			if s.dumpFail {
				return "E: Syntax error", errors.New("exit 100")
			}
			if s.dump != "" {
				return s.dump, nil
			}
			// Before ServerNest's file exists, apt has no periodic value of its own here.
			conf, err := os.ReadFile(filepath.Join(f.root, auConf))
			if err != nil {
				return s.beforeDump, nil
			}
			return auDumpFor(string(conf)), nil
		case strings.HasPrefix(c, "apt-get install"):
			_ = os.WriteFile(bin, nil, 0o755)
		case strings.HasPrefix(c, "systemctl is-enabled "):
			if s.enabled[strings.TrimPrefix(c, "systemctl is-enabled ")] {
				return "enabled\n", nil
			}
			return "disabled\n", errors.New("exit 1")
		}
		return "", nil
	}
	env.Run, env.RunLarge = run, run
	s.env = env
	return s
}

// auDumpFor is what apt-config prints for the file we wrote (only the keys that matter): the periodic
// value and the patterns, as written.
func auDumpFor(conf string) string {
	var b strings.Builder
	periodic := "0"
	if m := regexp.MustCompile(`APT::Periodic::Unattended-Upgrade "(\d+)";`).FindStringSubmatch(conf); m != nil {
		periodic = m[1]
	}
	b.WriteString("APT::Periodic::Unattended-Upgrade \"" + periodic + "\";\n")
	if periodic != "0" {
		for _, m := range regexp.MustCompile(`(?m)^\t"([^"]+)";$`).FindAllStringSubmatch(conf, -1) {
			b.WriteString("Unattended-Upgrade::Origins-Pattern:: \"" + m[1] + "\";\n")
		}
	}
	return b.String()
}

func TestAutoUpdatesConfig(t *testing.T) {
	c := auConfig(auSettings{Enabled: true, Reboot: true, RebootHour: 3}, auRules{})
	for _, want := range []string{`APT::Periodic::Unattended-Upgrade "1";`, "#clear Unattended-Upgrade::Allowed-Origins;", "#clear Unattended-Upgrade::Origins-Pattern;",
		`"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";`, `"origin=Ubuntu,archive=${distro_codename}-security";`,
		`Unattended-Upgrade::Automatic-Reboot "true";`, `Unattended-Upgrade::Automatic-Reboot-Time "03:00";`} {
		if !strings.Contains(c, want) {
			t.Errorf("config misses %q:\n%s", want, c)
		}
	}
	if c := auConfig(auSettings{Enabled: true}, auRules{}); !strings.Contains(c, `Automatic-Reboot "false"`) || strings.Contains(c, "Reboot-Time") {
		t.Errorf("no-restart config:\n%s", c)
	}
	if c := auConfig(auSettings{}, auRules{}); !strings.Contains(c, `Unattended-Upgrade "0"`) || strings.Contains(c, "Unattended-Upgrade \"1\"") {
		t.Errorf("off config:\n%s", c)
	}
}

func TestAutoUpdatesValidate(t *testing.T) {
	for _, h := range []int{-1, 24, 99} {
		if _, err := auValidate(auSettings{RebootHour: h}); err == nil {
			t.Errorf("hour %d accepted", h)
		}
	}
}

func TestAutoUpdatesParseLog(t *testing.T) {
	log := "2026-11-01 INFO Starting unattended upgrades script\n2026-11-01 ERROR old failure\n" +
		"2026-11-02 INFO Starting unattended upgrades script\n2026-11-02 INFO Packages that will be upgraded: libssl3 openssl\n2026-11-02 INFO All upgrades installed\n"
	if r, n := auParseLog(log); r != "installed" || n != 2 {
		t.Errorf("got %q %d", r, n)
	}
	if r, _ := auParseLog("x INFO Starting unattended upgrades script\ny INFO No packages found that can be upgraded unattended and no pending auto-removals\n"); r != "none" {
		t.Errorf("got %q", r)
	}
	if r, _ := auParseLog("x INFO Starting unattended upgrades script\ny ERROR dpkg returned an error\nz INFO All upgrades installed\n"); r != "error" {
		t.Errorf("got %q", r)
	}
}

func TestAutoUpdatesInstallAndSet(t *testing.T) {
	s := newAuSys(t, false)
	h := AutoUpdateActions(s.env)
	ctx := context.Background()
	out, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`))
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["installed"] != true || m["changed"] != true {
		t.Errorf("out %v", m)
	}
	calls := strings.Join(s.calls, "\n")
	for _, want := range []string{"apt-get install -y --no-install-recommends unattended-upgrades", "apt-config dump", "systemctl enable --now apt-daily.timer apt-daily-upgrade.timer"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	st := s.env.auStatus(ctx)
	if st["active"] != true || st["security_only"] != true || st["enabled"] != true {
		t.Errorf("status %v", st)
	}
	conf := s.read(t, auConf)

	// A broken check puts the old file back and keeps the old settings.
	s.dumpFail = true
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":true,"reboot_hour":1}`)); err == nil {
		t.Fatal("failed check accepted")
	}
	s.dumpFail = false
	if s.read(t, auConf) != conf || s.env.auSaved().Reboot {
		t.Error("changed after a failed check")
	}

	// Another file that adds non-security origins is refused.
	s.dump = "APT::Periodic::Unattended-Upgrade \"1\";\nUnattended-Upgrade::Allowed-Origins:: \"Debian:stable\";\n"
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":1}`)); err == nil || !strings.Contains(err.Error(), "overrides") {
		t.Fatalf("got %v", err)
	}
	if s.read(t, auConf) != conf {
		t.Error("kept a config that was overridden")
	}
	s.dump = ""

	// Off writes off and never removes the package.
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":false,"reboot":false,"reboot_hour":4}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.read(t, auConf), `Unattended-Upgrade "0"`) || slices.ContainsFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, "apt-get remove") }) {
		t.Error("off")
	}
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":true,"reboot_hour":24}`)); err == nil {
		t.Error("hour 24 accepted")
	}
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":true,"reboot_hour":4,"x":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestAutoUpdatesStatusReadsStampAndReboot(t *testing.T) {
	s := newAuSys(t, true)
	s.dump = "APT::Periodic::Unattended-Upgrade \"0\";\n"
	st := s.env.auStatus(context.Background())
	if st["reboot_required"] != false || st["last_run"] != "" {
		t.Errorf("status %v", st)
	}
	for _, p := range []string{auRebootF, auStamp} {
		f := filepath.Join(s.root, p)
		_ = os.MkdirAll(filepath.Dir(f), 0o755)
		_ = os.WriteFile(f, nil, 0o644)
	}
	stamp := time.Date(2026, 11, 2, 6, 0, 0, 0, time.UTC)
	_ = os.Chtimes(filepath.Join(s.root, auStamp), stamp, stamp)
	st = s.env.auStatus(context.Background())
	if st["reboot_required"] != true || st["last_run"] != "2026-11-02T06:00:00Z" {
		t.Errorf("status %v", st)
	}
}

func TestAllUpdatesSkipOtherSources(t *testing.T) {
	h := 3
	s, err := auValidate(auSettings{Enabled: true, Scope: auScopeAll, Day: 1, Hour: &h})
	if err != nil {
		t.Fatal(err)
	}
	if c := auConfig(s, auRules{}); !strings.Contains(c, "-updates") || strings.Contains(c, "origin=*") || strings.Contains(c, "MariaDB") {
		t.Error(c)
	}
	if c := dnfAutoConfig(s); !strings.Contains(c, "upgrade_type = default") || !strings.Contains(c, "excludepkgs = MariaDB-*") {
		t.Error(c)
	}
	// Docker's own packages stay put on "all updates" (app#449); "security" excludes nothing.
	for _, p := range []string{"docker-ce*", "docker-*-plugin", "containerd.io"} {
		if c := dnfAutoConfig(s); !strings.Contains(c, p) {
			t.Errorf("all updates must exclude %s:\n%s", p, c)
		}
	}
	sec := s
	sec.Scope = auScopeSecurity
	if c := dnfAutoConfig(sec); strings.Contains(c, "excludepkgs") {
		t.Errorf("security only must not exclude anything:\n%s", c)
	}
	if c := dnfAutoTimerDrop(s); !strings.Contains(c, "OnCalendar=Mon *-*-* 03:00:00") {
		t.Error(c)
	}
	if c := zypperAutoUnit(s, "/usr/bin/servernest-agent", "/var/lib/servernest-helper"); !strings.Contains(c, " -kind all\n") || strings.Contains(c, zypperKindSecurity) {
		t.Error(c)
	}
	if a := strings.Join(zypperArgs(true), " "); strings.Contains(a, "--category security") {
		t.Error(a)
	}
	for _, bad := range []auSettings{{Scope: "x"}, {Day: 8}, {Hour: new(int)}} {
		if bad.Hour != nil {
			*bad.Hour = 24
		}
		if _, err := auValidate(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestPHPSourcesIncludedWithoutAPanel(t *testing.T) {
	for _, s := range []auSettings{{Enabled: true, Scope: auScopeSecurity}, {Enabled: true, Scope: auScopeAll}} {
		c := auConfig(s, auRules{})
		if !strings.Contains(c, auOriginSury) || !strings.Contains(c, auOriginOndrej) {
			t.Errorf("%s: %s", s.Scope, c)
		}
	}
	if !strings.Contains(dnfAutoServiceDrop(), "--enablerepo=servernest-remi-safe upgrade") {
		t.Error(dnfAutoServiceDrop())
	}
}

// TestAutoUpdatesInstallScope: "update a test server first" (servernest.io#479) runs the other servers' full
// update with a one-off kind of update, and the saved rules (what the timer uses) come back on every path.
func TestAutoUpdatesInstallScope(t *testing.T) {
	for _, tc := range []struct {
		name     string
		payload  string
		failRun  bool
		wantErr  string
		wantRun  bool // the run used all origins
		wantKept bool // the saved security-only rules are on disk afterwards
	}{
		{name: "empty keeps the saved kind", payload: `{}`, wantKept: true},
		{name: "all for one run", payload: `{"scope":"all"}`, wantRun: true, wantKept: true},
		{name: "security for one run", payload: `{"scope":"security"}`, wantKept: true},
		{name: "rules come back after a failed run", payload: `{"scope":"all"}`, failRun: true, wantErr: "could not be installed", wantRun: true, wantKept: true},
		{name: "unknown kind", payload: `{"scope":"everything"}`, wantErr: "unknown kind"},
		{name: "empty kind", payload: `{"scope":""}`, wantErr: "unknown kind"},
		{name: "null kind", payload: `{"scope":null}`, wantErr: "unknown kind"},
		{name: "unknown field", payload: `{"scope":"all","reboot":true}`, wantErr: "invalid options"},
		{name: "case variant", payload: `{"Scope":"all"}`, wantErr: "invalid options"},
		{name: "repeated key", payload: `{"scope":"security","scope":"all"}`, wantErr: "invalid options"},
		{name: "not an object", payload: `["all"]`, wantErr: "invalid options"},
		{name: "null payload", payload: `null`, wantErr: "invalid options"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newAuSys(t, true)
			h := AutoUpdateActions(s.env)
			ctx := context.Background()
			if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`)); err != nil {
				t.Fatal(err)
			}
			saved := s.read(t, auConf)
			inner := s.env.Run
			ranAll, ran := false, false
			s.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "systemd-run" {
					ran = true
					ranAll = strings.Contains(s.read(t, auConf), `"origin=Debian,codename=${distro_codename}-updates";`)
					if tc.failRun {
						return "E: broken", errors.New("exit 1")
					}
				}
				return inner(ctx, name, args...)
			}
			_, err := h["autoupdates.install"](ctx, auOp("autoupdates.install", tc.payload))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
			if tc.wantErr != "" && !tc.failRun && ran {
				t.Error("ran updates for a refused payload")
			}
			if ranAll != tc.wantRun {
				t.Errorf("ran with all origins = %v, want %v", ranAll, tc.wantRun)
			}
			if got := s.read(t, auConf); got != saved {
				t.Errorf("saved rules not back after the run:\n%s", got)
			}
			if s.env.auSaved().Scope != auScopeSecurity {
				t.Errorf("saved kind changed to %q", s.env.auSaved().Scope)
			}
		})
	}
}

func FuzzAutoUpdatesInstallPayload(f *testing.F) {
	for _, s := range []string{`{}`, `{"scope":"all"}`, `{"scope":"security"}`, `{"scope":"ALL"}`, `{"scope":1}`, `null`, `{"scope":"all","x":1}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, payload string) {
		saved := auSettings{Enabled: true, Scope: auScopeSecurity, RebootHour: 3}
		run, override, err := auInstallSettings(auOp("autoupdates.install", payload), saved)
		if err != nil {
			return
		}
		if run.Scope != auScopeSecurity && run.Scope != auScopeAll {
			t.Fatalf("accepted kind %q from %q", run.Scope, payload)
		}
		if override != (run.Scope != saved.Scope) {
			t.Fatalf("override %v for %q", override, payload)
		}
		if run.Enabled != saved.Enabled || run.RebootHour != saved.RebootHour || run.Reboot != saved.Reboot || run.Day != saved.Day {
			t.Fatalf("payload %q changed more than the kind of update", payload)
		}
	})
}

// A one-off run that uses up the operation's time still puts the saved rules back on dnf and zypper,
// where that needs systemctl (lab test of 0.49.0: with the spent context the timer kept "all").
func TestAutoUpdatesInstallScopeRulesBackAfterDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		suse bool
		file string
		want string
	}{
		{name: "dnf", file: dnfAutoConf, want: "upgrade_type = security\n"},
		{name: "zypper", suse: true, file: zypperSvcPath, want: zypperKindSecurity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldR, oldS := rhelLayout, suseLayout
			t.Cleanup(func() { rhelLayout, suseLayout = oldR, oldS })
			rhelLayout, suseLayout = true, tc.suse
			s := newAuSys(t, true)
			for _, bin := range []string{dnfAutoBin, zypperBin} {
				p := filepath.Join(s.root, bin)
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				_ = os.WriteFile(p, nil, 0o755)
			}
			h := AutoUpdateActions(s.env)
			if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`)); err != nil {
				t.Fatal(err)
			}
			saved := s.read(t, tc.file)
			if !strings.Contains(saved, tc.want) {
				t.Fatalf("saved rules are not security only:\n%s", saved)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			inner := s.env.Run
			s.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if err := ctx.Err(); err != nil {
					return "", err // like exec.CommandContext with a spent context
				}
				if name == "systemctl" && len(args) > 1 && args[0] == "start" && args[1] == "--wait" {
					cancel() // the operation's time runs out while the update runs
					return "", errors.New("signal: killed")
				}
				return inner(ctx, name, args...)
			}
			s.env.RunLarge = s.env.Run
			if _, err := h["autoupdates.install"](ctx, auOp("autoupdates.install", `{"scope":"all"}`)); err == nil || !strings.Contains(err.Error(), "could not be installed") {
				t.Fatalf("got %v, want the failed run", err)
			}
			if got := s.read(t, tc.file); got != saved {
				t.Errorf("saved rules not back after the stopped run:\n%s", got)
			}
		})
	}
}

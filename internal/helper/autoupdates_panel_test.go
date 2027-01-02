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

const forgePasswd = "root:x:0:0:root:/root:/bin/bash\nforge:x:1000:1000::/home/forge:/bin/bash\n"

// servernest.io#568: Ubuntu Pro's security sources stay in, with or without another panel.
func TestAutoUpdatesKeepUbuntuPro(t *testing.T) {
	for _, panel := range []string{"", panelForge} {
		for _, s := range []auSettings{{Enabled: true}, {Enabled: true, Scope: auScopeAll}} {
			c := auConfig(s, auRules{panel: panel})
			if !strings.Contains(c, auOriginESMApps) || !strings.Contains(c, auOriginESMInfra) {
				t.Errorf("panel %q scope %q: Ubuntu Pro left out:\n%s", panel, s.Scope, c)
			}
		}
	}
}

// servernest.io#568: next to Forge or Ploi, PHP isn't updated on a schedule; it comes through urgent fixes.
func TestAutoUpdatesLeavePHPToThePanel(t *testing.T) {
	for _, panel := range []string{panelForge, panelPloi} {
		for _, s := range []auSettings{{Enabled: true}, {Enabled: true, Scope: auScopeAll}} {
			c := auConfig(s, auRules{panel: panel})
			if strings.Contains(c, auOriginSury) || strings.Contains(c, auOriginOndrej) {
				t.Errorf("%s %q: PHP sources still in:\n%s", panel, s.Scope, c)
			}
			if !strings.Contains(c, "-security") {
				t.Errorf("%s %q: security sources gone:\n%s", panel, s.Scope, c)
			}
		}
	}
	// The shared lists are never changed by leaving PHP out.
	_ = auSettings{}.origins(panelForge)
	if !strings.Contains(strings.Join(auOrigins, " "), auOriginOndrej) || !strings.Contains(strings.Join(auOriginsAll, " "), auOriginSury) {
		t.Error("leaving PHP out changed the shared list")
	}
}

// servernest.io#568: on a Forge server with weekly runs, turning updates on keeps weekly runs.
func TestAutoUpdatesKeepThePanelSchedule(t *testing.T) {
	for _, tc := range []struct {
		name, passwd, before, want string
	}{
		{"forge weekly", forgePasswd, "APT::Periodic::Unattended-Upgrade \"7\";\n", `Unattended-Upgrade "7";`},
		{"forge daily", forgePasswd, "APT::Periodic::Unattended-Upgrade \"1\";\n", `Unattended-Upgrade "1";`},
		{"forge had it off", forgePasswd, "APT::Periodic::Unattended-Upgrade \"0\";\n", `Unattended-Upgrade "1";`},
		{"forge, nothing set", forgePasswd, "", `Unattended-Upgrade "1";`},
		{"forge, odd value", forgePasswd, "APT::Periodic::Unattended-Upgrade \"7; rm\";\n", `Unattended-Upgrade "1";`},
		{"no panel weekly", "root:x:0:0:root:/root:/bin/bash\n", "APT::Periodic::Unattended-Upgrade \"7\";\n", `Unattended-Upgrade "1";`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newAuSys(t, true)
			writePasswd(t, s.env.Root, tc.passwd, "/home/forge")
			s.beforeDump = tc.before
			h := AutoUpdateActions(s.env)
			if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":4}`)); err != nil {
				t.Fatal(err)
			}
			if c := s.read(t, auConf); !strings.Contains(c, tc.want) {
				t.Errorf("want %s in:\n%s", tc.want, c)
			}
			st := s.env.auStatus(context.Background())
			if st["active"] != true || st["security_only"] != true || st["scope_applied"] != true {
				t.Errorf("status %v", st)
			}
		})
	}
}

// servernest.io#570: what was there before is written once, and never by what ServerNest set itself.
func TestAutoUpdatesRememberBeforeOnce(t *testing.T) {
	s := newAuSys(t, true)
	s.beforeDump = "APT::Periodic::Unattended-Upgrade \"7\";\n"
	s.enabled["apt-daily.timer"] = true
	h := AutoUpdateActions(s.env)
	ctx := context.Background()
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":false,"reboot":false,"reboot_hour":4}`)); err != nil {
		t.Fatal(err)
	}
	b, ok := s.env.auBeforeRead()
	if !ok || b.Periodic != "7" || !b.Timers["apt-daily.timer"] || b.Timers["apt-daily-upgrade.timer"] {
		t.Fatalf("before %+v %v", b, ok)
	}
	s.enabled["apt-daily-upgrade.timer"] = true
	if _, err := h["autoupdates.set"](ctx, auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":4}`)); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.env.auBeforeRead(); again.Periodic != "7" || again.Timers["apt-daily-upgrade.timer"] {
		t.Errorf("overwritten: %+v", again)
	}
	if fi, err := os.Stat(s.env.auBeforeFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", fi, err)
	}
}

// A file an older agent wrote means the old values are unknown: nothing is remembered.
func TestAutoUpdatesBeforeUnknownAfterOldAgent(t *testing.T) {
	s := newAuSys(t, true)
	_ = os.MkdirAll(filepath.Dir(filepath.Join(s.root, auConf)), 0o755)
	if err := os.WriteFile(filepath.Join(s.root, auConf), []byte(auConfig(auSettings{}, auRules{})), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.env.auRememberBefore(context.Background(), auAptTimers); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.env.auBeforeRead(); ok {
		t.Error("remembered ServerNest's own values as the server's")
	}
}

// servernest.io#568: rules from an older agent get Ubuntu Pro at start-up; a failed apt check keeps the old file.
func TestRefreshAutoUpdateRules(t *testing.T) {
	s := newAuSys(t, true)
	ctx := context.Background()
	if err := s.env.RefreshAutoUpdateRules(ctx); err != nil || len(s.calls) != 0 {
		t.Fatalf("no file: %v %v", err, s.calls)
	}
	old := strings.ReplaceAll(strings.ReplaceAll(auConfig(auSettings{Enabled: true}, auRules{}), "\t\""+auOriginESMApps+"\";\n", ""), "\t\""+auOriginESMInfra+"\";\n", "")
	path := filepath.Join(s.root, auConf)
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, []byte(old), 0o644)
	_ = os.MkdirAll(s.env.StateDir, 0o700)
	_ = os.WriteFile(s.env.auStateFile(), []byte(`{"enabled":true,"reboot":false,"reboot_hour":4}`), 0o600)

	s.dumpFail = true
	if err := s.env.RefreshAutoUpdateRules(ctx); err == nil || s.read(t, auConf) != old {
		t.Fatalf("failed check: %v", err)
	}
	s.dumpFail = false
	if err := s.env.RefreshAutoUpdateRules(ctx); err != nil {
		t.Fatal(err)
	}
	if c := s.read(t, auConf); !strings.Contains(c, auOriginESMApps) {
		t.Errorf("not refreshed:\n%s", c)
	}
	// Forge set up later: PHP goes out of the rules at the next start.
	writePasswd(t, s.env.Root, forgePasswd, "/home/forge")
	if err := s.env.RefreshAutoUpdateRules(ctx); err != nil {
		t.Fatal(err)
	}
	if c := s.read(t, auConf); strings.Contains(c, auOriginOndrej) {
		t.Errorf("PHP still in next to Forge:\n%s", c)
	}
	n := len(s.calls)
	if err := s.env.RefreshAutoUpdateRules(ctx); err != nil || len(s.calls) != n {
		t.Errorf("an unchanged file was written again: %v", s.calls[n:])
	}
}

func TestAutoUpdatesStatusNamesThePanel(t *testing.T) {
	s := newAuSys(t, true)
	if st := s.env.auStatus(context.Background()); st["panel"] != "" {
		t.Errorf("panel %v", st["panel"])
	}
	writePasswd(t, s.env.Root, forgePasswd, "/home/forge")
	if st := s.env.auStatus(context.Background()); st["panel"] != panelForge {
		t.Errorf("panel %v", st["panel"])
	}
}

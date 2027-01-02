// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// put writes a file under the fake root.
func put(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fileThere(root, p string) bool {
	_, err := os.Stat(filepath.Join(root, p))
	return err == nil
}

func putBefore(t *testing.T, env *AppEnv, json string) {
	t.Helper()
	if err := os.MkdirAll(env.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.auBeforeFile(), []byte(json), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreSettingsNothingToDo(t *testing.T) {
	s := newFwSys(t)
	if p := s.env.RestoreSettings(context.Background()); len(p) != 0 {
		t.Fatal(p)
	}
	for _, c := range s.calls {
		if strings.Contains(c, "enable") || strings.Contains(c, "disable") || strings.HasPrefix(c, "nft") || strings.Contains(c, "reload") {
			t.Errorf("changed something on a server ServerNest never changed: %q", c)
		}
	}
}

func TestRestoreUpdatesDebian(t *testing.T) {
	s := newFwSys(t)
	put(t, s.root, auConf, auConfig(auSettings{}, auRules{}))
	put(t, s.root, auTimerDrop, "[Timer]\n")
	putBefore(t, s.env, `{"periodic":"7","timers":{"apt-daily.timer":false,"apt-daily-upgrade.timer":true,"evil.service":true,"apt-daily.timer --now x":true}}`)
	if p := s.env.RestoreSettings(context.Background()); len(p) != 0 {
		t.Fatal(p)
	}
	if fileThere(s.root, auConf) || fileThere(s.root, auTimerDrop) {
		t.Error("ServerNest's update files are still there")
	}
	for _, want := range []string{"systemctl daemon-reload", "systemctl disable --now apt-daily.timer", "systemctl enable --now apt-daily-upgrade.timer"} {
		if !slices.Contains(s.calls, want) {
			t.Errorf("missing %q in %v", want, s.calls)
		}
	}
	for _, c := range s.calls {
		if strings.Contains(c, "evil") || strings.Contains(c, " x") {
			t.Errorf("ran a timer name nobody checked: %q", c)
		}
	}
}

func TestRestoreUpdatesSUSEStopsTheTimerFirst(t *testing.T) {
	s := newFwSys(t)
	put(t, s.root, zypperSvcPath, "[Service]\nExecStart=/usr/bin/servernest-agent zypper-patch\n")
	put(t, s.root, zypperTimerPath, "[Timer]\n")
	if p := s.env.RestoreSettings(context.Background()); len(p) != 0 {
		t.Fatal(p)
	}
	if fileThere(s.root, zypperSvcPath) || fileThere(s.root, zypperTimerPath) {
		t.Error("the update service that runs the agent's program is still there")
	}
	if i := slices.Index(s.calls, "systemctl disable --now "+zypperAutoTimer); i < 0 || i > slices.Index(s.calls, "systemctl daemon-reload") {
		t.Errorf("timer not turned off first: %v", s.calls)
	}
}

func TestRestoreDnf5Conf(t *testing.T) {
	for _, tc := range []struct {
		name, conf, saved, want string
		wantGone                bool
	}{
		{"someone else's file comes back", dnfAutoHeader + "ours\n", "[commands]\nemit_via = email\n", "[commands]\nemit_via = email\n", false},
		{"ours alone is removed", dnfAutoHeader + "ours\n", "", "", true},
		{"a file ServerNest didn't write stays", "[commands]\nmine\n", "", "[commands]\nmine\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFwSys(t)
			put(t, s.root, dnf5AutoConf, tc.conf)
			if tc.saved != "" {
				put(t, s.root, dnf5AutoConfSaved, tc.saved)
			}
			if p := s.env.RestoreSettings(context.Background()); len(p) != 0 {
				t.Fatal(p)
			}
			b, err := os.ReadFile(filepath.Join(s.root, dnf5AutoConf))
			if tc.wantGone {
				if err == nil {
					t.Error("still there")
				}
				return
			}
			if string(b) != tc.want || fileThere(s.root, dnf5AutoConfSaved) {
				t.Errorf("got %q", b)
			}
		})
	}
}

func TestRestoreSSH(t *testing.T) {
	s := newFwSys(t)
	put(t, s.root, sshHardenConf, "PermitRootLogin no\n")
	if p := s.env.RestoreSettings(context.Background()); len(p) != 0 {
		t.Fatal(p)
	}
	if fileThere(s.root, sshHardenConf) || !slices.Contains(s.calls, "sshd -t") {
		t.Errorf("not removed or not checked: %v", s.calls)
	}

	// sshd refuses the server's own settings: ServerNest's file stays, and it says so.
	s = newFwSys(t)
	put(t, s.root, sshHardenConf, "PermitRootLogin no\n")
	s.failOn["sshd -t"] = true
	p := s.env.RestoreSettings(context.Background())
	if len(p) != 1 || !strings.HasPrefix(p[0], "SSH: ") || !fileThere(s.root, sshHardenConf) {
		t.Errorf("problems %v, file there %v", p, fileThere(s.root, sshHardenConf))
	}
	if slices.Contains(s.calls, "systemctl reload "+sshService) {
		t.Error("reloaded with a config sshd refused")
	}
}

func TestRestoreFirewallBringsUFWBackBeforeDroppingOurRules(t *testing.T) {
	s := newFwSys(t)
	put(t, s.root, filepath.Join(unitDir, fwUnit), fwUnitFile)
	put(t, s.root, fwConfFile, "table inet servernest {}\n")
	if err := os.MkdirAll(s.env.fwDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(s.env.fwReplacedUFW(), nil, 0o600)
	if p := s.env.RestoreSettings(context.Background()); len(p) != 0 {
		t.Fatal(p)
	}
	ufw, drop := slices.Index(s.calls, "ufw --force enable"), slices.Index(s.calls, "nft delete table inet servernest")
	if ufw < 0 || drop < 0 || ufw > drop {
		t.Errorf("ufw must be back before our rules go: %v", s.calls)
	}
	if fileThere(s.root, filepath.Join(unitDir, fwUnit)) || fileThere(s.root, fwConfFile) {
		t.Error("firewall files still there")
	}
	if _, err := os.Stat(s.env.fwReplacedUFW()); err == nil {
		t.Error("marker still there")
	}
	if !slices.Contains(s.calls, "systemctl disable "+fwUnit) {
		t.Errorf("unit not disabled: %v", s.calls)
	}
}

func TestRestoreFirewallKeepsOurRulesWhenUFWFails(t *testing.T) {
	s := newFwSys(t)
	put(t, s.root, filepath.Join(unitDir, fwUnit), fwUnitFile)
	put(t, s.root, fwConfFile, "table inet servernest {}\n")
	_ = os.MkdirAll(s.env.fwDir(), 0o700)
	_ = os.WriteFile(s.env.fwReplacedUFW(), nil, 0o600)
	s.failOn["ufw --force enable"] = true
	p := s.env.RestoreSettings(context.Background())
	if len(p) != 1 || !strings.HasPrefix(p[0], "firewall: ") {
		t.Fatalf("problems %v", p)
	}
	if slices.Contains(s.calls, "nft delete table inet servernest") {
		t.Error("dropped our rules while ufw stayed off: the server would have no firewall")
	}
	if !fileThere(s.root, filepath.Join(unitDir, fwUnit)) || !fileThere(s.root, fwConfFile) || slices.Contains(s.calls, "systemctl disable "+fwUnit) {
		t.Errorf("ServerNest's firewall would be gone after a restart: %v", s.calls)
	}
}

// Each part runs, also when another fails.
func TestRestoreSettingsTriesEveryPart(t *testing.T) {
	s := newFwSys(t)
	put(t, s.root, auConf, "x")
	put(t, s.root, sshHardenConf, "PermitRootLogin no\n")
	put(t, s.root, filepath.Join(unitDir, fwUnit), fwUnitFile)
	s.failOn["systemctl daemon-reload"] = true
	s.failOn["sshd -t"] = true
	p := s.env.RestoreSettings(context.Background())
	if len(p) != 3 {
		t.Fatalf("want a problem from each part, got %v", p)
	}
	if fileThere(s.root, auConf) {
		t.Error("updates part didn't run")
	}
}

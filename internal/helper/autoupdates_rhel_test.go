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

func TestDnfAutoConfig(t *testing.T) {
	c := dnfAutoConfig(auSettings{Enabled: true})
	if !strings.Contains(c, "upgrade_type = security") || !strings.Contains(c, "reboot = never") {
		t.Fatal(c)
	}
	if c := dnfAutoConfig(auSettings{Enabled: true, Reboot: true}); !strings.Contains(c, "reboot = when-needed") {
		t.Fatal(c)
	}
	if d := dnfAutoTimerDrop(auSettings{Reboot: true, RebootHour: 3}); !strings.Contains(d, "*-*-* 03:00:00") {
		t.Fatal(d)
	}
	if d := dnfAutoTimerDrop(auSettings{RebootHour: 3}); !strings.Contains(d, "*-*-* 06:00:00") {
		t.Fatal(d)
	}
}

func TestDnfAutoParse(t *testing.T) {
	r, n := dnfAutoParse("Transaction Summary\nUpgrade  3 Packages\nInstall  1 Package\nUpdates completed at now\n")
	if r != "installed" || n != 4 {
		t.Fatal(r, n)
	}
	if r, n := dnfAutoParse("nothing to do\n"); r != "none" || n != 0 {
		t.Fatal(r, n)
	}
}

// dnf5Sys is a dnf 5 system as Fedora ships it: /usr/bin/dnf -> dnf5, a real dnf5 binary, and
// dnf5-plugin-automatic (its unit) once "dnf install" ran. servernest.io#488
func dnf5Sys(t *testing.T, installed bool) *auSys {
	t.Helper()
	oldR, oldS := rhelLayout, suseLayout
	t.Cleanup(func() { rhelLayout, suseLayout = oldR, oldS })
	rhelLayout, suseLayout = true, false
	s := newAuSys(t, false)
	bin := filepath.Join(s.root, dnf5Bin)
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dnf5", filepath.Join(s.root, dnfCmd)); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(s.root, dnf5AutoUnit)
	_ = os.MkdirAll(filepath.Dir(unit), 0o755)
	if installed {
		_ = os.WriteFile(unit, nil, 0o644)
	}
	inner := s.env.Run
	s.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := inner(ctx, name, args...)
		if err == nil && name == "systemd-run" && slices.Contains(args, "install") && slices.Contains(args, dnf5AutoPkg) {
			_ = os.WriteFile(unit, nil, 0o644)
		}
		return out, err
	}
	s.env.RunLarge = s.env.Run
	return s
}

func exists(root, p string) bool {
	_, err := os.Lstat(filepath.Join(root, p))
	return err == nil
}

func TestUsesDnf5(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
		want  bool
	}{
		{name: "Fedora: dnf is a link to dnf5", want: true, setup: func(t *testing.T, root string) {
			mkfile(t, root, dnf5Bin)
			link(t, "dnf5", root, dnfCmd)
		}},
		{name: "Rocky: dnf is a link to dnf-3", setup: func(t *testing.T, root string) {
			mkfile(t, root, "/usr/bin/dnf-3")
			link(t, "dnf-3", root, dnfCmd)
		}},
		{name: "dnf 4 with a dnf5 binary next to it", setup: func(t *testing.T, root string) {
			mkfile(t, root, "/usr/bin/dnf-3")
			mkfile(t, root, dnf5Bin)
			link(t, "dnf-3", root, dnfCmd)
		}},
		{name: "dnf is a plain file", setup: func(t *testing.T, root string) { mkfile(t, root, dnfCmd) }},
		{name: "no dnf, only dnf5", want: true, setup: func(t *testing.T, root string) { mkfile(t, root, dnf5Bin) }},
		{name: "dnf5 named link that ends at dnf-3", setup: func(t *testing.T, root string) {
			mkfile(t, root, "/usr/bin/dnf-3")
			link(t, "dnf-3", root, dnf5Bin)
			link(t, "dnf5", root, dnfCmd)
		}},
		{name: "dnf5 is a folder", setup: func(t *testing.T, root string) {
			_ = os.MkdirAll(filepath.Join(root, dnf5Bin), 0o755)
			link(t, "dnf5", root, dnfCmd)
		}},
		{name: "dangling link", setup: func(t *testing.T, root string) {
			_ = os.MkdirAll(filepath.Join(root, "/usr/bin"), 0o755)
			link(t, "dnf5", root, dnfCmd)
		}},
		{name: "nothing", setup: func(*testing.T, string) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.setup(t, root)
			e := &AppEnv{Root: root}
			if got := e.usesDnf5(); got != tc.want {
				t.Fatalf("usesDnf5 = %v, want %v", got, tc.want)
			}
		})
	}
}

func mkfile(t *testing.T, root, p string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
	if err := os.WriteFile(filepath.Join(root, p), nil, 0o755); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, root, p string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
	if err := os.Symlink(target, filepath.Join(root, p)); err != nil {
		t.Fatal(err)
	}
}

// On dnf 5 the settings go where "dnf5 automatic" reads them, and the run has no path argument,
// which dnf 5 refuses ("Unknown argument"). servernest.io#488
func TestDnf5AutoSet(t *testing.T) {
	s := dnf5Sys(t, false)
	h := AutoUpdateActions(s.env)
	if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":true,"reboot_hour":3,"day":2}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(s.calls, func(c string) bool {
		return strings.Contains(c, "dnf install") && strings.HasSuffix(c, " "+dnf5AutoPkg)
	}) {
		t.Errorf("did not install %s: %q", dnf5AutoPkg, s.calls)
	}
	conf := s.read(t, dnf5AutoConf)
	for _, want := range []string{dnfAutoHeader, "\nupgrade_type = security\n", "\napply_updates = yes\n", "\nreboot = when-needed\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("automatic.conf misses %q:\n%s", want, conf)
		}
	}
	drop := s.read(t, dnf5AutoSvcDrop)
	if !strings.Contains(drop, "\nExecStart=\nExecStart=/usr/bin/dnf5 automatic --timer\n") || strings.Contains(drop, ".conf") {
		t.Errorf("service drop-in:\n%s", drop)
	}
	if d := s.read(t, dnf5AutoTimeDrop); !strings.Contains(d, "OnCalendar=Tue *-*-* 03:00:00\n") {
		t.Errorf("timer drop-in:\n%s", d)
	}
	if !slices.Contains(s.calls, "systemctl enable --now "+dnf5AutoTimer) {
		t.Errorf("timer not enabled: %q", s.calls)
	}
	for _, p := range []string{dnfAutoConf, dnfAutoSvcDrop, dnfAutoTimeDrop} {
		if exists(s.root, p) {
			t.Errorf("wrote the dnf 4 file %s on dnf 5", p)
		}
	}
	st := s.env.auStatus(context.Background())
	if st["installed"] != true || st["security_only"] != true {
		t.Errorf("status: %v", st)
	}

	// Security only off: all updates, MariaDB's own packages left to their own setting.
	if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":3,"scope":"all","hour":1}`)); err != nil {
		t.Fatal(err)
	}
	conf = s.read(t, dnf5AutoConf)
	if !strings.Contains(conf, "\nupgrade_type = default\n") || !strings.Contains(conf, "\nreboot = never\n") || !strings.Contains(conf, "excludepkgs = MariaDB-*") {
		t.Errorf("all updates:\n%s", conf)
	}
	if d := s.read(t, dnf5AutoTimeDrop); !strings.Contains(d, "OnCalendar=*-*-* 01:00:00\n") {
		t.Errorf("run hour:\n%s", d)
	}
	if st := s.env.auStatus(context.Background()); st["security_only"] != false {
		t.Errorf("status says security only for all updates: %v", st)
	}

	if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":false,"reboot":false,"reboot_hour":3}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "systemctl disable --now "+dnf5AutoTimer) {
		t.Errorf("timer not turned off: %q", s.calls)
	}
}

// The status only trusts an automatic.conf ServerNest wrote, read by a run without a path.
func TestDnf5AutoStatusSecurityOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		conf string
		drop string
		want bool
	}{
		{name: "ours", conf: dnfAutoConfig(auSettings{}), drop: dnf5AutoServiceDrop(), want: true},
		{name: "someone else's file", conf: "[commands]\nupgrade_type = security\n", drop: dnf5AutoServiceDrop()},
		{name: "all updates", conf: dnfAutoConfig(auSettings{Scope: auScopeAll}), drop: dnf5AutoServiceDrop()},
		{name: "old drop-in with a path", conf: dnfAutoConfig(auSettings{}), drop: dnfAutoServiceDrop()},
		{name: "no drop-in", conf: dnfAutoConfig(auSettings{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := dnf5Sys(t, true)
			_ = writeAtomic(filepath.Join(s.root, dnf5AutoConf), tc.conf, 0o644)
			if tc.drop != "" {
				_ = writeAtomic(filepath.Join(s.root, dnf5AutoSvcDrop), tc.drop, 0o644)
			}
			if got := s.env.auStatus(context.Background())["security_only"]; got != tc.want {
				t.Fatalf("security_only = %v, want %v", got, tc.want)
			}
		})
	}
}

// A one-off kind of update runs the package's dnf5-automatic service, and the saved rules come back.
func TestDnf5AutoInstallScope(t *testing.T) {
	for _, tc := range []struct {
		payload string
		runKind string
	}{
		{payload: `{}`, runKind: "security"},
		{payload: `{"scope":"all"}`, runKind: "default"},
		{payload: `{"scope":"security"}`, runKind: "security"},
	} {
		t.Run(tc.payload, func(t *testing.T) {
			s := dnf5Sys(t, true)
			h := AutoUpdateActions(s.env)
			if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`)); err != nil {
				t.Fatal(err)
			}
			saved := s.read(t, dnf5AutoConf)
			inner := s.env.Run
			ran := ""
			s.env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "systemctl" && len(args) == 3 && args[0] == "start" && args[1] == "--wait" {
					ran = args[2]
					if !strings.Contains(s.read(t, dnf5AutoConf), "\nupgrade_type = "+tc.runKind+"\n") {
						t.Errorf("run with the wrong kind of update:\n%s", s.read(t, dnf5AutoConf))
					}
				}
				return inner(ctx, name, args...)
			}
			if _, err := h["autoupdates.install"](context.Background(), auOp("autoupdates.install", tc.payload)); err != nil {
				t.Fatal(err)
			}
			if ran != dnf5AutoService {
				t.Errorf("ran %q, want %s", ran, dnf5AutoService)
			}
			if got := s.read(t, dnf5AutoConf); got != saved {
				t.Errorf("saved rules not back:\n%s", got)
			}
		})
	}
}

// An automatic.conf someone else wrote is kept once, readable by root only; a link there is refused.
func TestDnf5AutoKeepsForeignConf(t *testing.T) {
	s := dnf5Sys(t, true)
	own := "[emitters]\nemit_via = email\nemail_to = ops@example.com\n"
	_ = writeAtomic(filepath.Join(s.root, dnf5AutoConf), own, 0o644)
	h := AutoUpdateActions(s.env)
	set := func() error {
		_, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`))
		return err
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if got := s.read(t, dnf5AutoConfSaved); got != own {
		t.Fatalf("copy = %q", got)
	}
	if fi, err := os.Stat(filepath.Join(s.root, dnf5AutoConfSaved)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("copy mode: %v %v", fi, err)
	}
	if err := set(); err != nil { // our own file now: nothing to keep
		t.Fatal(err)
	}
	_ = writeAtomic(filepath.Join(s.root, dnf5AutoConf), "[commands]\nreboot = when-changed\n", 0o644)
	if err := set(); err != nil { // someone changed it again: the copy stays the first one
		t.Fatal(err)
	}
	if got := s.read(t, dnf5AutoConfSaved); got != own {
		t.Fatalf("copy replaced by %q", got)
	}

	s2 := dnf5Sys(t, true)
	mkfile(t, s2.root, "/etc/dnf/target")
	_ = os.WriteFile(filepath.Join(s2.root, "/etc/dnf/target"), []byte("x"), 0o644)
	if err := os.Symlink("target", filepath.Join(s2.root, dnf5AutoConf)); err != nil {
		t.Fatal(err)
	}
	if _, err := AutoUpdateActions(s2.env)["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`)); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("got %v, want a refusal", err)
	}
	if b, _ := os.ReadFile(filepath.Join(s2.root, "/etc/dnf/target")); string(b) != "x" {
		t.Fatal("wrote through the link")
	}
}

// Files from agents before servernest.io#488 (a path dnf 5 refuses) are removed and their timer turned off.
func TestDnf5AutoRemovesOldFiles(t *testing.T) {
	s := dnf5Sys(t, true)
	for p, c := range map[string]string{dnfAutoConf: dnfAutoConfig(auSettings{}), dnfAutoSvcDrop: dnfAutoServiceDrop(), dnfAutoTimeDrop: dnfAutoTimerDrop(auSettings{})} {
		_ = writeAtomic(filepath.Join(s.root, p), c, 0o644)
	}
	if _, err := AutoUpdateActions(s.env)["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dnfAutoConf, dnfAutoSvcDrop, dnfAutoTimeDrop} {
		if exists(s.root, p) {
			t.Errorf("old file %s is still there", p)
		}
	}
	off, on := slices.Index(s.calls, "systemctl disable --now "+dnfAutoTimer), slices.Index(s.calls, "systemctl enable --now "+dnf5AutoTimer)
	if off < 0 {
		t.Errorf("old timer not turned off: %q", s.calls)
	}
	// On Fedora dnf-automatic.timer is an alias of dnf5-automatic.timer: off after on would leave updates off.
	if on < off {
		t.Errorf("new timer turned on before the old one was turned off: %q", s.calls)
	}
}

// dnf 4 (Rocky, Alma, RHEL) keeps its own files and units, untouched by the dnf 5 path.
func TestDnf4AutoUnchanged(t *testing.T) {
	oldR, oldS := rhelLayout, suseLayout
	t.Cleanup(func() { rhelLayout, suseLayout = oldR, oldS })
	rhelLayout, suseLayout = true, false
	s := newAuSys(t, false)
	mkfile(t, s.root, "/usr/bin/dnf-3")
	mkfile(t, s.root, dnf5Bin) // dnf5 installed next to dnf 4 changes nothing
	link(t, "dnf-3", s.root, dnfCmd)
	mkfile(t, s.root, dnfAutoBin)
	h := AutoUpdateActions(s.env)
	if _, err := h["autoupdates.set"](context.Background(), auOp("autoupdates.set", `{"enabled":true,"reboot":false,"reboot_hour":5}`)); err != nil {
		t.Fatal(err)
	}
	if d := s.read(t, dnfAutoSvcDrop); d != dnfAutoServiceDrop() || !strings.Contains(d, "ExecStart="+dnfAutoBin+" "+dnfAutoConf+" --timer\n") {
		t.Errorf("dnf 4 drop-in:\n%s", d)
	}
	if !strings.Contains(s.read(t, dnfAutoConf), "upgrade_type = security") || !slices.Contains(s.calls, "systemctl enable --now "+dnfAutoTimer) {
		t.Errorf("dnf 4 rules or timer: %q", s.calls)
	}
	if _, err := h["autoupdates.install"](context.Background(), auOp("autoupdates.install", `{"scope":"all"}`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.calls, "systemctl start --wait "+dnfAutoService) {
		t.Errorf("dnf 4 run: %q", s.calls)
	}
	for _, p := range []string{dnf5AutoConf, dnf5AutoSvcDrop, dnf5AutoTimeDrop, dnf5AutoConfSaved} {
		if exists(s.root, p) {
			t.Errorf("wrote the dnf 5 file %s on dnf 4", p)
		}
	}
}

func TestDnf5AutoParse(t *testing.T) {
	log := "Resolved transaction:\nUpgrading:\n sqlite-libs x86_64 3.50.2-4.fc43 updates 1.5 MiB\nInstalling dependencies:\n" +
		"Transaction Summary:\n Upgrading:          4 packages\n Replacing:          4 packages\n Installing:         1 package\n"
	if r, n := dnfAutoParse(log); r != "installed" || n != 5 {
		t.Fatal(r, n)
	}
}

func FuzzDnfAutoParse(f *testing.F) {
	for _, s := range []string{"Upgrade  3 Packages\n", " Upgrading:  4 packages\n Replacing:  4 packages\n", "Install 1 Package", " Installing: 99999999999999999999 packages", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, log string) {
		r, n := dnfAutoParse(log)
		switch {
		case r == "none" && n == 0, r == "installed" && n > 0:
		default:
			t.Fatalf("%q, %d from %q", r, n, log)
		}
	})
}

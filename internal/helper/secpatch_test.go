// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// fakePkgs pretends to be apt or dnf, systemd and the websites on one server.
type fakePkgs struct {
	root      string // the fake system's root folder
	t         *testing.T
	tool      string
	installed map[string]instPkg
	offered   map[string]string
	calls     []string

	noDownload   bool            // the old versions can't be saved
	upgradeFails string          // output of a failed upgrade
	upgradeNoop  bool            // the upgrade command succeeds but changes nothing
	undoFails    bool            // putting the old versions back fails
	downAfter    map[string]bool // units that stop when restarted after the upgrade; only a real restart after the undo starts them again
	stuck        map[string]bool // units that stay down even after the undo and a restart
	stopped      map[string]bool // units not running now (like systemd: "try-" verbs leave them stopped)
	brokenAfter  bool            // websites answer 500 after the upgrade
	configBroken bool
	activeJobs   string // output of "systemctl is-active" for the automatic update services
	upgraded     bool
	simExtra     string            // more lines in the simulated plan
	alsoChanges  string            // a package outside the restore set that the real upgrade changes anyway
	nginxDump    string            // output of "nginx -T"
	apacheSites  string            // output of "apache2ctl -S"
	otherBroken  map[string]string // other websites (not ours) and when they fail: "always" or "after"
}

func newFakePkgs(t *testing.T, tool string) (*fakePkgs, *AppEnv) {
	t.Helper()
	pause, wait := checkPause, patchServiceWait
	checkPause, patchServiceWait = 0, 0
	t.Cleanup(func() { checkPause, patchServiceWait = pause, wait })
	f := &fakePkgs{t: t, tool: tool, downAfter: map[string]bool{}, stuck: map[string]bool{}, stopped: map[string]bool{}}
	if tool == "apt" {
		f.installed = map[string]instPkg{
			"php8.3-fpm":    {"php8.3-fpm", "8.3.26-1+deb12u1", "php8.3", "amd64"},
			"php8.3-common": {"php8.3-common", "8.3.26-1+deb12u1", "php8.3", "amd64"},
			"php8.3-mysql":  {"php8.3-mysql", "8.3.26-1+deb12u1", "php8.3", "amd64"},
			"php-redis":     {"php-redis", "6.0.2-1", "php-redis", "amd64"},
			"nginx":         {"nginx", "1.22.1-9+deb12u2", "nginx", "amd64"},
		}
		f.offered = map[string]string{"php8.3-fpm": "8.3.27-1+deb12u1", "php8.3-common": "8.3.27-1+deb12u1", "php8.3-mysql": "8.3.27-1+deb12u1"}
	} else {
		f.installed = map[string]instPkg{
			"php-fpm":    {"php-fpm", "8.3.19-1.el9_5", "php", "x86_64"},
			"php-common": {"php-common", "8.3.19-1.el9_5", "php", "x86_64"},
			"nginx":      {"nginx", "1:1.20.1-22.el9", "nginx", "x86_64"},
		}
		f.offered = map[string]string{"php-fpm": "8.3.19-1.el9_6", "php-common": "8.3.19-1.el9_6"}
	}
	root := t.TempDir()
	f.root = root
	if err := os.MkdirAll(filepath.Join(root, "run/servernest-helper"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := &AppEnv{Root: root, StateDir: filepath.Join(root, "state"), Run: f.run}
	bin := map[string]string{"apt": "/usr/bin/apt-get", "dnf": "/usr/bin/dnf"}[tool]
	mustWrite(t, filepath.Join(root, bin), "")
	// One website, answering through the fake web server.
	mustWrite(t, filepath.Join(env.StateDir, "apps", "shop.json"), `{"name":"shop","domain":"shop.example.com","runtime":"php","php_version":"8.3","system_user":"app-shop"}`)
	env.Page = func(_ context.Context, domain string) (int, []byte, error) {
		if f.brokenAfter && f.upgraded {
			return 500, []byte("oops"), nil
		}
		if w := f.otherBroken[domain]; w == "always" || (w == "after" && f.upgraded) {
			return 502, []byte("bad gateway"), nil
		}
		return 200, []byte("<html>shop</html>"), nil
	}
	return f, env
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func after(args []string, sep string) []string {
	for i, a := range args {
		if a == sep {
			return args[i+1:]
		}
	}
	return nil
}

func (f *fakePkgs) run(_ context.Context, name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	unitLog := ""
	// pkgRun's output file has a random name: record it as LOG, and check it is in the
	// helper's runtime folder, so the tests can compare whole command lines.
	if name == "systemd-run" {
		for _, a := range args {
			if log, ok := strings.CutPrefix(a, "--property=StandardOutput=truncate:"); ok {
				if !strings.HasPrefix(log, filepath.Join(f.root, "run/servernest-helper", "pkgrun-")) {
					return "", errors.New("pkgRun log outside the runtime folder: " + log)
				}
				c = strings.Replace(c, log, "LOG", 1)
				unitLog = log
			}
		}
	}
	f.calls = append(f.calls, c)
	switch name {
	case "systemctl":
		switch args[0] {
		case "is-active":
			if args[1] == "--" {
				if f.stopped[args[2]] {
					return "failed\n", errors.New("exit status 3")
				}
				return "active\n", nil
			}
			if f.activeJobs != "" {
				return f.activeJobs, errors.New("exit status 3")
			}
			return strings.Repeat("inactive\n", len(args)-1), errors.New("exit status 3")
		case "try-restart", "try-reload-or-restart", "restart", "reload-or-restart":
			try := strings.HasPrefix(args[0], "try-")
			for _, u := range after(args, "--") {
				switch {
				case try && f.stopped[u]: // systemd: "try-" does nothing to a unit that is not running
				case f.stuck[u] || (f.upgraded && f.downAfter[u]):
					f.stopped[u] = true
				default:
					f.stopped[u] = false
				}
			}
			return "", nil
		case "list-units":
			var out []string
			for _, pat := range after(args, "--") {
				units := []string{"php8.3-fpm.service", "nginx.service"}
				if f.tool == "dnf" {
					units = []string{"php-fpm.service", "nginx.service"}
				}
				for _, u := range units {
					if ok, _ := filepath.Match(pat, u); ok {
						out = append(out, u+" loaded active running Some service")
					}
				}
			}
			return strings.Join(out, "\n") + "\n", nil
		}
		return "", nil
	case "dpkg-query":
		var b strings.Builder
		for _, p := range f.installed {
			fmt.Fprintf(&b, "%s\t%s\tinstall ok installed\t%s\t%s\n", p.Name, p.Version, p.Source, p.Arch)
		}
		b.WriteString("old-pkg\t1.0\tdeinstall ok config-files\t\tamd64\n")
		return b.String(), nil
	case "rpm":
		if args[0] == "-qa" {
			var b strings.Builder
			for _, p := range f.installed {
				v := p.Version
				if !strings.Contains(v, ":") {
					v = "0:" + v
				}
				fmt.Fprintf(&b, "%s\t%s\t%s-8.3.19-1.el9.src.rpm\t%s\n", p.Name, v, p.Source, p.Arch)
			}
			b.WriteString("gpg-pubkey\t0:abc-def\t(none)\t(none)\n")
			return b.String(), nil
		}
	case "apt-get":
		if args[0] == "-s" {
			var b strings.Builder
			for n, v := range f.offered {
				fmt.Fprintf(&b, "Inst %s [%s] (%s Debian:12/stable [amd64])\n", n, f.installed[n].Version, v)
			}
			b.WriteString(f.simExtra)
			return b.String(), nil
		}
		if len(args) > 2 && args[2] == "--download-only" {
			if f.noDownload {
				return "E: Version '8.3.26-1+deb12u1' for 'php8.3-fpm' was not found", errors.New("exit status 100")
			}
			var dir string
			for _, a := range args {
				if v, ok := strings.CutPrefix(a, "Dir::Cache::Archives="); ok {
					dir = v
				}
			}
			for _, spec := range after(args, "--") {
				n, v, _ := strings.Cut(spec, "=")
				mustWrite(f.t, filepath.Join(dir, debFileName(instPkg{Name: n, Version: v, Arch: f.installed[n].Arch})), "deb")
			}
		}
		return "", nil
	case "apt-cache":
		n := args[len(args)-1]
		return fmt.Sprintf("%s:\n  Installed: %s\n  Candidate: %s\n", n, f.installed[n].Version, f.offered[n]), nil
	case "dnf":
		if args[0] == "--assumeno" {
			var b strings.Builder
			b.WriteString("Dependencies resolved.\n====\n Package   Arch   Version   Repository   Size\n====\nUpgrading:\n")
			for n, v := range f.offered {
				fmt.Fprintf(&b, " %s   x86_64   %s   appstream   1.9 M\n", n, v)
			}
			b.WriteString(f.simExtra)
			b.WriteString("\nTransaction Summary\n====\nUpgrade  1 Package\n\nOperation aborted.\n")
			return b.String(), errors.New("exit status 1")
		}
		if args[2] == "reinstall" {
			if f.noDownload {
				return "No package php-fpm-0:8.3.19-1.el9_5.x86_64 available.", errors.New("exit status 1")
			}
			dir := args[5]
			for _, spec := range after(args, "--") {
				for _, p := range f.installed {
					if spec == p.Name+"-0:"+p.Version+"."+p.Arch {
						mustWrite(f.t, filepath.Join(dir, rpmFileName(p)), "rpm")
					}
				}
			}
			return "", nil
		}
		if args[1] == "repoquery" {
			return "0:" + f.offered[args[len(args)-1]] + "\n", nil
		}
		return "", nil
	case "nginx", "sshd", "apache2ctl", "apachectl":
		if len(args) > 0 && args[0] == "-T" && name == "nginx" {
			return f.nginxDump, nil
		}
		if len(args) > 0 && args[0] == "-S" {
			return f.apacheSites, nil
		}
		if f.configBroken {
			return "nginx: configuration file test failed", errors.New("exit status 1")
		}
		return "", nil
	case "systemd-run":
		cmd := after(args, "--")
		switch cmd[0] {
		case "apt-get", "dnf":
			if f.upgradeFails != "" {
				// Like systemd: the tool's output goes to the unit's file, not to systemd-run's.
				if err := os.WriteFile(unitLog, []byte(f.upgradeFails+"\n"), 0o600); err != nil {
					return "", err
				}
				return "", errors.New("exit status 100")
			}
			if f.upgradeNoop {
				return "", nil
			}
			for n, v := range f.offered {
				p := f.installed[n]
				p.Version = v
				f.installed[n] = p
			}
			if f.alsoChanges != "" {
				f.installed[f.alsoChanges] = instPkg{Name: f.alsoChanges, Version: "9.9", Arch: "amd64", Source: f.alsoChanges}
			}
			f.upgraded = true
		case "dpkg", "rpm":
			if f.undoFails {
				return "dpkg: error processing archive", errors.New("exit status 1")
			}
			for _, file := range after(cmd, "--") {
				if _, err := os.Stat(file); err != nil {
					f.t.Errorf("undo with a missing file %s", file)
				}
			}
			for n := range f.offered {
				p := f.installed[n]
				p.Version = map[string]string{"apt": "8.3.26-1+deb12u1", "dnf": "8.3.19-1.el9_5"}[f.tool]
				f.installed[n] = p
			}
			f.upgraded = false
		}
		return "", nil
	}
	return "", nil
}

func (f *fakePkgs) ran(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func patchOp(payload string) []byte { return []byte(payload) }

func runPatch(t *testing.T, env *AppEnv, payload string) *patchOutcome {
	t.Helper()
	out, err := SecurityPatchActions(env)["security.patch"](context.Background(), phpOp("security.patch", payload))
	if err != nil {
		t.Fatalf("security.patch: %v", err)
	}
	o, ok := out.(*patchOutcome)
	if !ok {
		t.Fatalf("result %T", out)
	}
	// Whatever happened, the report must be plain JSON the API can read.
	if _, err := json.Marshal(o); err != nil {
		t.Fatal(err)
	}
	return o
}

const phpFix = `{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}]}`

func noReboot(t *testing.T, f *fakePkgs) {
	t.Helper()
	for _, c := range f.calls {
		if strings.Contains(c, "reboot") || strings.HasPrefix(c, "shutdown") {
			t.Fatalf("restarted the server: %s", c)
		}
	}
}

func TestPatchUpdatesNamedPackageAndSiblings(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	o := runPatch(t, env, phpFix)
	if o.Result != "updated" || o.Undone || !o.After.OK {
		t.Fatalf("result %+v calls %v", o, f.calls)
	}
	want := []patchPkgResult{{Name: "php8.3-fpm", Before: "8.3.26-1+deb12u1", After: "8.3.27-1+deb12u1", Fixed: "8.3.27", Status: "fixed"}}
	if !reflect.DeepEqual(o.Packages, want) {
		t.Errorf("packages = %+v, want %+v", o.Packages, want)
	}
	if len(o.Changed) != 3 {
		t.Errorf("changed = %+v, want the three php8.3 packages", o.Changed)
	}
	up := "systemd-run --wait --collect --quiet --property=RuntimeMaxSec=720 --property=KillMode=mixed --property=TimeoutStopSec=120 --property=StandardInput=null --property=StandardOutput=truncate:LOG --property=StandardError=inherit -E DEBIAN_FRONTEND=noninteractive -E NEEDRESTART_SUSPEND=1 -E LC_ALL=C -- " +
		"apt-get -q -y --no-install-recommends -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef --only-upgrade install -- php8.3-fpm=8.3.27-1+deb12u1 php8.3-common php8.3-mysql"
	if !f.ran(up) {
		t.Errorf("upgrade command not run; calls:\n%s", strings.Join(f.calls, "\n"))
	}
	if f.ran("apt-get -q -y --download-only") == false {
		t.Error("no restore point was taken")
	}
	if !f.ran("systemctl try-restart -- php8.3-fpm.service") {
		t.Errorf("PHP-FPM was not restarted: %v", f.calls)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "php-redis") || (strings.Contains(c, "install") && strings.Contains(c, " nginx")) {
			t.Errorf("touched a package of other software: %s", c)
		}
	}
	if _, err := os.Stat(filepath.Join(env.StateDir, patchPointDir, "point")); !os.IsNotExist(err) {
		t.Error("the restore point is kept after a good update")
	}
	noReboot(t, f)
}

func TestPatchRefusesBadPayloads(t *testing.T) {
	_, env := newFakePkgs(t, "apt")
	for _, p := range []string{
		`{}`,
		`{"software":"perl","packages":[{"name":"perl","fixed":"5.40","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"name":"nginx","fixed":"1.0","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"name":"php8.3-mysql","fixed":"8.3.27","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27;id","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"newest"}]}`,
		`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream","x":1}]}`,
		`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"},{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}]}`,
		`{"software":"php","packages":[],"reboot":true}`,
		`{"software":"php","packages":[{"name":"-oAPT::x","fixed":"1","compare":"upstream"}]}`,
		`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}]} {}`,
	} {
		if _, err := SecurityPatchActions(env)["security.patch"](context.Background(), phpOp("security.patch", p)); err == nil {
			t.Errorf("payload %s accepted", p)
		}
	}
	var many []string
	for i := 0; i < 21; i++ {
		many = append(many, fmt.Sprintf(`{"name":"php8.%d-fpm","fixed":"8.3.27","compare":"upstream"}`, i))
	}
	if _, err := parsePatchPayload(patchOp(`{"software":"php","packages":[` + strings.Join(many, ",") + `]}`)); err == nil {
		t.Error("21 packages accepted")
	}
}

func TestPatchBusyWhenLocked(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	lock := filepath.Join(env.Root, "var/lib/dpkg/lock-frontend")
	mustWrite(t, lock, "")
	fd, err := os.OpenFile(lock, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	// An open-file-description lock, as another process would hold it.
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	if err := syscall.FcntlFlock(fd.Fd(), 37 /* F_OFD_SETLK */, &lk); err != nil {
		t.Skip("no OFD locks here:", err)
	}
	o := runPatch(t, env, phpFix)
	if o.Result != "busy" || f.ran("apt-get") || f.ran("systemd-run") {
		t.Fatalf("result %s, calls %v", o.Result, f.calls)
	}
}

func TestPatchBusyWhileAutomaticUpdatesRun(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.activeJobs = "inactive\nactive\ninactive\n"
	if o := runPatch(t, env, phpFix); o.Result != "busy" || f.ran("systemd-run") {
		t.Fatalf("result %s, calls %v", o.Result, f.calls)
	}
	// A dnf or zypper pid file naming a live process counts too.
	f, env = newFakePkgs(t, "apt")
	mustWrite(t, filepath.Join(env.Root, "run/zypp.pid"), "4242\n")
	mustWrite(t, filepath.Join(env.Root, "proc/4242/stat"), "")
	if o := runPatch(t, env, phpFix); o.Result != "busy" || f.ran("systemd-run") {
		t.Fatalf("result %s with a live zypp.pid, calls %v", o.Result, f.calls)
	}
	// A stale one does not.
	f, env = newFakePkgs(t, "apt")
	mustWrite(t, filepath.Join(env.Root, "run/zypp.pid"), "4243\n")
	if o := runPatch(t, env, phpFix); o.Result != "updated" {
		t.Fatalf("result %s with a stale zypp.pid: %v", o.Result, f.calls)
	}
}

func TestPatchBusyWhenUpgradeFindsALock(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.upgradeFails = "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 123 (apt)"
	o := runPatch(t, env, phpFix)
	if o.Result != "busy" || f.ran("systemd-run --wait --collect --quiet --property=RuntimeMaxSec=300 --property=KillMode=mixed --property=TimeoutStopSec=120 --property=StandardInput=null --property=StandardOutput=truncate:LOG --property=StandardError=inherit -E DEBIAN_FRONTEND=noninteractive -E NEEDRESTART_SUSPEND=1 -E LC_ALL=C -- dpkg") {
		t.Fatalf("result %s, calls %v", o.Result, f.calls)
	}
}

func TestPatchAlreadyFixed(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	o := runPatch(t, env, `{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.26","compare":"upstream"},{"name":"php8.4-fpm","fixed":"8.4.1","compare":"upstream"}]}`)
	if o.Result != "already_fixed" || f.ran("apt-get") {
		t.Fatalf("result %+v", o)
	}
	if o.Packages[0].Status != "already_fixed" || o.Packages[1].Status != "not_installed" {
		t.Errorf("packages %+v", o.Packages)
	}
}

func TestPatchNotAvailable(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	o := runPatch(t, env, `{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.28","compare":"upstream"}]}`)
	if o.Result != "not_available" || f.ran("systemd-run") || f.ran("apt-get -q -y --download-only") {
		t.Fatalf("result %+v calls %v", o, f.calls)
	}
	// A full package version: the Debian backport is newer.
	f, env = newFakePkgs(t, "apt")
	if o := runPatch(t, env, `{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27-1+deb12u1","compare":"package"}]}`); o.Result != "updated" {
		t.Fatalf("result %+v", o)
	}
	_ = f
}

func TestPatchNeedsARestorePoint(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.noDownload = true
	o := runPatch(t, env, phpFix)
	if o.Result != "not_started" || o.Reason != "no_restore_point" || f.ran("systemd-run") {
		t.Fatalf("result %+v calls %v", o, f.calls)
	}
	if f.installed["php8.3-fpm"].Version != "8.3.26-1+deb12u1" {
		t.Error("changed without a restore point")
	}
}

func TestPatchUsesCachedPackageFiles(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	for _, n := range []string{"php8.3-fpm", "php8.3-common", "php8.3-mysql"} {
		mustWrite(t, filepath.Join(env.Root, "var/cache/apt/archives", debFileName(f.installed[n])), "deb")
	}
	f.noDownload = true // nothing to download: all three are in apt's cache
	if o := runPatch(t, env, phpFix); o.Result != "updated" {
		t.Fatalf("result %+v", o)
	}
	if f.ran("apt-get -q -y --download-only") {
		t.Error("downloaded files that were in the cache")
	}
}

func TestPatchRefusesWhenConfigIsAlreadyBroken(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.configBroken = true
	f.offered = map[string]string{"nginx": "1.22.1-9+deb12u3"}
	o := runPatch(t, env, `{"software":"nginx","packages":[{"name":"nginx","fixed":"1.22.1-9+deb12u3","compare":"package"}]}`)
	if o.Result != "not_started" || o.Reason != "config_broken" || f.ran("systemd-run") {
		t.Fatalf("result %+v calls %v", o, f.calls)
	}
}

func TestPatchUndoesWhenAServiceStops(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.downAfter["php8.3-fpm.service"] = true
	o := runPatch(t, env, phpFix)
	if o.Result != "undone" || !o.Undone || o.After.OK || !reflect.DeepEqual(o.After.Down, []string{"php8.3-fpm.service"}) {
		t.Fatalf("result %+v", o)
	}
	if o.AfterUndo == nil || !o.AfterUndo.OK {
		t.Errorf("after undo %+v", o.AfterUndo)
	}
	// The unit stopped during the upgrade: "try-restart" would leave it stopped, so the undo
	// must really start it again (review of servernest.io#286).
	if !f.ran("systemctl restart -- php8.3-fpm.service") || f.stopped["php8.3-fpm.service"] {
		t.Errorf("unit not started again after the undo; calls %v", f.calls)
	}
	if !f.ran("systemd-run --wait --collect --quiet --property=RuntimeMaxSec=300 --property=KillMode=mixed --property=TimeoutStopSec=120 --property=StandardInput=null --property=StandardOutput=truncate:LOG --property=StandardError=inherit -E DEBIAN_FRONTEND=noninteractive -E NEEDRESTART_SUSPEND=1 -E LC_ALL=C -- dpkg --force-confold --force-confdef -i -- ") {
		t.Errorf("no undo; calls %v", f.calls)
	}
	if f.installed["php8.3-fpm"].Version != "8.3.26-1+deb12u1" || f.installed["php8.3-mysql"].Version != "8.3.26-1+deb12u1" {
		t.Error("old versions not back")
	}
	if want := (patchPkgResult{Name: "php8.3-fpm", Before: "8.3.26-1+deb12u1", After: "8.3.26-1+deb12u1", Fixed: "8.3.27", Status: "undone"}); o.Packages[0] != want {
		t.Errorf("package = %+v, want %+v", o.Packages[0], want)
	}
	noReboot(t, f)
}

func TestPatchUndoesWhenAWebsiteBreaks(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.brokenAfter = true
	o := runPatch(t, env, phpFix)
	if o.Result != "undone" || o.After.Broken != 1 || o.After.Sites != 1 || o.AfterUndo.Broken != 0 {
		t.Fatalf("result %+v after %+v", o, o.After)
	}
}

func TestPatchUndoesAFailedUpgrade(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.upgradeNoop = true
	o := runPatch(t, env, phpFix)
	if o.Result != "not_started" || o.Reason != "upgrade_failed" || f.ran("systemd-run --wait --collect --quiet --property=RuntimeMaxSec=300") {
		t.Fatalf("nothing changed, so nothing to undo: %+v", o)
	}
}

func TestPatchUndoIsNotDoneWhileAServiceStaysDown(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.downAfter["php8.3-fpm.service"] = true
	f.stuck["php8.3-fpm.service"] = true
	o := runPatch(t, env, phpFix)
	if o.Result != "undo_failed" || o.Undone || !strings.Contains(o.UndoError, "php8.3-fpm.service") {
		t.Fatalf("old packages back but the service is down, so not \"undone\": %+v", o)
	}
	if f.installed["php8.3-fpm"].Version != "8.3.26-1+deb12u1" {
		t.Error("old versions not back")
	}
	if _, err := os.Stat(filepath.Join(env.StateDir, patchPointDir, "point")); err != nil {
		t.Error("the saved package files must stay")
	}
}

func TestPatchReportsAFailedUndo(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.downAfter["php8.3-fpm.service"] = true
	f.undoFails = true
	o := runPatch(t, env, phpFix)
	if o.Result != "undo_failed" || o.Undone || o.UndoError == "" {
		t.Fatalf("result %+v", o)
	}
	if _, err := os.Stat(filepath.Join(env.StateDir, patchPointDir, "point")); err != nil {
		t.Error("the saved package files must stay for a manual undo")
	}
}

func TestPatchWithDNF(t *testing.T) {
	f, env := newFakePkgs(t, "dnf")
	o := runPatch(t, env, `{"software":"php","packages":[{"name":"php-fpm","fixed":"8.3.19-1.el9_6","compare":"package"}]}`)
	if o.Result != "updated" || o.Manager != "dnf" {
		t.Fatalf("result %+v calls %v", o, f.calls)
	}
	for _, want := range []string{
		"dnf -q makecache --refresh",
		"dnf -q -y reinstall --downloadonly --destdir " + filepath.Join(env.StateDir, patchPointDir, "point", "dl") + " -- php-common-0:8.3.19-1.el9_5.x86_64 php-fpm-0:8.3.19-1.el9_5.x86_64",
		"systemd-run --wait --collect --quiet --property=RuntimeMaxSec=720 --property=KillMode=mixed --property=TimeoutStopSec=120 --property=StandardInput=null --property=StandardOutput=truncate:LOG --property=StandardError=inherit -E DEBIAN_FRONTEND=noninteractive -E NEEDRESTART_SUSPEND=1 -E LC_ALL=C -- dnf -q -y --setopt=install_weak_deps=False upgrade -- php-fpm-8.3.19-1.el9_6 php-common",
		"systemctl try-restart -- php-fpm.service",
	} {
		if !f.ran(want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(f.calls, "\n"))
		}
	}
}

func TestPatchUndoWithDNF(t *testing.T) {
	f, env := newFakePkgs(t, "dnf")
	f.downAfter["php-fpm.service"] = true
	o := runPatch(t, env, `{"software":"php","packages":[{"name":"php-fpm","fixed":"8.3.19-1.el9_6","compare":"package"}]}`)
	if o.Result != "undone" {
		t.Fatalf("result %+v", o)
	}
	dir := filepath.Join(env.StateDir, patchPointDir, "point")
	if !f.ran("systemd-run --wait --collect --quiet --property=RuntimeMaxSec=300 --property=KillMode=mixed --property=TimeoutStopSec=120 --property=StandardInput=null --property=StandardOutput=truncate:LOG --property=StandardError=inherit -E DEBIAN_FRONTEND=noninteractive -E NEEDRESTART_SUSPEND=1 -E LC_ALL=C -- rpm -U --oldpackage --replacepkgs -- " +
		filepath.Join(dir, "php-common-8.3.19-1.el9_5.x86_64.rpm") + " " + filepath.Join(dir, "php-fpm-8.3.19-1.el9_5.x86_64.rpm")) {
		t.Errorf("no rpm undo: %v", f.calls)
	}
}

func TestParseDpkgQuery(t *testing.T) {
	got := parseDpkgQuery("php8.3-fpm\t8.3.27-1\tinstall ok installed\tphp8.3\tamd64\n" +
		"libssl3\t3.0.17-1~deb12u2\tinstall ok installed\topenssl (3.0.17-1~deb12u2)\tamd64\n" +
		"nginx\t1.22.1-9\tinstall ok installed\t\tamd64\n" +
		"gone\t1.0\tdeinstall ok config-files\t\tamd64\n" +
		"openssl\t3.0.20-1~deb12u2\thold ok installed\t\tamd64\n" + // held with apt-mark (servernest.io#483)
		"tzdata\t2026b-0+deb12u1\tdeinstall ok installed\t\tall\n" +
		"half\t1.0\thold reinstreq half-installed\t\tamd64\n" +
		"odd\t1.0\thold ok installed extra\t\tamd64\n" +
		"bad name\t1.0\tinstall ok installed\t\tamd64\n" +
		"x\t1.0;id\tinstall ok installed\t\tamd64\n")
	want := map[string]instPkg{
		"php8.3-fpm": {"php8.3-fpm", "8.3.27-1", "php8.3", "amd64"},
		"libssl3":    {"libssl3", "3.0.17-1~deb12u2", "openssl", "amd64"},
		"nginx":      {"nginx", "1.22.1-9", "nginx", "amd64"},
		"openssl":    {"openssl", "3.0.20-1~deb12u2", "openssl", "amd64"},
		"tzdata":     {"tzdata", "2026b-0+deb12u1", "tzdata", "all"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseDpkgQuery() = %v, want %v", got, want)
	}
}

func TestParseRpmQuery(t *testing.T) {
	got := parseRpmQuery("openssl-libs\t1:3.2.2-6.el9_5.1\topenssl-3.2.2-6.el9_5.1.src.rpm\tx86_64\n" +
		"php-fpm\t0:8.3.19-1.el9_6\tphp-8.3.19-1.el9_6.src.rpm\tx86_64\n" +
		"php-fpm\t0:8.3.19-1.el9_6\tphp-8.3.19-1.el9_6.src.rpm\ti686\n" +
		"gpg-pubkey\t0:abc-def\t(none)\t(none)\n")
	want := map[string]instPkg{
		"openssl-libs": {"openssl-libs", "1:3.2.2-6.el9_5.1", "openssl", "x86_64"},
		"php-fpm":      {"php-fpm", "8.3.19-1.el9_6", "php", "x86_64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseRpmQuery() = %v, want %v", got, want)
	}
	for in, want := range map[string]string{"php-8.3.19-1.el9.src.rpm": "php", "valkey-8.0.2-1.el10.src.rpm": "valkey", "(none)": "", "x.src.rpm": "", "a-b.src.rpm": ""} {
		if got := sourceRpmName(in); got != want {
			t.Errorf("sourceRpmName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseUnitList(t *testing.T) {
	got := parseUnitList("php8.3-fpm.service loaded active running The PHP 8.3 FastCGI Process Manager\n" +
		"servernest-redis@shop.service loaded active running Redis\n\nbad;unit.service x\nnginx.socket loaded\n")
	want := []string{"php8.3-fpm.service", "servernest-redis@shop.service"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseUnitList() = %v, want %v", got, want)
	}
}

func TestParseZypperSearch(t *testing.T) {
	out := `Loading repository data...
<?xml version='1.0'?>
<stream>
<search-result version="0.0">
<solvable-list>
<solvable status="installed" name="nginx" kind="package" edition="1.27.3-1.1" arch="x86_64" repository="(System Packages)"/>
<solvable status="not-installed" name="nginx" kind="package" edition="1.27.3-2.1" arch="x86_64" repository="Update"/>
<solvable status="not-installed" name="nginx" kind="srcpackage" edition="1.27.4-1.1" arch="noarch" repository="Source"/>
<solvable status="not-installed" name="nginx-module" kind="package" edition="9.9-1" arch="x86_64" repository="Update"/>
</solvable-list>
</search-result>
</stream>`
	if got := newestVersion(true, parseZypperSearch(out, "nginx")); got != "1.27.3-2.1" {
		t.Errorf("newest = %q, want 1.27.3-2.1", got)
	}
}

func TestFileLockedFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if fileLocked(filepath.Join(dir, "missing")) {
		t.Error("a missing lock file counts as locked")
	}
	p := filepath.Join(dir, "lock")
	mustWrite(t, p, "")
	if fileLocked(p) {
		t.Error("a free lock counts as locked")
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err == nil && !fileLocked(filepath.Join(dir, "fifo")) {
		t.Error("a fifo in place of a lock file was not refused")
	}
	if err := os.Symlink(p, filepath.Join(dir, "link")); err == nil && !fileLocked(filepath.Join(dir, "link")) {
		t.Error("a link in place of a lock file was followed")
	}
}

func TestPatchSetKeepsOtherSoftwareOut(t *testing.T) {
	inst := map[string]instPkg{
		"libssl3": {"libssl3", "3.0.17-1", "openssl", "amd64"}, "openssl": {"openssl", "3.0.17-1", "openssl", "amd64"},
		"libssl-dev": {"libssl-dev", "3.0.17-1", "openssl", "amd64"}, "nginx": {"nginx", "1.0", "nginx", "amd64"},
	}
	set, sib := patchSet(inst, []patchPackage{{Name: "libssl3"}})
	var names []string
	for _, p := range set {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{"libssl-dev", "libssl3", "openssl"}) || !reflect.DeepEqual(sib, []string{"libssl-dev", "openssl"}) {
		t.Errorf("set %v siblings %v", names, sib)
	}
}

// --- Fuzz tests for the new parsers ---

// FuzzPatchPayload: an accepted payload only names known software, its own packages and safe versions.
func FuzzPatchPayload(f *testing.F) {
	f.Add(phpFix)
	f.Add(`{"software":"openssl","packages":[{"name":"libssl3","fixed":"3.0.17-1~deb12u3","compare":"package"}]}`)
	f.Add(`{"software":"valkey","packages":[{"name":"valkey","fixed":"8.0.2","compare":"upstream"}]}`)
	f.Add(`{"software":"php","packages":[{"name":"php8.3-fpm","fixed":"8.3.27","compare":"upstream"}],"software":"nginx"}`)
	f.Add(`{"Software":"php","Packages":[{"Name":"php8.3-fpm","Fixed":"8.3.27","Compare":"upstream"}]}`)
	f.Fuzz(func(t *testing.T, raw string) {
		p, err := parsePatchPayload([]byte(raw))
		if err != nil {
			return
		}
		re, ok := patchSoftware[p.Software]
		if !ok || len(p.Packages) == 0 || len(p.Packages) > patchMaxPackages {
			t.Fatalf("accepted %q", raw)
		}
		for _, pk := range p.Packages {
			if !re.MatchString(pk.Name) || strings.HasPrefix(pk.Name, "-") || !pkgVerRe.MatchString(pk.Fixed) || strings.ContainsAny(pk.Name+pk.Fixed, " \t\n/;=$`'\"") {
				t.Fatalf("accepted package %+v", pk)
			}
		}
	})
}

// FuzzPackageLists: whatever the package tools print, only well-formed names and versions come out.
func FuzzPackageLists(f *testing.F) {
	f.Add("php8.3-fpm\t8.3.27-1\tinstall ok installed\tphp8.3 (8.3.27-1)\tamd64\n")
	f.Add("openssl-libs\t1:3.2.2-6.el9_5.1\topenssl-3.2.2-6.el9_5.1.src.rpm\tx86_64\n")
	f.Add("php8.3-fpm.service loaded active running PHP\n")
	f.Add("<stream><solvable name=\"nginx\" kind=\"package\" edition=\"1.0-1\" repository=\"x\"/></stream>")
	f.Fuzz(func(t *testing.T, s string) {
		for _, m := range []map[string]instPkg{parseDpkgQuery(s), parseRpmQuery(s)} {
			for k, p := range m {
				if k != p.Name || !rpmPkgRe.MatchString(p.Name) || !pkgVerRe.MatchString(p.Version) || !archRe.MatchString(p.Arch) ||
					(p.Source != "" && !rpmPkgRe.MatchString(p.Source)) {
					t.Fatalf("bad package %+v from %q", p, s)
				}
			}
		}
		for _, u := range parseUnitList(s) {
			if !unitNameRe.MatchString(u) || strings.HasPrefix(u, "-") {
				t.Fatalf("bad unit %q", u)
			}
		}
		if v := newestVersion(true, parseZypperSearch(s, "nginx")); v != "" && !pkgVerRe.MatchString(v) {
			t.Fatalf("bad version %q", v)
		}
		_ = sourceRpmName(s)
	})
}

// FuzzParseDpkgQuery: whatever dpkg-query prints, only checked names, versions and architectures are
// kept, and only for packages dpkg says are installed (servernest.io#483: held ones too).
func FuzzParseDpkgQuery(f *testing.F) {
	f.Add("openssl\t3.0.20-1~deb12u2\thold ok installed\t\tamd64\n")
	f.Add("gone\t1.0\tdeinstall ok config-files\t\tamd64\nx\t1\tinstall ok installed\ty (1)\tall\n")
	f.Add("a\t1\thold reinstreq half-installed\t\tamd64\n")
	f.Fuzz(func(t *testing.T, out string) {
		for n, p := range parseDpkgQuery(out) {
			if n != p.Name || !debPkgRe.MatchString(p.Name) || !pkgVerRe.MatchString(p.Version) || !archRe.MatchString(p.Arch) || !debPkgRe.MatchString(p.Source) {
				t.Fatalf("kept %+v", p)
			}
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// holdSys fakes a server's package tool for packages.hold.set (servernest.io#478).
type holdSys struct {
	t         *testing.T
	env       *AppEnv
	root      string
	tool      string
	installed map[string]string
	held      map[string]bool // what the package tool holds now, whoever held it
	calls     []string
	failOn    string // a command prefix that fails
	busy      bool
	lockOK    bool // dnf: the versionlock command works
	policy    map[string]string
}

func newHoldSys(t *testing.T, tool string) *holdSys {
	t.Helper()
	root := t.TempDir()
	bin := map[string]string{"apt": "usr/bin/apt-get", "dnf": "usr/bin/dnf", "zypper": "usr/bin/zypper"}[tool]
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(bin)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, bin), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(root, "var/lib/apt/lists"), 0o755)
	h := &holdSys{t: t, root: root, tool: tool, held: map[string]bool{}, policy: map[string]string{},
		installed: map[string]string{"mariadb-server": "1:10.11.6-0+deb12u1", "linux-image-amd64": "6.1.0-28", "libfoo1": "1.0-1", holdAgentPkg: "0.48.0"}}
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		h.calls = append(h.calls, c)
		if h.failOn != "" && strings.HasPrefix(c, h.failOn) {
			return "E: test failure", errors.New("exit 1")
		}
		names := func() []string {
			if name == "dnf" { // dnf 5 refuses "--": names follow the verb and never look like options
				i := slices.IndexFunc(args, func(a string) bool { return a == "add" || a == "delete" })
				for _, n := range args[i+1:] {
					if strings.HasPrefix(n, "-") {
						t.Fatalf("option-like name reached dnf: %s", c)
					}
				}
				return args[i+1:]
			}
			i := slices.Index(args, "--")
			if i < 0 {
				t.Fatalf("no -- before the names: %s", c)
			}
			return args[i+1:]
		}
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "is-active":
			if h.busy {
				return "active\n", nil
			}
			return "inactive\n", errors.New("exit 3")
		case name == "dpkg-query":
			var b strings.Builder
			for n, v := range h.installed {
				want := "install" // dpkg says "hold ok installed" for a package held with apt-mark (servernest.io#483)
				if h.held[n] {
					want = "hold"
				}
				b.WriteString(n + "\t" + v + "\t" + want + " ok installed\t\tamd64\n")
			}
			return b.String(), nil
		case name == "rpm":
			var b strings.Builder
			for n, v := range h.installed {
				b.WriteString(n + "\t0:" + strings.TrimPrefix(v, "1:") + "\t" + n + "-1.src.rpm\tx86_64\n")
			}
			return b.String(), nil
		case c == "apt-mark showhold":
			var out []string
			for n := range h.held {
				out = append(out, n)
			}
			return strings.Join(out, "\n") + "\n", nil
		case name == "apt-mark" && args[0] == "hold", name == "zypper" && slices.Contains(args, "addlock"),
			name == "dnf" && slices.Contains(args, "add"):
			for _, n := range names() {
				h.held[n] = true
			}
			h.writeLocks()
		case name == "apt-mark" && args[0] == "unhold", name == "zypper" && slices.Contains(args, "removelock"),
			name == "dnf" && slices.Contains(args, "delete"):
			for _, n := range names() {
				delete(h.held, n)
			}
			h.writeLocks()
		case c == "dnf -q versionlock list":
			if !h.lockOK {
				return "No such command: versionlock", errors.New("exit 1")
			}
		case name == "systemd-run" && slices.Contains(args, holdPlugin):
			h.lockOK = true
		case name == "apt-cache":
			return h.policy[args[len(args)-1]], nil
		}
		return "", nil
	}
	h.env = &AppEnv{Run: run, RunLarge: run, Root: root, StateDir: filepath.Join(root, "state")}
	return h
}

// writeLocks keeps the lock files that dnf and zypper read in step with the fake's holds.
func (h *holdSys) writeLocks() {
	var names []string
	for n := range h.held {
		names = append(names, n)
	}
	slices.Sort(names)
	switch h.tool {
	case "dnf":
		var b strings.Builder
		for _, n := range names {
			b.WriteString(n + "-0:1.0-1.el9.*\n")
		}
		h.write(dnfLockList, b.String())
	case "zypper":
		var b strings.Builder
		for _, n := range names {
			b.WriteString("type: package\nmatch_type: glob\ncase_sensitive: on\nsolvable_name: " + n + "\n\n")
		}
		h.write(zyppLocksFile, b.String())
	}
}

func (h *holdSys) write(p, content string) {
	h.t.Helper()
	full := filepath.Join(h.root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *holdSys) set(payload string) (map[string]any, error) {
	out, err := h.env.holdSet(context.Background(), auOp("packages.hold.set", payload))
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

func (h *holdSys) changed() []string {
	var c []string
	for _, x := range h.calls {
		if strings.HasPrefix(x, "apt-mark hold") || strings.HasPrefix(x, "apt-mark unhold") || strings.Contains(x, "addlock") ||
			strings.Contains(x, "removelock") || strings.Contains(x, "versionlock add") || strings.Contains(x, "versionlock delete") {
			c = append(c, x)
		}
	}
	return c
}

// Every refused payload changes nothing on the server.
func TestHoldRefusesBadPayloads(t *testing.T) {
	many := make([]string, holdMax+1)
	for i := range many {
		many[i] = `"pkg` + string(rune('a'+i)) + `"`
	}
	for _, tc := range []struct{ name, payload, want string }{
		{"missing list", `{}`, "invalid options"},
		{"null list", `{"holds":null}`, "invalid options"},
		{"null payload", `null`, "invalid options"},
		{"string list", `{"holds":"mariadb-server"}`, "invalid options"},
		{"unknown field", `{"holds":[],"until":"2027-01-01"}`, "invalid options"},
		{"note smuggled", `{"holds":[{"name":"x","note":"y"}]}`, "invalid options"},
		{"repeated key", `{"holds":[],"holds":["mariadb-server"]}`, "invalid options"},
		{"case variant key", `{"Holds":["mariadb-server"]}`, "invalid options"},
		{"too many", `{"holds":[` + strings.Join(many, ",") + `]}`, "at most 20"},
		{"capitals", `{"holds":["MariaDB-server"]}`, "not a valid package name"},
		{"option", `{"holds":["-oDpkg::Pre-Invoke=sh"]}`, "not a valid package name"},
		{"space", `{"holds":["mariadb server"]}`, "not a valid package name"},
		{"shell", `{"holds":["x;reboot"]}`, "not a valid package name"},
		{"path", `{"holds":["../etc"]}`, "not a valid package name"},
		{"glob", `{"holds":["php*"]}`, "not a valid package name"},
		{"arch", `{"holds":["libc6:i386"]}`, "not a valid package name"},
		{"newline", `{"holds":["a\nb"]}`, "not a valid package name"},
		{"empty", `{"holds":[""]}`, "not a valid package name"},
		{"too long", `{"holds":["` + strings.Repeat("a", 101) + `"]}`, "not a valid package name"},
		{"agent", `{"holds":["servernest-agent"]}`, "servernest-agent package can't be held"},
		{"twice", `{"holds":["libfoo1","libfoo1"]}`, "listed twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHoldSys(t, "apt")
			_, err := h.set(tc.payload)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if len(h.calls) != 0 {
				t.Errorf("commands ran for a refused payload: %v", h.calls)
			}
		})
	}
}

func TestHoldSetHoldsAndReleasesOnEachTool(t *testing.T) {
	for _, tc := range []struct{ tool, hold, release string }{
		{"apt", "apt-mark hold -- mariadb-server", "apt-mark unhold -- mariadb-server"},
		{"dnf", "dnf -q versionlock add mariadb-server", "dnf -q versionlock delete mariadb-server"}, // dnf 5 refuses "--"
		{"zypper", "zypper --non-interactive addlock -- mariadb-server", "zypper --non-interactive removelock -- mariadb-server"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			h := newHoldSys(t, tc.tool)
			h.lockOK = true
			out, err := h.set(`{"holds":["mariadb-server"]}`)
			if err != nil {
				t.Fatal(err)
			}
			if got := h.changed(); !slices.Equal(got, []string{tc.hold}) {
				t.Fatalf("changes = %v, want %q", got, tc.hold)
			}
			if !slices.Equal(out["held"].([]string), []string{"mariadb-server"}) || !slices.Equal(h.env.holdsOurs(), []string{"mariadb-server"}) {
				t.Fatalf("held = %v, saved %v", out["held"], h.env.holdsOurs())
			}
			h.calls = nil
			out, err = h.set(`{"holds":[]}`)
			if err != nil {
				t.Fatal(err)
			}
			// The API reads "held": null as no answer and would keep the hold (lab test of 0.49.0).
			if b, _ := json.Marshal(out["held"]); string(b) != "[]" {
				t.Fatalf("held after the last release = %s, want []", b)
			}
			if got := h.changed(); !slices.Equal(got, []string{tc.release}) {
				t.Fatalf("changes = %v, want %q", got, tc.release)
			}
			if len(h.env.holdsOurs()) != 0 || h.held["mariadb-server"] {
				t.Fatalf("still held: %v %v", h.env.holdsOurs(), h.held)
			}
		})
	}
}

// Holds made outside ServerNest are never released and never taken over.
func TestHoldLeavesOtherHoldsAlone(t *testing.T) {
	h := newHoldSys(t, "apt")
	h.held["libfoo1"] = true
	if _, err := h.set(`{"holds":["mariadb-server"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(`{"holds":[]}`); err != nil {
		t.Fatal(err)
	}
	if !h.held["libfoo1"] {
		t.Fatal("a hold made outside ServerNest was released")
	}
	for _, c := range h.changed() {
		if strings.Contains(c, "libfoo1") {
			t.Fatalf("touched libfoo1: %s", c)
		}
	}
	h.calls = nil
	_, err := h.set(`{"holds":["libfoo1"]}`)
	if err == nil || !strings.Contains(err.Error(), "outside ServerNest") {
		t.Fatalf("taking over another hold: %v", err)
	}
	if len(h.changed()) != 0 || slices.Contains(h.env.holdsOurs(), "libfoo1") {
		t.Fatalf("took over libfoo1: %v %v", h.changed(), h.env.holdsOurs())
	}
}

// A hold of ours that someone removed by hand (and maybe someone else put back) is not ours any more.
func TestHoldForgetsHoldsRemovedByHand(t *testing.T) {
	h := newHoldSys(t, "apt")
	if _, err := h.set(`{"holds":["mariadb-server"]}`); err != nil {
		t.Fatal(err)
	}
	delete(h.held, "mariadb-server") // released by hand
	h.calls = nil
	if _, err := h.set(`{"holds":[]}`); err != nil {
		t.Fatal(err)
	}
	if len(h.changed()) != 0 {
		t.Fatalf("released a package we no longer hold: %v", h.changed())
	}
}

func TestHoldRefusesPackagesNotInstalled(t *testing.T) {
	h := newHoldSys(t, "apt")
	_, err := h.set(`{"holds":["nginx"]}`)
	if err == nil || !strings.Contains(err.Error(), "isn't installed on this server") {
		t.Fatalf("got %v", err)
	}
	if len(h.changed()) != 0 {
		t.Fatalf("changed: %v", h.changed())
	}
}

func TestHoldWaitsForOtherPackageWork(t *testing.T) {
	h := newHoldSys(t, "apt")
	h.busy = true
	_, err := h.set(`{"holds":["mariadb-server"]}`)
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("got %v", err)
	}
	if len(h.changed()) != 0 {
		t.Fatalf("changed: %v", h.changed())
	}
}

// A failed hold leaves the saved list true to what is held, and says so in plain words.
func TestHoldFailureKeepsTrackOfWhatIsHeld(t *testing.T) {
	h := newHoldSys(t, "apt")
	if _, err := h.set(`{"holds":["mariadb-server"]}`); err != nil {
		t.Fatal(err)
	}
	h.failOn = "apt-mark hold"
	_, err := h.set(`{"holds":["linux-image-amd64","mariadb-server"]}`)
	if err == nil || !strings.Contains(err.Error(), "could not hold linux-image-amd64") {
		t.Fatalf("got %v", err)
	}
	if got := h.env.holdsOurs(); !slices.Equal(got, []string{"mariadb-server"}) {
		t.Fatalf("saved %v", got)
	}
	// A failed release keeps the hold on our list, so it can be released later.
	h.failOn = "apt-mark unhold"
	if _, err := h.set(`{"holds":[]}`); err == nil {
		t.Fatal("release failure not reported")
	}
	if got := h.env.holdsOurs(); !slices.Equal(got, []string{"mariadb-server"}) {
		t.Fatalf("saved %v after a failed release", got)
	}
}

func TestHoldInstallsVersionlockFromSystemSources(t *testing.T) {
	h := newHoldSys(t, "dnf")
	if _, err := h.set(`{"holds":["mariadb-server"]}`); err != nil {
		t.Fatal(err)
	}
	want := "systemd-run --wait --collect --quiet -- dnf install -y --setopt=install_weak_deps=False " + holdPlugin
	if !slices.Contains(h.calls, want) {
		t.Fatalf("plugin not installed: %v", h.calls)
	}
	for _, c := range h.calls {
		if strings.Contains(c, "epel") {
			t.Fatalf("used EPEL: %s", c)
		}
	}

	h = newHoldSys(t, "dnf")
	h.failOn = "systemd-run"
	_, err := h.set(`{"holds":["mariadb-server"]}`)
	if err == nil || !strings.HasPrefix(err.Error(), "couldn't install the version lock tool") {
		t.Fatalf("got %v", err)
	}
	if len(h.changed()) != 0 {
		t.Fatalf("changed: %v", h.changed())
	}
}

func TestHoldSavedListIsCheckedWhenRead(t *testing.T) {
	h := newHoldSys(t, "apt")
	h.write("state/"+holdStateName, `{"held":["mariadb-server","servernest-agent","-x","mariadb-server"]}`)
	if got := h.env.holdsOurs(); !slices.Equal(got, []string{"mariadb-server"}) {
		t.Fatalf("got %v", got)
	}
	h.write("state/"+holdStateName, `not json`)
	if got := h.env.holdsOurs(); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

const policyMariadbSecurity = `mariadb-server:
  Installed: 1:10.11.6-0+deb12u1
  Candidate: 1:10.11.9-0+deb12u1
  Version table:
     1:10.11.9-0+deb12u1 500
        500 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages
 *** 1:10.11.6-0+deb12u1 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
`

func TestHoldStatusReportsVersionsAndSecurityFixes(t *testing.T) {
	h := newHoldSys(t, "apt")
	h.policy["mariadb-server"] = policyMariadbSecurity
	h.policy["libfoo1"] = "libfoo1:\n  Installed: 1.0-1\n  Candidate: 1.0-1\n  Version table:\n *** 1.0-1 500\n        500 http://deb.debian.org/debian bookworm/main amd64 Packages\n"
	if _, err := h.set(`{"holds":["mariadb-server"]}`); err != nil {
		t.Fatal(err)
	}
	h.held["libfoo1"] = true
	res := h.env.holdStatus(context.Background(), map[string]any{})
	items := res["holds"].([]holdItem)
	if len(items) != 2 || items[0].Name != "mariadb-server" || !items[0].Ours || items[1].Name != "libfoo1" || items[1].Ours {
		t.Fatalf("items = %+v", items)
	}
	m := items[0]
	if m.Installed != "1:10.11.6-0+deb12u1" || m.Newer != "1:10.11.9-0+deb12u1" || m.Security == nil || !*m.Security {
		t.Fatalf("mariadb = %+v", m)
	}
	// No security suite listed for libfoo1: whether a fix waits is unknown, never "no".
	if items[1].Newer != "" || items[1].Security != nil {
		t.Fatalf("libfoo1 = %+v", items[1])
	}
	b, _ := json.Marshal(items[1])
	if !strings.Contains(string(b), `"security":null`) {
		t.Fatalf("json = %s", b)
	}
}

func TestHoldLockFileParsers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parse func(string) []string
		in    string
		want  []string
	}{
		{"showhold", parseAptShowhold, "mariadb-server\nlibc6:i386\n\nBad Name\n", []string{"mariadb-server", "libc6"}},
		{"dnf4", parseDnfLockList, "# comment\nmariadb-server-3:10.5.22-1.el9_2.*\n!kernel-0:5.14.0-1.el9.*\nNetworkManager-1:1.46.0-1.el9.*\nbad\n", []string{"mariadb-server", "NetworkManager"}},
		{"dnf5", parseDnf5LockList, "version = \"1.0\"\n[[packages]]\nname = \"mariadb-server\"\n[[packages.conditions]]\nkey = \"evr\"\nname = \"ignored\"\n[[packages]]\nname = \"bad name\"\n", []string{"mariadb-server"}},
		{"zypp", parseZyppLocks, "type: package\nmatch_type: glob\nsolvable_name: mariadb\n\ntype: pattern\nsolvable_name: lamp_server\n\nsolvable_name: php*\n\nsolvable_name: kernel-default", []string{"mariadb", "kernel-default"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.parse(tc.in); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// FuzzHoldPayload: an accepted packages.hold.set payload is at most 20 distinct names, each matching
// the anchored pattern, never the agent's own package.
func FuzzHoldPayload(f *testing.F) {
	f.Add(`{"holds":["mariadb-server"]}`)
	f.Add(`{"holds":[]}`)
	f.Add(`{"holds":["servernest-agent"]}`)
	f.Add(`{"holds":["a","a"]}`)
	f.Add(`{"holds":["-x"],"x":1}`)
	f.Add(`{"holds":["a\u0000"]}`)
	f.Fuzz(func(t *testing.T, raw string) {
		var p holdPayload
		if strictPayload(auOp("packages.hold.set", raw), &p) != nil {
			return
		}
		names, err := parseHoldNames(p.Holds)
		if err != nil {
			return
		}
		if len(names) > holdMax {
			t.Fatalf("accepted %d names", len(names))
		}
		seen := map[string]bool{}
		for _, n := range names {
			if !holdNameRe.MatchString(n) || n == holdAgentPkg || seen[n] || strings.HasPrefix(n, "-") {
				t.Fatalf("accepted %q from %q", n, raw)
			}
			seen[n] = true
		}
	})
}

// FuzzHoldLockParsers: whatever the lock files hold, only plain package names come out.
func FuzzHoldLockParsers(f *testing.F) {
	f.Add("mariadb-server-3:10.5.22-1.el9_2.*\n!x-1-1\n")
	f.Add("[[packages]]\nname = \"a\"\n")
	f.Add("type: package\nsolvable_name: mariadb\n\n")
	f.Add("libc6:i386\n")
	f.Fuzz(func(t *testing.T, in string) {
		for _, parse := range []func(string) []string{parseAptShowhold, parseDnfLockList, parseDnf5LockList, parseZyppLocks} {
			for _, n := range parse(in) {
				if !holdOtherRe.MatchString(n) {
					t.Fatalf("parsed %q from %q", n, in)
				}
			}
		}
	})
}

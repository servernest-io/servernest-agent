// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Patches as zypper lists them on Leap 16 (shortened from the lab run of servernest.io#484): expat
// and openssl are security patches, timezone a recommended one. "--category security" still lists
// the recommended one.
const zypHoldList = `<?xml version='1.0'?>
<stream>
<update-status version="0.6">
<update-list>
<update kind="patch" name="openSUSE-Leap-16.0-1875" edition="1" arch="noarch" status="needed" category="recommended" severity="moderate" pkgmanager="false" restart="false" interactive="false"><summary>Recommended update for timezone</summary></update>
<update kind="patch" name="openSUSE-Leap-16.0-1916" edition="1" arch="noarch" status="needed" category="security" severity="important" pkgmanager="false" restart="false" interactive="false"><summary>Security update for openssl-3</summary></update>
<update kind="patch" name="openSUSE-Leap-16.0-1996" edition="1" arch="noarch" status="needed" category="security" severity="important" pkgmanager="false" restart="false" interactive="false"><summary>Security update for expat</summary></update>
</update-list>
</update-status>
</stream>
`

var zypHoldInfo = map[string]string{
	"openSUSE-Leap-16.0-1875": "\n\nInformation for patch openSUSE-Leap-16.0-1875:\n-----\nName        : openSUSE-Leap-16.0-1875\nStatus      : needed\nCategory    : recommended\nConflicts   : timezone.x86_64 < 2026e-160000.1.1\n",
	"openSUSE-Leap-16.0-1916": "\n\nInformation for patch openSUSE-Leap-16.0-1916:\n-----\nName        : openSUSE-Leap-16.0-1916\nStatus      : needed\nCategory    : security\nConflicts   : [3]\n    srcpackage:openssl-3 < 3.5.0-160000.11.1\n    libopenssl3.x86_64 < 3.5.0-160000.11.1\n    openssl-3.x86_64 < 3.5.0-160000.11.1\n",
	"openSUSE-Leap-16.0-1996": "\n\nInformation for patch openSUSE-Leap-16.0-1996:\n-----\nName        : openSUSE-Leap-16.0-1996\nStatus      : needed\nCategory    : security\nConflicts   : [3]\n    expat.x86_64 < 2.8.5-160000.1.1\n    libexpat1.aarch64 < 2.8.5-160000.1.1\n    libexpat1.x86_64 < 2.8.5-160000.1.1\n",
}

type exitErr int

func (e exitErr) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

type zypHoldSys struct {
	env   *AppEnv
	calls []string
	fail  map[string]int // install arguments → exit status
}

func newZypHoldSys(t *testing.T, locks ...string) *zypHoldSys {
	t.Helper()
	root := t.TempDir()
	z := &zypHoldSys{fail: map[string]int{}}
	if len(locks) > 0 {
		var b strings.Builder
		for _, n := range locks {
			b.WriteString("type: package\nmatch_type: glob\ncase_sensitive: on\nsolvable_name: " + n + "\n\n")
		}
		p := filepath.Join(root, zyppLocksFile)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(_ context.Context, name string, args ...string) (string, error) {
		c := strings.TrimSpace(name + " " + strings.Join(args, " "))
		z.calls = append(z.calls, c)
		switch {
		case strings.Contains(c, " list-patches"):
			return zypHoldList, exitErr(100)
		case strings.Contains(c, " info -t patch -- "):
			var b strings.Builder
			for _, n := range args[slices.Index(args, "--")+1:] {
				b.WriteString(zypHoldInfo[n])
			}
			return b.String(), nil
		case strings.Contains(c, " install -t patch -- "):
			if code, ok := z.fail[strings.Join(args[slices.Index(args, "--")+1:], " ")]; ok {
				return "Problem: ...", exitErr(code)
			}
			return "2 packages to upgrade.\n", nil
		}
		return "", nil
	}
	z.env = &AppEnv{Run: run, RunLarge: run, Root: root, StateDir: filepath.Join(root, "state")}
	return z
}

func (z *zypHoldSys) installs() []string {
	var out []string
	for _, c := range z.calls {
		if strings.Contains(c, " patch") && !strings.Contains(c, "list-patches") && !strings.Contains(c, " info ") {
			out = append(out, c)
		}
	}
	return out
}

func TestZypperPatchRun(t *testing.T) {
	const (
		expat   = "openSUSE-Leap-16.0-1996"
		openssl = "openSUSE-Leap-16.0-1916"
		tz      = "openSUSE-Leap-16.0-1875"
	)
	for _, tc := range []struct {
		name     string
		kind     string
		locks    []string
		fail     map[string]int
		wantRun  []string
		wantSkip []zypperSkip
		wantErr  string
	}{
		{name: "nothing held: plain zypper patch, security", kind: "security",
			wantRun: []string{zypperBin + " --non-interactive patch --category security --with-interactive"}, wantSkip: []zypperSkip{}},
		{name: "nothing held: plain zypper patch, all", kind: "all",
			wantRun: []string{zypperBin + " --non-interactive patch --with-interactive"}, wantSkip: []zypperSkip{}},
		{name: "held package: only its patch is left out", kind: "security", locks: []string{"libexpat1"},
			wantRun:  []string{zypperBin + " --non-interactive install -t patch -- " + openssl},
			wantSkip: []zypperSkip{{Patch: expat, Held: []string{"libexpat1"}}}},
		{name: "held package, all updates: recommended patches go in too", kind: "all", locks: []string{"libexpat1", "nginx"},
			wantRun:  []string{zypperBin + " --non-interactive install -t patch -- " + tz + " " + openssl},
			wantSkip: []zypperSkip{{Patch: expat, Held: []string{"libexpat1"}}}},
		{name: "every needed patch held: nothing installed", kind: "security", locks: []string{"libexpat1", "libopenssl3"},
			wantSkip: []zypperSkip{{Patch: openssl, Held: []string{"libopenssl3"}}, {Patch: expat, Held: []string{"libexpat1"}}}},
		{name: "zypper refuses the rest together: one by one, the refused one skipped", kind: "all", locks: []string{"libexpat1"},
			fail: map[string]int{tz + " " + openssl: 4, tz: 4},
			wantRun: []string{zypperBin + " --non-interactive install -t patch -- " + tz + " " + openssl,
				zypperBin + " --non-interactive install -t patch -- " + tz, zypperBin + " --non-interactive install -t patch -- " + openssl},
			wantSkip: []zypperSkip{{Patch: expat, Held: []string{"libexpat1"}}, {Patch: tz, Held: []string{}}}},
		{name: "restart needed counts as installed", kind: "security", locks: []string{"libexpat1"}, fail: map[string]int{openssl: 102},
			wantRun:  []string{zypperBin + " --non-interactive install -t patch -- " + openssl},
			wantSkip: []zypperSkip{{Patch: expat, Held: []string{"libexpat1"}}}},
		{name: "other failure is an error", kind: "security", locks: []string{"libexpat1"}, fail: map[string]int{openssl: 8},
			wantRun: []string{zypperBin + " --non-interactive install -t patch -- " + openssl}, wantErr: "could not be installed",
			wantSkip: []zypperSkip{{Patch: expat, Held: []string{"libexpat1"}}}},
		{name: "unknown kind", kind: "everything", wantErr: "unknown kind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := newZypHoldSys(t, tc.locks...)
			for k, v := range tc.fail {
				z.fail[k] = v
			}
			var out strings.Builder
			err := z.env.ZypperPatchRun(context.Background(), tc.kind, &out)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
			if got := z.installs(); !slices.Equal(got, tc.wantRun) {
				t.Fatalf("ran %q\nwant %q", got, tc.wantRun)
			}
			if tc.wantSkip == nil {
				return
			}
			got := z.env.zypperSkipped()
			if fmt.Sprint(got) != fmt.Sprint(tc.wantSkip) {
				t.Fatalf("skipped %v, want %v", got, tc.wantSkip)
			}
			for _, s := range tc.wantSkip {
				if !strings.Contains(out.String(), "skipped patch "+s.Patch) {
					t.Errorf("journal does not name the skipped patch %s:\n%s", s.Patch, out.String())
				}
			}
		})
	}
}

// A lock file that can't be read safely stops the run before zypper changes anything.
func TestZypperPatchRunUnreadableLocks(t *testing.T) {
	z := newZypHoldSys(t)
	p := filepath.Join(z.env.Root, zyppLocksFile)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	if err := z.env.ZypperPatchRun(context.Background(), "security", &strings.Builder{}); err == nil {
		t.Fatal("ran with an unreadable lock file")
	}
	if len(z.calls) != 0 {
		t.Fatalf("commands ran: %v", z.calls)
	}
}

// The unit only takes plain absolute paths for the program and the state folder.
func TestZypperAutoApplyRefusesOddPaths(t *testing.T) {
	for _, self := range []string{"/usr/bin/servernest agent", "relative/agent", "/usr/bin/a%n", "/usr/bin/a\nExecStart=/bin/sh"} {
		e := &AppEnv{Root: t.TempDir(), StateDir: "/var/lib/servernest-helper", Self: self,
			Run: func(context.Context, string, ...string) (string, error) { return "", nil }}
		if err := e.zypperAutoApply(context.Background(), auSettings{Enabled: true}); err == nil {
			t.Errorf("accepted %q", self)
		}
	}
}

func FuzzZypperRunFile(f *testing.F) {
	f.Add(`{"at":"x","kind":"security","skipped":[{"patch":"openSUSE-Leap-16.0-1996","held":["libexpat1"]}]}`)
	f.Add(`{"skipped":[{"patch":"-x","held":["a b"]}]}`)
	f.Add(`{"skipped":null}`)
	f.Fuzz(func(t *testing.T, raw string) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, zypperRunFile), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		got := (&AppEnv{StateDir: dir}).zypperSkipped()
		if got == nil || len(got) > zypperSkipMax {
			t.Fatalf("got %v", got)
		}
		for _, s := range got {
			if !zypPatchNameRe.MatchString(s.Patch) || s.Held == nil {
				t.Fatalf("bad entry %+v", s)
			}
			for _, h := range s.Held {
				if !holdOtherRe.MatchString(h) {
					t.Fatalf("bad name %q", h)
				}
			}
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Tests for servernest.io#293: zypper's patches as proof for openSUSE's own PHP. The fixtures
// are shortened copies of what zypper printed in the lab (.63, openSUSE Leap 16.0 and 15.6).

// zypperListLeap16 is "zypper --xmlout list-patches --category security" on Leap 16.0 with
// php8 8.4.21 installed: the XML holds needed "recommended" patches too.
const zypperListLeap16 = `<?xml version='1.0'?>
<stream>
<message type="info">Loading repository data...</message>
<message type="info">Reading installed packages...</message>
<update-status version="0.6">
<update-list>
<update kind="patch" name="openSUSE-Leap-16.0-1126" edition="1" arch="noarch" status="needed" category="recommended" severity="moderate" pkgmanager="false" restart="false" interactive="false"><summary>Recommended update for patterns-base</summary><description>x</description></update>
<update kind="patch" name="openSUSE-Leap-16.0-1955" edition="1" arch="noarch" status="needed" category="security" severity="important" pkgmanager="false" restart="false" interactive="false"><summary>Security update for php8</summary><description>Update to php 8.4.27</description></update>
</update-list>
</update-status>
</stream>
`

// zypperListExpired is Leap 15.6 after its end of life: the update repositories' metadata expired.
const zypperListExpired = `<?xml version='1.0'?>
<stream>
<message type="info">Loading repository data...</message>
<message type="warning">Repository &apos;Main Update Repository&apos; metadata expired since 2026-10-13 22:33:04 UTC.</message>
<message type="info">Reading installed packages...</message>
<update-status version="0.6">
<update-list>
</update-list>
</update-status>
</stream>
`

const zypperListNone = `<?xml version='1.0'?>
<stream>
<message type="info">Loading repository data...</message>
<update-status version="0.6">
<update-list>
</update-list>
</update-status>
</stream>
`

// zypperInfoPHP is "zypper -q info -t patch -- openSUSE-Leap-16.0-1955" (Conflicts shortened, count adjusted).
const zypperInfoPHP = `

Information for patch openSUSE-Leap-16.0-1955:
----------------------------------------------
Repository  : repo-oss (16.0)
Name        : openSUSE-Leap-16.0-1955
Version     : 1
Arch        : noarch
Vendor      : maintenance@opensuse.org
Status      : needed
Category    : security
Severity    : important
Created On  : Wed Oct 21 17:04:21 2026
Interactive : ---
Summary     : Security update for php8
Description :
    This update for php8 fixes the following issue:
    php8-fpm.x86_64 < 99.0.0-1
Provides    : patch:openSUSE-Leap-16.0-1955 = 1
Conflicts   : [6]
    srcpackage:php8 < 8.4.27-160000.1.1
    php8.x86_64 < 8.4.27-160000.1.1
    php8-cli.x86_64 < 8.4.27-160000.1.1
    php8-fpm.aarch64 < 8.4.27-160000.1.1
    php8-fpm.x86_64 < 8.4.27-160000.1.1
    php8-fpm-apache < 8.4.27-160000.1.1
`

const zypperInfoPatterns = `

Information for patch openSUSE-Leap-16.0-1126:
----------------------------------------------
Repository  : repo-oss (16.0)
Name        : openSUSE-Leap-16.0-1126
Status      : needed
Category    : recommended
Summary     : Recommended update for patterns-base
Provides    : patch:openSUSE-Leap-16.0-1126 = 1
Conflicts   : [2]
    patterns-base-kdump.x86_64 < 20241218-160000.4.1
    patterns-base-minimal_base.x86_64 < 20241218-160000.4.1
`

// zypperInfoComposer is the lab's answer for a patch with one package: zypper prints the
// entry on the Conflicts line, without a count. The first parser refused it, so a server with
// an old php-composer2 showed "unknown" instead of "no security update" for PHP.
const zypperInfoComposer = `

Information for patch openSUSE-Leap-16.0-672:
---------------------------------------------
Repository  : repo-oss (16.0)
Name        : openSUSE-Leap-16.0-672
Version     : 1
Arch        : noarch
Vendor      : maintenance@opensuse.org
Status      : needed
Category    : security
Severity    : important
Created On  : Mon May  4 10:46:30 2026
Interactive : ---
Summary     : Security update for php-composer2
Description : 
    This update for php-composer2 fixes the following issues:

    - CVE-2026-40176: arbitrary command injection via malicious Perforce repository definition (bsc#1262254).
Provides    : patch:openSUSE-Leap-16.0-672 = 1
Conflicts   : php-composer2 < 2.8.9-160000.3.1
`

func TestParseZypperPatches(t *testing.T) {
	list, ok := parseZypperPatches(zypperListLeap16)
	want := []zypPatch{
		{"openSUSE-Leap-16.0-1126", "recommended", "Recommended update for patterns-base"},
		{"openSUSE-Leap-16.0-1955", "security", "Security update for php8"},
	}
	if !ok || list.Stale || !reflect.DeepEqual(list.Needed, want) {
		t.Fatalf("got %+v ok=%v", list, ok)
	}
	if list, ok := parseZypperPatches(zypperListExpired); !ok || !list.Stale || len(list.Needed) != 0 {
		t.Errorf("expired metadata must be stale: %+v ok=%v", list, ok)
	}
	for name, out := range map[string]string{
		"cut off":  zypperListLeap16[:len(zypperListLeap16)/2],
		"no end":   strings.Replace(zypperListLeap16, "</stream>", "", 1),
		"no xml":   "Error: no repositories",
		"empty":    "",
		"bad xml":  strings.Replace(zypperListLeap16, "</update>", "", 1),
		"no start": strings.Replace(zypperListLeap16, "<stream>", "", 1),
	} {
		if _, ok := parseZypperPatches(out); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	// Applied and not-needed patches are not needed; an error message makes the answer stale.
	applied := strings.ReplaceAll(zypperListLeap16, `status="needed"`, `status="applied"`)
	if list, ok := parseZypperPatches(applied); !ok || len(list.Needed) != 0 {
		t.Errorf("applied patches counted: %+v", list)
	}
	errMsg := strings.Replace(zypperListNone, `<message type="info">`, `<message type="error">`, 1)
	if list, ok := parseZypperPatches(errMsg); !ok || !list.Stale {
		t.Errorf("an error message must make it stale: %+v", list)
	}
}

func TestParseZypperPatchInfo(t *testing.T) {
	got := parseZypperPatchInfo(zypperInfoPHP + zypperInfoPatterns)
	php, ok := got["openSUSE-Leap-16.0-1955"]
	if !ok || php.Status != "needed" || php.Category != "security" {
		t.Fatalf("php patch: %+v", got)
	}
	// srcpackage entries are left out, arches are cut off, names without arch kept.
	want := []zypConflict{
		{"php8", "<", "8.4.27-160000.1.1"}, {"php8-cli", "<", "8.4.27-160000.1.1"},
		{"php8-fpm", "<", "8.4.27-160000.1.1"}, {"php8-fpm", "<", "8.4.27-160000.1.1"},
		{"php8-fpm-apache", "<", "8.4.27-160000.1.1"},
	}
	if !reflect.DeepEqual(php.Conflicts, want) {
		t.Errorf("conflicts %+v", php.Conflicts)
	}
	if p := got["openSUSE-Leap-16.0-1126"]; p.Category != "recommended" || len(p.Conflicts) != 2 {
		t.Errorf("patterns patch: %+v", p)
	}
	one := parseZypperPatchInfo(zypperInfoComposer)["openSUSE-Leap-16.0-672"]
	if !reflect.DeepEqual(one.Conflicts, []zypConflict{{"php-composer2", "<", "2.8.9-160000.3.1"}}) || one.Category != "security" {
		t.Errorf("single entry: %+v", one)
	}
	if _, ok := parseZypperPatchInfo(strings.Replace(zypperInfoComposer, "php-composer2 < 2.8.9", "php-composer2 ~ 2.8.9", 1))["openSUSE-Leap-16.0-672"]; ok {
		t.Error("an odd single entry was kept")
	}
	// A list shorter or longer than zypper's own count (a cut-off answer) is not used.
	for name, out := range map[string]string{
		"cut off": zypperInfoPHP[:strings.Index(zypperInfoPHP, "    php8-fpm.x86_64 < 8.4.27")],
		// Cut inside the last version: the count still matches, the version is wrong.
		"cut in line": strings.TrimSuffix(zypperInfoPHP, "7-160000.1.1\n"),
		"count high":  strings.Replace(zypperInfoPHP, "[6]", "[7]", 1),
		"count low":   strings.Replace(zypperInfoPHP, "[6]", "[5]", 1),
		"no count":    strings.Replace(zypperInfoPHP, "[6]", "6", 1),
		"odd entry":   strings.Replace(zypperInfoPHP, "php8-cli.x86_64 < 8.4", "php8-cli.x86_64 ~ 8.4", 1),
		"other name":  strings.Replace(zypperInfoPHP, "Name        : openSUSE-Leap-16.0-1955", "Name        : openSUSE-Leap-16.0-1", 1),
		"bad header":  strings.Replace(zypperInfoPHP, "patch openSUSE-Leap-16.0-1955:", "patch $(id):", 1),
		"no conflict": strings.Replace(zypperInfoPHP, "Conflicts   : [6]", "Obsoletes   : [6]", 1),
	} {
		if p, ok := parseZypperPatchInfo(out)["openSUSE-Leap-16.0-1955"]; ok {
			t.Errorf("%s: kept %+v", name, p)
		}
	}
}

func TestZypperBranchSecurity(t *testing.T) {
	yes, no := true, false
	old := []instPkg{{Name: "php8-fpm", Version: "0:8.4.21-160000.1.1"}, {Name: "php8-cli", Version: "0:8.4.21-160000.1.1"}}
	current := []instPkg{{Name: "php8-fpm", Version: "0:8.4.27-160000.1.1"}}
	infos := parseZypperPatchInfo(zypperInfoPHP + zypperInfoPatterns)
	leap16, _ := parseZypperPatches(zypperListLeap16)
	none, _ := parseZypperPatches(zypperListNone)
	expired, _ := parseZypperPatches(zypperListExpired)
	recPHP := strings.Replace(strings.Replace(zypperInfoPHP, "Category    : security", "Category    : recommended", 1), "Security update", "Recommended update", 1)
	recList, _ := parseZypperPatches(strings.Replace(zypperListLeap16, `category="security" severity="important"`, `category="recommended" severity="moderate"`, 1))
	composer := strings.NewReplacer("php8-cli", "php-composer2", "php8-fpm", "php-composer2-x", "php8.x86_64", "php-composer2-y.x86_64").Replace(zypperInfoPHP)
	for _, tc := range []struct {
		name string
		z    zypSecurity
		pkgs []instPkg
		cand string
		want *bool
	}{
		{"needed security patch names php8-fpm", zypSecurity{leap16, infos, true}, old, "8.4.27-160000.1.1", &yes},
		{"proof stands even if other patches were not read", zypSecurity{leap16, infos, false}, old, "8.4.27-160000.1.1", &yes},
		{"proof stands with expired metadata", zypSecurity{zypPatchList{leap16.Needed, true}, infos, true}, old, "8.4.27-160000.1.1", &yes},
		{"installed already fixed, nothing newer", zypSecurity{none, nil, true}, current, "", &no},
		{"nothing needed, but newer package offered without a patch", zypSecurity{none, nil, true}, old, "8.4.27-160000.1.1", nil},
		{"newer package explained by a recommended patch", zypSecurity{recList, parseZypperPatchInfo(recPHP), true}, old, "8.4.27-160000.1.1", &no},
		{"recommended patch older than the offered package", zypSecurity{recList, parseZypperPatchInfo(recPHP), true}, old, "8.4.28-160000.1.1", nil},
		{"list and info disagree on the category: counted as security", zypSecurity{leap16, parseZypperPatchInfo(recPHP), true}, old, "8.4.27-160000.1.1", &yes},
		{"expired repositories: unknown", zypSecurity{expired, nil, true}, current, "", nil},
		{"a security patch not read: unknown", zypSecurity{leap16, map[string]zypPatchInfo{}, false}, current, "", nil},
		{"security patch for php-composer2 is not PHP", zypSecurity{leap16, parseZypperPatchInfo(composer), true}, old, "", &no},
		{"patch for an older version than installed", zypSecurity{leap16, infos, true}, []instPkg{{Name: "php8-fpm", Version: "8.4.30-160000.1.1"}}, "", &no},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := zypperBranchSecurity(tc.z, tc.pkgs, tc.cand); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %s, want %s", ptrBool(got), ptrBool(tc.want))
			}
		})
	}
}

// zypperFake runs php.security.status on a fake openSUSE server with php8 8.4.21 installed.
func zypperFake(t *testing.T, list string, info map[string]string, offered string) (*AppEnv, *[]string) {
	t.Helper()
	f, env := newFakePkgs(t, "dnf")
	mustWrite(t, filepath.Join(f.root, "usr/bin/zypper"), "")
	f.installed = map[string]instPkg{
		"php8-fpm": {"php8-fpm", "8.4.21-160000.1.1", "php8", "x86_64"},
		"php8-cli": {"php8-cli", "8.4.21-160000.1.1", "php8", "x86_64"},
	}
	var calls []string
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "zypper" {
			return run(ctx, name, args...)
		}
		line := strings.Join(args, " ")
		calls = append(calls, line)
		switch {
		case strings.Contains(line, "refresh"):
			return "", nil
		case strings.Contains(line, "list-patches"):
			return list, fmt.Errorf("exit status 100")
		case strings.Contains(line, " info -t patch -- "):
			var b strings.Builder
			for _, n := range after(args, "--") {
				b.WriteString(info[n])
			}
			return b.String(), nil
		case strings.Contains(line, "search"):
			return `<?xml version='1.0'?><stream><search-result version="0.0"><solvable-list>` +
				`<solvable status="installed" name="php8-fpm" kind="package" edition="8.4.21-160000.1.1" arch="x86_64" repository="(System Packages)"/>` +
				// The repository lists the installed version too (seen in the lab).
				`<solvable status="installed" name="php8-fpm" kind="package" edition="8.4.21-160000.1.1" arch="x86_64" repository="repo-oss (16.0)"/>` +
				offered + `</solvable-list></search-result></stream>`, nil
		}
		return "", nil
	}
	return env, &calls
}

func TestPHPSecurityStatusZypper(t *testing.T) {
	newer := `<solvable status="not-installed" name="php8-fpm" kind="package" edition="8.4.27-160000.1.1" arch="x86_64" repository="repo-oss (16.0)"/>`
	t.Run("security patch for the installed PHP", func(t *testing.T) {
		env, calls := zypperFake(t, zypperListLeap16, map[string]string{"openSUSE-Leap-16.0-1955": zypperInfoPHP, "openSUSE-Leap-16.0-1126": zypperInfoPatterns}, newer)
		b := statusBranch(t, env, "8.4")
		if b.Origin != "distro" || b.Security == nil || !*b.Security || b.Candidate != "8.4.27-160000.1.1" {
			t.Errorf("%+v security %s", b, ptrBool(b.Security))
		}
		// Only the security patch is read: the recommended one doesn't name PHP.
		want := "-q --non-interactive info -t patch -- openSUSE-Leap-16.0-1955"
		if !containsLine(*calls, want) {
			t.Errorf("calls %v", *calls)
		}
	})
	t.Run("info cut off: unknown, not up to date", func(t *testing.T) {
		cut := zypperInfoPHP[:strings.Index(zypperInfoPHP, "    php8-fpm.x86_64 < 8.4.27")]
		env, _ := zypperFake(t, zypperListLeap16, map[string]string{"openSUSE-Leap-16.0-1955": cut}, newer)
		if b := statusBranch(t, env, "8.4"); b.Security != nil {
			t.Errorf("security %s, want unknown", ptrBool(b.Security))
		}
	})
	t.Run("only php-composer2 has a security patch: PHP itself has none", func(t *testing.T) {
		list := strings.NewReplacer("openSUSE-Leap-16.0-1955", "openSUSE-Leap-16.0-672", "Security update for php8", "Security update for php-composer2").Replace(zypperListLeap16)
		env, _ := zypperFake(t, list, map[string]string{"openSUSE-Leap-16.0-672": zypperInfoComposer}, "")
		if b := statusBranch(t, env, "8.4"); b.Security == nil || *b.Security {
			t.Errorf("security %s, want false", ptrBool(b.Security))
		}
	})
	t.Run("no patches but a newer package (Tumbleweed, other repositories): unknown", func(t *testing.T) {
		env, _ := zypperFake(t, zypperListNone, nil, newer)
		if b := statusBranch(t, env, "8.4"); b.Security != nil {
			t.Errorf("security %s, want unknown", ptrBool(b.Security))
		}
	})
	t.Run("nothing newer and nothing needed", func(t *testing.T) {
		env, _ := zypperFake(t, zypperListNone, nil, "")
		if b := statusBranch(t, env, "8.4"); b.Security == nil || *b.Security {
			t.Errorf("security %s, want false", ptrBool(b.Security))
		}
	})
	t.Run("expired repositories: unknown", func(t *testing.T) {
		env, _ := zypperFake(t, zypperListExpired, nil, "")
		if b := statusBranch(t, env, "8.4"); b.Security != nil {
			t.Errorf("security %s, want unknown", ptrBool(b.Security))
		}
	})
	t.Run("broken answer: unknown", func(t *testing.T) {
		env, _ := zypperFake(t, "Error: System management is locked", nil, "")
		if b := statusBranch(t, env, "8.4"); b.Security != nil {
			t.Errorf("security %s, want unknown", ptrBool(b.Security))
		}
	})
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

// Patch names go to zypper as arguments: anything odd is never passed on.
func TestZypperSecurityRefusesOddNames(t *testing.T) {
	list := strings.Replace(zypperListLeap16, `name="openSUSE-Leap-16.0-1955"`, `name="--from=evil"`, 1)
	env, calls := zypperFake(t, list, nil, "")
	if b := statusBranch(t, env, "8.4"); b.Security != nil {
		t.Errorf("security %s, want unknown", ptrBool(b.Security))
	}
	for _, c := range *calls {
		if strings.Contains(c, "evil") {
			t.Errorf("odd name passed on: %s", c)
		}
	}
}

func FuzzParseZypperPatches(f *testing.F) {
	for _, s := range []string{zypperListLeap16, zypperListExpired, zypperListNone, "<stream><update>"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		list, _ := parseZypperPatches(s)
		if len(list.Needed) > 5001 {
			t.Fatal("too many patches")
		}
	})
}

func FuzzParseZypperPatchInfo(f *testing.F) {
	for _, s := range []string{zypperInfoPHP, zypperInfoPatterns, zypperInfoPHP + zypperInfoPatterns, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for n, p := range parseZypperPatchInfo(s) {
			if !zypPatchNameRe.MatchString(n) {
				t.Fatalf("bad name %q", n)
			}
			for _, c := range p.Conflicts {
				if !pkgVerRe.MatchString(c.Version) || c.Name == "" {
					t.Fatalf("bad entry %+v", c)
				}
			}
		}
	})
}

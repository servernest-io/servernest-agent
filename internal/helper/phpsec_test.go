// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestPhpBranchPkgs(t *testing.T) {
	inst := map[string]instPkg{
		"php8.3-fpm":    {Name: "php8.3-fpm", Version: "8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa"},
		"php8.3-common": {Name: "php8.3-common", Version: "8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa"},
		"php8.3-mysql":  {Name: "php8.3-mysql", Version: "8.3.14-1"}, // a sibling: not on the fixed list
		"php8.2-cli":    {Name: "php8.2-cli", Version: "8.2.26-1~deb12u1"},
		"php83-php-fpm": {Name: "php83-php-fpm", Version: "8.3.14-1.el9.remi"},
		"php-fpm":       {Name: "php-fpm", Version: "8.4.3-1.el10"}, // the system's own: its branch comes from the version
		"php-common":    {Name: "php-common", Version: "8.4.3-1.el10"},
		"php8-fpm":      {Name: "php8-fpm", Version: "8.4.10-150700.1.1"},
		"nginx":         {Name: "nginx", Version: "1.22.1-9"},
	}
	names := func(ps []instPkg) []string {
		var out []string
		for _, p := range ps {
			out = append(out, p.Name)
		}
		return out
	}
	for _, tc := range []struct {
		branch string
		want   []string
	}{
		{"8.3", []string{"php8.3-fpm", "php83-php-fpm", "php8.3-common"}},
		{"8.2", []string{"php8.2-cli"}},
		{"8.4", []string{"php-fpm", "php8-fpm", "php-common"}},
		{"8.5", nil},
		{"8", nil},     // not a branch
		{"8.3*", nil},  // never a pattern
		{"../8", nil},  // never a path
		{"8.3 ", nil},  // exact form only
		{"08.3", nil},  // no leading zero
		{"8.300", nil}, // at most two digits
	} {
		if got := names(phpBranchPkgs(inst, tc.branch)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("phpBranchPkgs(%q) = %v, want %v", tc.branch, got, tc.want)
		}
	}
	if got := phpBranches(inst); !reflect.DeepEqual(got, []string{"8.2", "8.3", "8.4"}) {
		t.Errorf("phpBranches = %v", got)
	}
}

func TestBranchOfVersion(t *testing.T) {
	for v, want := range map[string]string{
		"8.3.14-1+deb12u1": "8.3", "1:8.2.26-1~deb12u1": "8.2", "8.3.6-0ubuntu0.24.04.3": "8.3",
		"8.3.14-1.el9.remi": "8.3", "08.03.1-1": "8.3", "8-1": "", "abc": "", "": "",
	} {
		if got := branchOfVersion(v); got != want {
			t.Errorf("branchOfVersion(%q) = %q, want %q", v, got, want)
		}
	}
}

const policyDebianSecurity = `php8.2-fpm:
  Installed: 8.2.26-1~deb12u1
  Candidate: 8.2.28-1~deb12u1
  Version table:
     8.2.28-1~deb12u1 500
        500 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages
 *** 8.2.26-1~deb12u1 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
`

const policyDebianPointRelease = `php8.2-fpm:
  Installed: 8.2.26-1~deb12u1
  Candidate: 8.2.27-1~deb12u1
  Version table:
     8.2.27-1~deb12u1 500
        500 http://deb.debian.org/debian bookworm-updates/main amd64 Packages
 *** 8.2.26-1~deb12u1 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
`

const policySury = `php8.3-fpm:
  Installed: 8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa
  Candidate: 8.3.15-1+0~20241219.49+debian12~1.gbp2bf9c1
  Version table:
     8.3.15-1+0~20241219.49+debian12~1.gbp2bf9c1 500
        500 https://packages.sury.org/php bookworm/main amd64 Packages
 *** 8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa 100
        100 /var/lib/dpkg/status
`

const policyPPA = `php8.3-fpm:
  Installed: 8.3.15-1+ubuntu24.04.1+deb.sury.org+1
  Candidate: 8.3.15-1+ubuntu24.04.1+deb.sury.org+1
  Version table:
 *** 8.3.15-1+ubuntu24.04.1+deb.sury.org+1 500
        500 https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
     8.3.6-0ubuntu0.24.04.3 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
`

const policyUbuntuSecurity = `php8.3-fpm:
  Installed: 8.3.6-0ubuntu0.24.04.2
  Candidate: 8.3.6-0ubuntu0.24.04.3
  Version table:
     8.3.6-0ubuntu0.24.04.3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 8.3.6-0ubuntu0.24.04.2 100
        100 /var/lib/dpkg/status
`

const policyBuster = `php7.3-fpm:
  Installed: 7.3.31-1~deb10u5
  Candidate: 7.3.31-1~deb10u6
  Version table:
     7.3.31-1~deb10u6 500
        500 http://security.debian.org/debian-security buster/updates/main amd64 Packages
 *** 7.3.31-1~deb10u5 100
        100 /var/lib/dpkg/status
`

func TestAptOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, out, installed string
		origin               string
		security             bool
	}{
		// Distro PHP: a newer version from the security suite waits. The version number alone says nothing.
		{"debian security", policyDebianSecurity, "8.2.26-1~deb12u1", "distro", true},
		// A newer version only from -updates is not a security fix.
		{"debian point release", policyDebianPointRelease, "8.2.26-1~deb12u1", "distro", false},
		{"ubuntu security", policyUbuntuSecurity, "8.3.6-0ubuntu0.24.04.2", "distro", true},
		{"debian 10 updates", policyBuster, "7.3.31-1~deb10u5", "distro", true},
		// Sury: the installed version is gone from the lists; its own form tells where it came from.
		{"sury", policySury, "8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa", "sury", false},
		// The ondrej/php PPA, newer than Ubuntu's own security version: never "security" for the PPA.
		{"ppa", policyPPA, "8.3.15-1+ubuntu24.04.1+deb.sury.org+1", "sury", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin, sec := aptOrigin(tc.installed, parseAptVersionTable(tc.out))
			if origin != tc.origin || sec != tc.security {
				t.Errorf("aptOrigin = %s, %v; want %s, %v", origin, sec, tc.origin, tc.security)
			}
		})
	}
}

func TestParseAptVersionTable(t *testing.T) {
	got := parseAptVersionTable(policyDebianSecurity)
	want := []aptVersion{
		{Version: "8.2.28-1~deb12u1", Sources: []aptSource{{URL: "http://deb.debian.org/debian-security", Suite: "bookworm-security/main"}}},
		{Version: "8.2.26-1~deb12u1", Installed: true, Sources: []aptSource{{URL: "http://deb.debian.org/debian", Suite: "bookworm/main"}, {URL: "/var/lib/dpkg/status"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if parseAptVersionTable("N: Unable to locate package php9.9-fpm\n") != nil {
		t.Error("no table should give nothing")
	}
}

func TestSuryURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://packages.sury.org/php":                          true,
		"http://packages.sury.org/php":                           true,
		"https://ppa.launchpadcontent.net/ondrej/php/ubuntu":     true,
		"http://ppa.launchpad.net/ondrej/php/ubuntu":             true,
		"https://ppa.launchpadcontent.net/ondrej/apache2/ubuntu": false,
		"https://packages.sury.org.evil.example/php":             false,
		"https://evil.example/packages.sury.org/php":             false,
		"/var/lib/dpkg/status":                                   false,
		"ftp://packages.sury.org/php":                            false,
	} {
		if got := suryURL(raw); got != want {
			t.Errorf("suryURL(%q) = %v", raw, got)
		}
	}
}

func TestRpmOrigin(t *testing.T) {
	for v, want := range map[string]string{
		"8.3.14-1.el9.remi": "remi", "8.3.14-1.fc41.remi": "remi", "8.0.30-1.el9_4": "distro",
		"8.2.25-1.module+el9.5.0+22621+a1b2": "distro", "8.4.10-150700.1.1": "distro", "remi-1": "distro",
	} {
		if got := rpmOrigin(v); got != want {
			t.Errorf("rpmOrigin(%q) = %q", v, got)
		}
	}
}

func TestDnfSecurityNames(t *testing.T) {
	dnf4 := "RLSA-2024:3666 Moderate/Sec.  php-8.0.30-1.el9_4.x86_64\nRLSA-2024:3666 Moderate/Sec.  php-cli-8.0.30-1.el9_4.x86_64\nRLSA-2024:1111 Important/Sec. openssl-libs-3.0.7-27.el9.x86_64\n"
	dnf5 := "Name           Type     Severity  Package                         Issued\nRLSA-2024:3666 security Moderate  php-fpm-8.0.30-1.el9_4.x86_64   2024-06-05 00:00:00\n"
	names := []string{"php-fpm", "php-cli", "php-common"}
	if got := dnfSecurityNames(dnf4, names); !reflect.DeepEqual(got, map[string]bool{"php-cli": true}) {
		t.Errorf("dnf4: %v", got)
	}
	if got := dnfSecurityNames(dnf5, names); !reflect.DeepEqual(got, map[string]bool{"php-fpm": true}) {
		t.Errorf("dnf5: %v", got)
	}
	// php-fpm-devel and php-fpmx are other packages.
	if got := dnfSecurityNames("X Moderate/Sec. php-fpm-devel-8.0.30-1.el9.x86_64 php-fpmx-1-1.x86_64\n", names); len(got) != 0 {
		t.Errorf("look-alikes matched: %v", got)
	}
}

func FuzzParseAptVersionTable(f *testing.F) {
	for _, s := range []string{policyDebianSecurity, policySury, policyPPA, policyUbuntuSecurity, "Version table:\n *** \n", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		vs := parseAptVersionTable(s)
		if len(vs) > 50 {
			t.Fatal("too many versions")
		}
		for _, v := range vs {
			if !pkgVerRe.MatchString(v.Version) || len(v.Sources) > 10 {
				t.Fatalf("bad entry %+v", v)
			}
		}
		_, _ = aptOrigin("8.3.1-1", vs)
	})
}

func runPHPOp(t *testing.T, env *AppEnv, typ, payload string) (any, error) {
	t.Helper()
	return SecurityPatchActions(env)[typ](context.Background(), phpOp(typ, payload))
}

func phpUpdate(t *testing.T, env *AppEnv, payload string) phpUpdateOutcome {
	t.Helper()
	out, err := runPHPOp(t, env, "php.security.update", payload)
	if err != nil {
		t.Fatalf("php.security.update: %v", err)
	}
	o, ok := out.(phpUpdateOutcome)
	if !ok {
		t.Fatalf("result %T", out)
	}
	b, err := json.Marshal(o)
	if err != nil || !strings.Contains(string(b), `"branch":`) || !strings.Contains(string(b), `"result":`) {
		t.Fatalf("result JSON %s %v", b, err)
	}
	return o
}

func TestPHPSecurityUpdatePayload(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	// Repeated or case-variant keys and trailing data too (encoding/json alone accepts them).
	for _, p := range []string{`{}`, `{"branch":"8.3","branch":"8.4"}`, `{"Branch":"8.4"}`, `{"BRANCH":"8.3"}`, `{"branch":"8.3"}{"branch":"8.4"}`, `{"branch":"8.3"} x`, `{"branch":"8.3","packages":["nginx"]}`, `{"branch":"8.3; rm -rf /"}`, `{"branch":"8"}`, `{"branch":"php8.3"}`, `{"branch":8.3}`, `{"branch":"../8.3"}`, `[]`, `x`} {
		if _, err := runPHPOp(t, env, "php.security.update", p); err == nil {
			t.Errorf("payload %s was accepted", p)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("a refused payload ran commands: %v", f.calls)
	}
	if _, err := runPHPOp(t, env, "php.security.status", `{"x":1}`); err == nil {
		t.Error("status took an option")
	}
}

func TestPHPSecurityUpdateApt(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "updated" || o.Branch != "8.3" {
		t.Fatalf("result %s (%s) %s", o.Result, o.Reason, o.Error)
	}
	if got := f.installed["php8.3-fpm"].Version; got != "8.3.27-1+deb12u1" {
		t.Errorf("php8.3-fpm is %s", got)
	}
	// Only this branch's PHP-FPM (a reload where the unit has one), after its own config test.
	if !f.ran("systemctl try-reload-or-restart -- php8.3-fpm.service") || f.ran("systemctl try-restart") {
		t.Errorf("PHP-FPM was not reloaded as expected: %v", f.calls)
	}
	if !f.ran("php-fpm8.3 -t") {
		t.Errorf("no PHP-FPM config test: %v", f.calls)
	}
	// The named packages come from the fixed list; siblings ride along through the engine.
	if !f.ran("systemd-run") || !f.ran("apt-get -q update") {
		t.Errorf("calls %v", f.calls)
	}
}

func TestPHPSecurityUpdateNeverOtherBranch(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.offered["php8.3-fpm"] = "8.4.1-1+deb12u1" // a source that would move 8.3 to 8.4
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "not_started" || o.Reason != "other_branch" {
		t.Fatalf("result %s (%s)", o.Result, o.Reason)
	}
	if f.ran("systemd-run") || f.ran("apt-get -s") {
		t.Errorf("something ran after the branch check: %v", f.calls)
	}
}

func TestPHPSecurityUpdateNothingNewer(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	for n, p := range f.installed {
		f.offered[n] = p.Version
	}
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "not_available" || o.Reason != "no_newer" || f.ran("systemd-run") {
		t.Fatalf("result %s (%s) calls %v", o.Result, o.Reason, f.calls)
	}
}

func TestPHPSecurityUpdateNotInstalled(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	o := phpUpdate(t, env, `{"branch":"8.2"}`)
	if o.Result != "not_started" || o.Reason != "not_installed" || f.ran("apt-get") {
		t.Fatalf("result %s (%s) calls %v", o.Result, o.Reason, f.calls)
	}
}

func TestPHPSecurityUpdateUndoOnBrokenSite(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.brokenAfter = true
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "undone" || !o.Undone {
		t.Fatalf("result %s", o.Result)
	}
	if got := f.installed["php8.3-fpm"].Version; got != "8.3.26-1+deb12u1" {
		t.Errorf("php8.3-fpm is %s after the undo", got)
	}
}

func TestPHPSecurityUpdateBrokenFPMConfig(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "php-fpm8.3" {
			f.calls = append(f.calls, name+" "+strings.Join(args, " "))
			return "ERROR: failed to load configuration file", errors.New("exit status 78")
		}
		return run(ctx, name, args...)
	}
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "not_started" || o.Reason != "config_broken" || f.ran("systemd-run") {
		t.Fatalf("result %s (%s)", o.Result, o.Reason)
	}
}

func TestPHPSecurityUpdateDnf(t *testing.T) {
	f, env := newFakePkgs(t, "dnf")
	o := phpUpdate(t, env, `{"branch":"8.3"}`)
	if o.Result != "updated" {
		t.Fatalf("result %s (%s) %s", o.Result, o.Reason, o.Error)
	}
	if !f.ran("systemctl try-reload-or-restart -- php-fpm.service") || !f.ran("php-fpm -t") {
		t.Errorf("calls %v", f.calls)
	}
}

func TestPHPSecurityStatusApt(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.installed["php8.2-fpm"] = instPkg{"php8.2-fpm", "8.2.26-1~deb12u1", "php8.2", "amd64"}
	f.installed["php8.3-fpm"] = instPkg{"php8.3-fpm", "8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa", "php8.3", "amd64"}
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "apt-cache" && args[0] == "policy" {
			switch args[len(args)-1] {
			case "php8.2-fpm":
				return policyDebianSecurity, nil
			case "php8.3-fpm":
				return policySury, nil
			}
		}
		return run(ctx, name, args...)
	}
	out, err := runPHPOp(t, env, "php.security.status", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	st := out.(phpSecStatus)
	if st.Manager != "apt" || st.Lists != "fresh" || len(st.Branches) != 2 {
		t.Fatalf("status %+v", st)
	}
	b82, b83 := st.Branches[0], st.Branches[1]
	if b82.Branch != "8.2" || b82.Origin != "distro" || b82.Security == nil || !*b82.Security || b82.Candidate != "8.2.28-1~deb12u1" || b82.CandidateOrigin != "distro" {
		t.Errorf("8.2: %+v", b82)
	}
	if b83.Branch != "8.3" || b83.Origin != "sury" || b83.Security != nil || b83.Candidate == "" || b83.CandidateOrigin != "sury" {
		t.Errorf("8.3: %+v", b83)
	}
	if !reflect.DeepEqual(b83.Packages, []string{"php8.3-fpm", "php8.3-common"}) {
		t.Errorf("8.3 packages %v", b83.Packages)
	}
	b, _ := json.Marshal(st)
	if !strings.Contains(string(b), `"security_update":null`) {
		t.Errorf("sury must report security_update null: %s", b)
	}
	if f.ran("systemd-run") || f.ran("apt-get -q -y") {
		t.Errorf("the status check changed something: %v", f.calls)
	}
}

func TestPHPSecurityStatusNoPHP(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	for n := range f.installed {
		if strings.HasPrefix(n, "php") {
			delete(f.installed, n)
		}
	}
	out, err := runPHPOp(t, env, "php.security.status", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if st := out.(phpSecStatus); len(st.Branches) != 0 || f.ran("apt-get") {
		t.Errorf("status %+v calls %v", st, f.calls)
	}
}

func TestPHPSecurityStatusDnf(t *testing.T) {
	f, env := newFakePkgs(t, "dnf")
	f.installed["php84-php-fpm"] = instPkg{"php84-php-fpm", "8.4.2-1.el9.remi", "php84-php", "x86_64"}
	f.offered["php84-php-fpm"] = "8.4.3-1.el9.remi"
	run := env.Run
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "dnf" && len(args) > 1 && args[1] == "updateinfo" {
			return "RLSA-2025:1 Important/Sec. php-common-8.3.19-1.el9_6.x86_64\n", nil
		}
		return run(ctx, name, args...)
	}
	out, err := runPHPOp(t, env, "php.security.status", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	st := out.(phpSecStatus)
	if len(st.Branches) != 2 || st.Manager != "dnf" {
		t.Fatalf("status %+v", st)
	}
	b83, b84 := st.Branches[0], st.Branches[1]
	// The system's own PHP: told by dnf's security list, not by its version.
	if b83.Branch != "8.3" || b83.Origin != "distro" || b83.Package != "php-fpm" || b83.Security == nil || !*b83.Security {
		t.Errorf("8.3: %+v", b83)
	}
	// Remi: upstream version numbers, compared by the API; no security flag from here.
	if b84.Branch != "8.4" || b84.Origin != "remi" || b84.Security != nil || b84.Candidate != "8.4.3-1.el9.remi" || b84.CandidateOrigin != "remi" {
		t.Errorf("8.4: %+v", b84)
	}
	if f.ran("systemd-run") {
		t.Errorf("the status check changed something: %v", f.calls)
	}
}

// The lab's mixed server (servernest.io#286): Debian's own 8.2 installed, Sury's build of the same
// version offered. The candidate's origin must say Sury, so the dashboard can name it.
const policyMixed = `php8.2-fpm:
  Installed: 8.2.32-1~deb12u1
  Candidate: 8.2.35-2+0~deb.sury.org.1+debian12
  Version table:
     8.2.35-2+0~deb.sury.org.1+debian12 500
        500 https://packages.sury.org/php bookworm/main amd64 Packages
     8.2.35-1~deb12u1 500
        500 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages
 *** 8.2.32-1~deb12u1 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
`

func TestAptVersionOrigin(t *testing.T) {
	table := parseAptVersionTable(policyMixed)
	for _, tc := range []struct{ name, version, want string }{
		{"sury candidate", "8.2.35-2+0~deb.sury.org.1+debian12", "sury"},
		{"debian security", "8.2.35-1~deb12u1", "distro"},
		{"installed", "8.2.32-1~deb12u1", "distro"},
		{"not listed", "8.2.99-1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := aptVersionOrigin(tc.version, table); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	if origin, sec := aptOrigin("8.2.32-1~deb12u1", table); origin != "distro" || !sec {
		t.Errorf("installed origin %q security %v", origin, sec)
	}
}

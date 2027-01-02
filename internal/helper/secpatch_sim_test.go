// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseAptSimulation(t *testing.T) {
	out := `NOTE: This is only a simulation!
Reading package lists...
Inst php8.3-common [8.3.20-1+deb12u1] (8.3.27-1+deb12u1 Debian:12/stable-security [amd64])
Inst php8.3-fpm [8.3.20-1+deb12u1] (8.3.27-1+deb12u1 Debian:12/stable-security [amd64]) []
Inst libnew1 (1.0-1 Debian:12/stable [amd64])
Remv php8.3-mysql [8.3.20-1+deb12u1]
Conf php8.3-common (8.3.27-1+deb12u1 Debian:12/stable-security [amd64])
`
	want := pkgPlan{"php8.3-common": "upgrade", "php8.3-fpm": "upgrade", "libnew1": "install", "php8.3-mysql": "remove"}
	if got := parseAptSimulation(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestParseDnfSimulation(t *testing.T) {
	dnf4 := `Last metadata expiration check: 0:01:02 ago.
Dependencies resolved.
================================================================================
 Package                         Architecture  Version            Repository  Size
================================================================================
Upgrading:
 php-fpm                         x86_64        8.3.27-1.el9_6     appstream   1.9 M
 php-a-very-long-package-name-that-wraps
                                 x86_64        8.3.27-1.el9_6     appstream   12 k
Installing dependencies:
 libzip                          x86_64        1.7.3-8.el9        appstream   59 k
Removing dependent packages:
 php-pecl-old                    x86_64        1.0-1.el9          @epel       20 k

Transaction Summary
================================================================================
Upgrade  2 Packages

Operation aborted.
`
	want := pkgPlan{"php-fpm": "upgrade", "php-a-very-long-package-name-that-wraps": "upgrade", "libzip": "install", "php-pecl-old": "remove"}
	if got := parseDnfSimulation(dnf4); !reflect.DeepEqual(got, want) {
		t.Fatalf("dnf4: got %v", got)
	}
	dnf5 := `Package          Arch   Version          Repository  Size
Upgrading:
 php-fpm         x86_64 8.3.27-1.fc41    updates     4.6 MiB
   replacing php-fpm x86_64 8.3.20-1.fc41 updates   4.6 MiB

Transaction Summary:
 Upgrading:          1 package
`
	if got := parseDnfSimulation(dnf5); !reflect.DeepEqual(got, pkgPlan{"php-fpm": "upgrade"}) {
		t.Fatalf("dnf5: got %v", got)
	}
}

func TestParseZypperSimulation(t *testing.T) {
	out := `<?xml version='1.0'?>
<stream>
<install-summary download-size="100" space-usage-diff="0" packages-to-change="3">
<to-upgrade>
<solvable type="package" name="php8-fpm" edition="8.3.27-1.1" arch="x86_64" repository="update"/>
</to-upgrade>
<to-install>
<solvable type="package" name="libnew" edition="1-1" arch="x86_64"/>
</to-install>
<to-remove>
<solvable type="package" name="php8-old" edition="1-1" arch="x86_64"/>
</to-remove>
</install-summary>
</stream>`
	want := pkgPlan{"php8-fpm": "upgrade", "libnew": "install", "php8-old": "remove"}
	got, err := parseZypperSimulation(out)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestOutsideSet(t *testing.T) {
	set := []instPkg{{Name: "php8.3-fpm"}, {Name: "php8.3-common"}}
	if bad := outsideSet(pkgPlan{"php8.3-fpm": "upgrade", "php8.3-common": "upgrade"}, set); len(bad) != 0 {
		t.Fatal(bad)
	}
	if bad := outsideSet(pkgPlan{"php8.3-fpm": "upgrade", "libc6": "upgrade"}, set); !reflect.DeepEqual(bad, []string{"libc6"}) {
		t.Fatal(bad)
	}
	if bad := outsideSet(pkgPlan{"php8.3-common": "remove"}, set); !reflect.DeepEqual(bad, []string{"php8.3-common"}) {
		t.Fatal(bad)
	}
}

func TestScrubPkgText(t *testing.T) {
	for in, bad := range map[string]string{
		"E: Failed to fetch http://10.0.0.5:3142/debian/pool/x.deb  Could not connect": "10.0.0.5",
		"E: Failed to fetch https://user:pw@repo.example.com/x 401":                    "repo.example.com",
		"Temporary failure resolving 'mirror.internal.example'":                        "mirror.internal.example",
		"Curl error (6): Could not resolve host: mirror.corp.lan":                      "mirror.corp.lan",
		"connect to [2001:db8::1]:443 failed":                                          "2001:db8",
		"Cannot download repomd.xml from mirror pkgs.corp.example.net":                 "pkgs.corp.example.net",
	} {
		if got := scrubPkgText(in); strings.Contains(got, bad) {
			t.Errorf("%q kept %q: %q", in, bad, got)
		}
	}
	// Package names and versions stay readable.
	for _, keep := range []string{"php8.3-fpm 1:8.3.27-1+deb12u1", "nginx.service failed", "dpkg: error processing package php8.3-fpm (--configure)"} {
		if got := scrubPkgText(keep); got != keep {
			t.Errorf("%q changed to %q", keep, got)
		}
	}
}

func TestPatchRefusesWhenOtherPackagesWouldChange(t *testing.T) {
	for _, extra := range []string{"Inst libc6 [2.36-9] (2.36-9+deb12u9 Debian:12/stable [amd64])\n", "Remv php8.3-mysql [8.3.26-1+deb12u1]\n"} {
		f, env := newFakePkgs(t, "apt")
		f.simExtra = extra
		o := runPatch(t, env, phpFix)
		if o.Result != "not_started" || o.Reason != "other_packages" || f.ran("systemd-run") || f.ran("apt-get -q -y --download-only") {
			t.Fatalf("%q: %+v %v", extra, o, f.calls)
		}
	}
	f, env := newFakePkgs(t, "dnf")
	f.simExtra = "Installing dependencies:\n libzip  x86_64  1.7.3-8.el9  appstream  59 k\n"
	if o := runPatch(t, env, `{"software":"php","packages":[{"name":"php-fpm","fixed":"8.3.19-1.el9_6","compare":"package"}]}`); o.Result != "not_started" || o.Reason != "other_packages" || f.ran("systemd-run") {
		t.Fatalf("dnf: %+v", o)
	}
}

func TestPatchUndoesWhenOtherPackagesChangedAnyway(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	f.alsoChanges = "libsurprise1"
	o := runPatch(t, env, phpFix)
	// The undo puts the restore set back, but the extra package stays: honest "undo failed".
	if o.Result != "undo_failed" || !strings.Contains(o.Error, "libsurprise1") || !strings.Contains(o.UndoError, "libsurprise1") {
		t.Fatalf("%+v", o)
	}
	if !f.ran("systemd-run --wait --collect --quiet --property=RuntimeMaxSec=180 --property=KillMode=mixed --property=TimeoutStopSec=120 --property=StandardInput=null --property=StandardOutput=truncate:LOG --property=StandardError=inherit -E DEBIAN_FRONTEND=noninteractive -E NEEDRESTART_SUSPEND=1 -E LC_ALL=C -- dpkg --force-confold --force-confdef --configure -a") {
		t.Fatalf("no dpkg --configure -a before the undo: %v", f.calls)
	}
}

func TestPatchNeedsTimeForUpgradeAndUndo(t *testing.T) {
	f, env := newFakePkgs(t, "apt")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	o := env.patch(ctx, "apt", mustPatchPayload(t, phpFix), patchOpts{})
	if o.Result != "not_started" || o.Reason != "no_time" || f.ran("systemd-run") {
		t.Fatalf("%+v", o)
	}
}

func mustPatchPayload(t *testing.T, raw string) patchPayload {
	t.Helper()
	p, err := parsePatchPayload([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

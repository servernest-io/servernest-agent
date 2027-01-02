// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"strings"
	"testing"
)

const (
	testSelf  = "/usr/bin/servernest-agent"
	testState = "/var/lib/servernest-helper"
)

func TestZypperAutoUnitIsSecurityOnly(t *testing.T) {
	c := zypperAutoUnit(auSettings{Enabled: true}, testSelf, testState)
	want := "ExecStart=" + testSelf + " " + ZypperPatchArg + " -state-dir " + testState + " -kind security\n"
	if !strings.Contains(c, want) || !strings.Contains(c, "SuccessExitStatus=102 103") || !strings.Contains(c, "ExecStart="+zypperBin+" --non-interactive refresh\n") {
		t.Fatal(c)
	}
	if strings.Contains(c, "reboot") {
		t.Fatalf("no restart was asked for: %s", c)
	}
	if !strings.Contains(zypperAutoUnit(auSettings{Enabled: true, Reboot: true}, testSelf, testState), "systemctl reboot") {
		t.Fatal("restart missing")
	}
	if d := zypperAutoTimerUnit(auSettings{Reboot: true, RebootHour: 3}); !strings.Contains(d, "*-*-* 03:00:00") {
		t.Fatal(d)
	}
	if d := zypperAutoTimerUnit(auSettings{RebootHour: 3}); !strings.Contains(d, "*-*-* 06:00:00") {
		t.Fatal(d)
	}
}

func TestZypperAutoParse(t *testing.T) {
	if r, n := zypperAutoParse("The following 2 patches...\n3 packages to upgrade, 1 new package to install.\n"); r != "installed" || n != 3 {
		t.Fatalf("%s %d", r, n)
	}
	if r, n := zypperAutoParse("1 package to upgrade.\n"); r != "installed" || n != 1 {
		t.Fatalf("%s %d", r, n)
	}
	if r, n := zypperAutoParse("Nothing to do.\n"); r != "none" || n != 0 {
		t.Fatalf("%s %d", r, n)
	}
}

// A patch that needs a restart counts as interactive, and zypper skips those in
// --non-interactive mode unless told otherwise. Seen on Leap 16 with a systemd patch.
func TestZypperAutoUnitInstallsRestartPatches(t *testing.T) {
	want := "--non-interactive patch --category security --with-interactive"
	if c := strings.Join(zypperArgs(false), " "); c != want {
		t.Fatal(c)
	}
	if c := strings.Join(zypperArgs(true), " "); c != "--non-interactive patch --with-interactive" {
		t.Fatal(c)
	}
}

// Lines copied from a real zypper run on openSUSE Leap 16.
func TestZypperAutoParseRealRun(t *testing.T) {
	log := "The following 2 packages are going to be upgraded:\n  libopenssl3 openssl-3\n" +
		"The following 7 NEW patches are going to be installed:\n  openSUSE-Leap-16.0-1017\n2 packages to upgrade.\n"
	if r, n := zypperAutoParse(log); r != "installed" || n != 2 {
		t.Fatalf("%s %d", r, n)
	}
	skipped := "Warning: Patch 'openSUSE-Leap-16.0-1602-1' is interactive, skipping.\nResolving package dependencies...\nNothing to do.\n"
	if r, n := zypperAutoParse(skipped); r != "none" || n != 0 {
		t.Fatalf("%s %d", r, n)
	}
}

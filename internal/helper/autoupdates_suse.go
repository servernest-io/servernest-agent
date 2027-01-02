// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Automatic security updates on openSUSE. It has no update service like
// dnf-automatic, so ServerNest adds its own timer that runs zypper.
const (
	zypperBin       = "/usr/bin/zypper"
	zypperAutoSvc   = "servernest-security-patches.service"
	zypperAutoTimer = "servernest-security-patches.timer"
	zypperSvcPath   = "/etc/systemd/system/" + zypperAutoSvc
	zypperTimerPath = "/etc/systemd/system/" + zypperAutoTimer
	// In the unit: the timer installs security patches only.
	zypperKindSecurity = " -kind " + auScopeSecurity + "\n"
	// Without this, zypper skips patches that need a restart (systemd, the kernel).
	zypperWithInteractive = " --with-interactive"
)

// zypperArgs is the plain patch command, used by the run when nothing is held (zypper-patch,
// autoupdates_suse_holds.go). Exit 102 means "installed, restart needed" and 103 means "zypper
// updated itself"; both are successful runs.
func zypperArgs(all bool) []string {
	args := []string{"--non-interactive", "patch"}
	if !all {
		args = append(args, "--category", "security")
	}
	return append(args, strings.TrimSpace(zypperWithInteractive))
}

// zypperAutoUnit builds the service. The patch step is the agent's own zypper-patch run, so a held
// package skips only the patches that touch it instead of stopping the whole run (servernest.io#484).
// self and stateDir are checked by the caller (zypperUnitPathRe).
func zypperAutoUnit(s auSettings, self, stateDir string) string {
	kind := auScopeSecurity
	if s.all() {
		kind = auScopeAll
	}
	c := "# Written by ServerNest. Changes here are replaced.\n[Unit]\nDescription=Install security updates (ServerNest)\nAfter=network-online.target\nWants=network-online.target\n\n" +
		"[Service]\nType=oneshot\nSuccessExitStatus=102 103\nTimeoutStartSec=3h\n" +
		"ExecStart=" + zypperBin + " --non-interactive refresh\n" +
		"ExecStart=" + self + " " + ZypperPatchArg + " -state-dir " + stateDir + " -kind " + kind + "\n"
	if s.Reboot {
		c += "ExecStartPost=/bin/sh -c '" + zypperBin + " needs-rebooting >/dev/null 2>&1; [ $? -eq 102 ] && systemctl reboot || true'\n"
	}
	return c
}

// zypperAutoTimerUnit sets the run hour. A restart can follow, so the run starts at the chosen restart hour.
func zypperAutoTimerUnit(s auSettings) string {
	hour := dnfAutoHour
	if s.Reboot {
		hour = s.RebootHour
	}
	return fmt.Sprintf("# Written by ServerNest. Changes here are replaced.\n[Unit]\nDescription=Install security updates daily (ServerNest)\n\n[Timer]\nOnCalendar=*-*-* %02d:00:00\nRandomizedDelaySec=15m\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n", hour)
}

// zypperUnitPathRe is a path that may go into the unit file: absolute, no spaces, quotes or "%".
var zypperUnitPathRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)

var zypperSummary = regexp.MustCompile(`^\s*(\d+) (?:new )?packages? to (?:upgrade|install)\b`)

// zypperAutoParse reads a finished run. Only fixed words and a count leave this function.
func zypperAutoParse(log string) (result string, packages int) {
	for _, l := range strings.Split(log, "\n") {
		if m := zypperSummary.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(m[1])
			packages += n
		}
	}
	if packages > 0 {
		return "installed", packages
	}
	return "none", 0
}

func (e *AppEnv) zypperAutoStatus(ctx context.Context) map[string]any {
	res := e.timerAutoStatus(ctx, zypperBin, zypperAutoTimer, zypperAutoSvc, func() bool {
		b, err := os.ReadFile(e.path(zypperSvcPath))
		return err == nil && strings.Contains(string(b), " "+ZypperPatchArg+" ") && strings.Contains(string(b), zypperKindSecurity)
	}, zypperAutoParse)
	res["held_skipped"] = e.zypperSkipped()
	return res
}

func (e *AppEnv) zypperAutoApply(ctx context.Context, s auSettings) error {
	self, stateDir := e.self(), e.StateDir
	if !zypperUnitPathRe.MatchString(self) || !zypperUnitPathRe.MatchString(stateDir) {
		return errors.New("the update service could not be written: unexpected program or state folder path")
	}
	return e.applyTimerFiles(ctx, map[string]string{zypperSvcPath: zypperAutoUnit(s, self, stateDir), zypperTimerPath: zypperAutoTimerUnit(s)}, zypperAutoTimer, s.Enabled)
}

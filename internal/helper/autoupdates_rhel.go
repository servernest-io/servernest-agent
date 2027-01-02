// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Automatic security updates on Rocky and similar systems, using dnf-automatic.
//
// ServerNest keeps its own config file and points the package's service at it
// with a systemd drop-in, so it never edits files owned by the package.
const (
	dnfAutoBin      = "/usr/bin/dnf-automatic"
	dnfAutoConf     = "/etc/dnf/servernest-automatic.conf"
	dnfAutoService  = "dnf-automatic.service"
	dnfAutoTimer    = "dnf-automatic.timer"
	dnfAutoSvcDrop  = "/etc/systemd/system/dnf-automatic.service.d/90-servernest.conf"
	dnfAutoTimeDrop = "/etc/systemd/system/dnf-automatic.timer.d/90-servernest.conf"
	dnfAutoHour     = 6 // when no restart hour is set
)

// dnf 5 (Fedora) has no config path argument: "dnf5 automatic" refuses one and reads only the package's
// defaults and then /etc/dnf/automatic.conf, with no drop-in folder (man dnf5-automatic). So on dnf 5
// ServerNest writes that file, keeps a copy of one written by someone else, and drives the package's
// own dnf5-automatic units. servernest.io#488
const (
	dnfCmd            = "/usr/bin/dnf"
	dnf5Bin           = "/usr/bin/dnf5"
	dnf5AutoConf      = "/etc/dnf/automatic.conf"
	dnf5AutoConfSaved = "/etc/dnf/automatic.conf.before-servernest"
	dnf5AutoUnit      = "/usr/lib/systemd/system/dnf5-automatic.service"
	dnf5AutoPkg       = "dnf5-plugin-automatic"
	dnf5AutoService   = "dnf5-automatic.service"
	dnf5AutoTimer     = "dnf5-automatic.timer"
	dnf5AutoSvcDrop   = "/etc/systemd/system/dnf5-automatic.service.d/90-servernest.conf"
	dnf5AutoTimeDrop  = "/etc/systemd/system/dnf5-automatic.timer.d/90-servernest.conf"
	dnfAutoHeader     = "# Written by ServerNest. Changes here are replaced.\n"
)

// dnfAutoFiles is where one dnf generation keeps automatic updates.
type dnfAutoFiles struct {
	dnf5      bool
	installed string // exists once the package is installed
	pkg       string
	conf      string
	service   string
	timer     string
	svcDrop   string
	timeDrop  string
}

var (
	dnf4Auto = dnfAutoFiles{installed: dnfAutoBin, pkg: "dnf-automatic", conf: dnfAutoConf, service: dnfAutoService,
		timer: dnfAutoTimer, svcDrop: dnfAutoSvcDrop, timeDrop: dnfAutoTimeDrop}
	dnf5Auto = dnfAutoFiles{dnf5: true, installed: dnf5AutoUnit, pkg: dnf5AutoPkg, conf: dnf5AutoConf, service: dnf5AutoService,
		timer: dnf5AutoTimer, svcDrop: dnf5AutoSvcDrop, timeDrop: dnf5AutoTimeDrop}
)

// usesDnf5 says whether the system's dnf command is dnf 5: /usr/bin/dnf leads to a regular file named
// dnf5 (Fedora: dnf -> dnf5), or there is no dnf command but a dnf5 one. dnf 4 is dnf -> dnf-3, also
// when someone installed dnf5 next to it, so Rocky, Alma and RHEL keep the dnf 4 path. The distro name
// is not used.
func (e *AppEnv) usesDnf5() bool {
	p, err := filepath.EvalSymlinks(e.path(dnfCmd))
	if errors.Is(err, os.ErrNotExist) {
		p, err = e.path(dnf5Bin), nil
	}
	if err != nil || filepath.Base(p) != "dnf5" {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

func (e *AppEnv) dnfAuto() dnfAutoFiles {
	if e.usesDnf5() {
		return dnf5Auto
	}
	return dnf4Auto
}

// dnfAutoExclude lists the packages "all updates" never touches on dnf systems: MariaDB's and Oracle's
// MySQL packages (they have their own setting), and Docker's own packages from download.docker.com
// (docker-ce, docker-ce-cli, docker-ce-rootless-extras, the buildx/compose/model plugins and
// containerd.io). Upgrading Docker restarts the engine, and containers without a restart policy stay
// stopped (servernest.io#562, app#449). Debian and Ubuntu already skip Docker's source.
const dnfAutoExclude = "MariaDB-*,galera-*,mysql-community-*,docker-ce*,docker-*-plugin,containerd.io"

// dnfAutoConfig builds the config file from validated settings.
func dnfAutoConfig(s auSettings) string {
	reboot := "never"
	if s.Reboot {
		reboot = "when-needed"
	}
	kind, exclude := "security", ""
	if s.all() {
		kind, exclude = "default", "excludepkgs = "+dnfAutoExclude+"\n"
	}
	return dnfAutoHeader + "[commands]\nupgrade_type = " + kind + "\nrandom_sleep = 0\n" +
		"download_updates = yes\napply_updates = yes\nreboot = " + reboot + "\n\n[emitters]\nemit_via = stdio\n\n[base]\ndebuglevel = 1\n" + exclude
}

// dnfAutoTimerDrop sets the run hour. A restart can follow the updates, so the
// run starts at the chosen restart hour.
func dnfAutoTimerDrop(s auSettings) string {
	hour := dnfAutoHour
	if s.Reboot {
		hour = s.RebootHour
	}
	return "[Timer]\nOnCalendar=\nOnCalendar=" + auCalendar(s, hour) + "\nRandomizedDelaySec=15m\nPersistent=true\n"
}

// Remi publishes no security notices, so its PHP is updated in a second step, only from that source.
// The "-" keeps a server without Remi from failing the run.
const dnfRemiUpgrade = "ExecStartPost=-/usr/bin/dnf -y -q --disablerepo=* --enablerepo=servernest-remi-safe upgrade\n"

func dnfAutoServiceDrop() string {
	return "[Service]\nExecStart=\nExecStart=" + dnfAutoBin + " " + dnfAutoConf + " --timer\n" + dnfRemiUpgrade
}

// dnf5AutoServiceDrop runs dnf 5's automatic without a path: it reads /etc/dnf/automatic.conf itself.
func dnf5AutoServiceDrop() string {
	return "[Service]\nExecStart=\nExecStart=" + dnf5Bin + " automatic --timer\n" + dnfRemiUpgrade
}

// dnf 4 prints "Upgrade  3 Packages", dnf 5 " Upgrading:  3 packages". "Replacing:" lines are the old
// versions of the same packages and are not counted.
var dnfAutoSummary = regexp.MustCompile(`^\s*(?:Upgrade|Install|Upgrading:|Installing:)\s+(\d{1,6}) [Pp]ackages?\b`)

// dnfAutoParse reads the outcome of a finished run. Only fixed words and a count leave this function.
func dnfAutoParse(log string) (result string, packages int) {
	for _, l := range strings.Split(log, "\n") {
		if m := dnfAutoSummary.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(m[1])
			packages += n
		}
	}
	if packages > 0 {
		return "installed", packages
	}
	return "none", 0
}

func dnfAutoShow(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = v
		}
	}
	return m
}

// dnfAutoRestartNeeded is true when a newer kernel than the running one is installed.
func (e *AppEnv) dnfAutoRestartNeeded() bool {
	b, err := os.ReadFile(e.path("/proc/sys/kernel/osrelease"))
	newest := ops.NewestBootKernel()
	return err == nil && newest != "" && newest != strings.TrimSpace(string(b))
}

func (e *AppEnv) dnfAutoStatus(ctx context.Context) map[string]any {
	f := e.dnfAuto()
	return e.timerAutoStatus(ctx, f.installed, f.timer, f.service, func() bool {
		conf, confErr := os.ReadFile(e.path(f.conf))
		drop, dropErr := os.ReadFile(e.path(f.svcDrop))
		if confErr != nil || dropErr != nil || !strings.Contains(string(conf), "\nupgrade_type = security\n") {
			return false
		}
		if f.dnf5 { // our file, not one someone else wrote, and the run reads it
			return strings.HasPrefix(string(conf), dnfAutoHeader) && strings.Contains(string(drop), "\nExecStart="+dnf5Bin+" automatic --timer\n")
		}
		return strings.Contains(string(drop), dnfAutoConf)
	}, dnfAutoParse)
}

// timerAutoStatus reports on updates that run from a systemd timer.
func (e *AppEnv) timerAutoStatus(ctx context.Context, bin, timer, service string, securityOnly func() bool, parse func(string) (string, int)) map[string]any {
	saved := e.auSaved()
	_, binErr := os.Stat(e.path(bin))
	res := map[string]any{"installed": binErr == nil, "enabled": saved.Enabled, "settings": saved, "active": false,
		"security_only": false, "reboot_required": e.dnfAutoRestartNeeded(), "last_run": "", "last_result": "", "last_packages": 0}
	if binErr != nil {
		return res
	}
	if _, err := e.Run(ctx, "systemctl", "is-active", "--quiet", timer); err == nil {
		res["active"] = true
	}
	res["security_only"] = securityOnly()

	out, err := e.Run(ctx, "systemctl", "show", service, "--property=Result,ActiveState,ExecMainStartTimestamp", "--timestamp=unix")
	if err != nil {
		return res
	}
	show := dnfAutoShow(out)
	ts, _ := strconv.ParseInt(strings.TrimPrefix(show["ExecMainStartTimestamp"], "@"), 10, 64)
	if ts == 0 {
		return res
	}
	res["last_run"] = time.Unix(ts, 0).UTC().Format(time.RFC3339)
	if show["ActiveState"] == "activating" {
		return res // still running, no outcome yet
	}
	if log, err := e.runLarge(ctx, "journalctl", "-u", service, "--since", "@"+strconv.FormatInt(ts, 10), "-o", "cat", "--no-pager", "-n", "2000"); err == nil {
		res["last_result"], res["last_packages"] = parse(log)
	}
	if show["Result"] != "success" {
		res["last_result"] = "error"
	}
	return res
}

// dnfAutoApply writes dnf-automatic's files.
func (e *AppEnv) dnfAutoApply(ctx context.Context, s auSettings) error {
	if e.usesDnf5() {
		return e.dnf5AutoApply(ctx, s)
	}
	files := map[string]string{dnfAutoConf: dnfAutoConfig(s), dnfAutoSvcDrop: dnfAutoServiceDrop(), dnfAutoTimeDrop: dnfAutoTimerDrop(s)}
	return e.applyTimerFiles(ctx, files, dnfAutoTimer, s.Enabled)
}

// dnf5AutoApply writes /etc/dnf/automatic.conf and the dnf5-automatic drop-ins. A file someone else
// wrote there is kept once as automatic.conf.before-servernest (0600, it may hold mail settings).
// Files from older agents, which pointed dnf-automatic at a path dnf 5 refuses, are removed and their
// timer is turned off, so the package's dnf-automatic.timer doesn't run a second time a day.
func (e *AppEnv) dnf5AutoApply(ctx context.Context, s auSettings) error {
	if err := e.dnf5KeepForeignConf(); err != nil {
		return err
	}
	// First: on Fedora dnf-automatic.timer is an alias of dnf5-automatic.timer, so turning the old one
	// off after the new one was turned on would turn automatic updates off again (lab, Fedora 43).
	if err := e.dnf5DropOldFiles(ctx); err != nil {
		return err
	}
	files := map[string]string{dnf5AutoConf: dnfAutoConfig(s), dnf5AutoSvcDrop: dnf5AutoServiceDrop(), dnf5AutoTimeDrop: dnfAutoTimerDrop(s)}
	return e.applyTimerFiles(ctx, files, dnf5AutoTimer, s.Enabled)
}

// dnf5KeepForeignConf copies an automatic.conf that ServerNest didn't write, once, before it is replaced.
func (e *AppEnv) dnf5KeepForeignConf() error {
	conf := e.path(dnf5AutoConf)
	fi, err := os.Lstat(conf)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("/etc/dnf/automatic.conf is not a plain file, so the update settings were not changed")
	}
	b, err := os.ReadFile(conf) // #nosec G304 -- fixed path under the system root
	if err != nil {
		return err
	}
	if strings.HasPrefix(string(b), dnfAutoHeader) {
		return nil
	}
	if _, err := os.Lstat(e.path(dnf5AutoConfSaved)); err == nil {
		return nil // the first copy is the one worth keeping
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeAtomic(e.path(dnf5AutoConfSaved), string(b), 0o600)
}

// dnf5DropOldFiles removes what agents before servernest.io#488 wrote on dnf 5 systems.
func (e *AppEnv) dnf5DropOldFiles(ctx context.Context) error {
	if _, err := os.Lstat(e.path(dnfAutoSvcDrop)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, p := range []string{dnfAutoSvcDrop, dnfAutoTimeDrop, dnfAutoConf} {
		if err := os.Remove(e.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("could not remove the old update settings: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "disable", "--now", dnfAutoTimer); err != nil {
		return fmt.Errorf("could not turn off the old update timer: %s", lastLine(out, err))
	}
	return nil
}

// applyTimerFiles writes systemd files and turns the timer on or off. On failure the old files come back.
func (e *AppEnv) applyTimerFiles(ctx context.Context, files map[string]string, timer string, enabled bool) error {
	type saved struct {
		data   []byte
		exists bool
	}
	old := map[string]saved{}
	for p := range files {
		b, err := os.ReadFile(e.path(p))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		old[p] = saved{b, err == nil}
	}
	putBack := func() {
		for p, o := range old {
			if o.exists {
				_ = writeAtomic(e.path(p), string(o.data), 0o644)
			} else {
				_ = os.Remove(e.path(p))
			}
		}
		_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	}
	for p, c := range files {
		if err := os.MkdirAll(e.path(parentDir(p)), 0o755); err != nil {
			putBack()
			return err
		}
		if err := writeAtomic(e.path(p), c, 0o644); err != nil {
			putBack()
			return err
		}
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		putBack()
		return fmt.Errorf("could not load the update settings, nothing was changed: %s", lastLine(out, err))
	}
	verb := []string{"disable", "--now", timer}
	if enabled {
		verb = []string{"enable", "--now", timer}
	}
	if out, err := e.Run(ctx, "systemctl", verb...); err != nil {
		putBack()
		return fmt.Errorf("could not change the daily update timer: %s", lastLine(out, err))
	}
	return nil
}

func parentDir(p string) string { return p[:strings.LastIndexByte(p, '/')] }

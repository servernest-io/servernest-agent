// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Automatic security updates, using Debian's and Ubuntu's own unattended-upgrades.
//
// ServerNest writes one apt file, sorted after the package's 20auto-upgrades
// and 50unattended-upgrades, so its values win. It never edits those files.
// "Off" keeps the file and says off, so a default from the package can't turn
// updates back on. Updates run from apt's own daily timers, at the lowest
// priority apt already uses; the helper only sets the rules. apt runs under the
// helper's systemd limits the same way aptInstall already does.

const (
	auConf       = "/etc/apt/apt.conf.d/90servernest-unattended-upgrades"
	auBin        = "/usr/bin/unattended-upgrade"
	auStamp      = "/var/lib/apt/periodic/unattended-upgrades-stamp"
	auLog        = "/var/log/unattended-upgrades/unattended-upgrades.log"
	auRebootF    = "/run/reboot-required"
	auMaxLogTail = 64 << 10
)

// Security origins only. Each pattern matches one distribution and is ignored on the other.
// PHP from the sources ServerNest adds is always included: they publish no separate
// security list, so otherwise PHP fixes would never arrive. Updates stay within each PHP version.
//
// Ubuntu Pro's security sources (ESM) are always included too: without them, turning updates on in
// ServerNest stopped the Pro security updates Ubuntu had set up (servernest.io#568). On a server without
// Ubuntu Pro they match nothing.
var auOrigins = []string{
	"origin=Debian,codename=${distro_codename}-security,label=Debian-Security",
	"origin=Ubuntu,archive=${distro_codename}-security",
	auOriginESMApps, auOriginESMInfra,
	auOriginSury, auOriginOndrej,
}

const (
	auOriginSury     = "origin=deb.sury.org"
	auOriginOndrej   = "origin=LP-PPA-ondrej-php"
	auOriginESMApps  = "origin=UbuntuESMApps,archive=${distro_codename}-apps-security"
	auOriginESMInfra = "origin=UbuntuESM,archive=${distro_codename}-infra-security"
)

// The system's own sources only. Other sources, such as MariaDB's or Oracle's, have their own setting.
var auOriginsAll = []string{
	"origin=Debian,codename=${distro_codename}",
	"origin=Debian,codename=${distro_codename}-updates",
	"origin=Debian,codename=${distro_codename}-security,label=Debian-Security",
	"origin=Ubuntu,archive=${distro_codename}",
	"origin=Ubuntu,archive=${distro_codename}-updates",
	"origin=Ubuntu,archive=${distro_codename}-security",
	auOriginESMApps, auOriginESMInfra,
	"origin=UbuntuESMApps,archive=${distro_codename}-apps-updates",
	"origin=UbuntuESM,archive=${distro_codename}-infra-updates",
	auOriginSury, auOriginOndrej,
}

const (
	auScopeSecurity = "security"
	auScopeAll      = "all"
	auTimerDrop     = "/etc/systemd/system/apt-daily-upgrade.timer.d/90-servernest.conf"
	auRestoreMax    = 45 * time.Second // putting the saved rules back after a one-off run
)

// auAptTimers are apt's own timers that run updates on Debian and Ubuntu.
var auAptTimers = []string{"apt-daily.timer", "apt-daily-upgrade.timer"}

var auDays = []string{"", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

type auSettings struct {
	Enabled    bool   `json:"enabled"`
	Reboot     bool   `json:"reboot"`
	RebootHour int    `json:"reboot_hour"`
	Scope      string `json:"scope,omitempty"` // empty means security
	Day        int    `json:"day,omitempty"`   // 0 every day, 1 Monday to 7 Sunday
	Hour       *int   `json:"hour,omitempty"`  // when updates run; nil keeps the default
}

func (s auSettings) all() bool { return s.Scope == auScopeAll }

// origins lists the sources the chosen kind of update installs from. When Forge or Ploi also manage
// the server (panel is not empty), PHP's sources are left out: those panels never update PHP on a
// schedule, because a PHP update restarts PHP. PHP security fixes still come through ServerNest's
// urgent fixes, which check every site on the server and undo a fix that breaks one
// (servernest.io#567, #568).
func (s auSettings) origins(panel string) []string {
	list := auOrigins
	if s.all() {
		list = auOriginsAll
	}
	if panel == "" {
		return list
	}
	return slices.DeleteFunc(slices.Clone(list), func(o string) bool { return o == auOriginSury || o == auOriginOndrej })
}

// auCalendar builds a systemd time, for example "Mon *-*-* 03:00:00".
func auCalendar(s auSettings, defaultHour int) string {
	hour := defaultHour
	if s.Hour != nil {
		hour = *s.Hour
	}
	c := fmt.Sprintf("*-*-* %02d:00:00", hour)
	if s.Day != 0 {
		c = auDays[s.Day] + " " + c
	}
	return c
}

func auValidate(s auSettings) (auSettings, error) {
	if s.RebootHour < 0 || s.RebootHour > 23 {
		return s, errors.New("the restart hour must be between 0 and 23")
	}
	if s.Hour != nil && (*s.Hour < 0 || *s.Hour > 23) {
		return s, errors.New("the hour must be between 0 and 23")
	}
	if s.Day < 0 || s.Day > 7 {
		return s, errors.New("unknown day")
	}
	switch s.Scope {
	case "":
		s.Scope = auScopeSecurity
	case auScopeSecurity, auScopeAll:
	default:
		return s, errors.New("unknown kind of update")
	}
	return s, nil
}

// auRules is what ServerNest's apt file says on this server, beyond the chosen settings.
type auRules struct {
	panel    string // "forge", "ploi" or "": another panel manages the server (panels.go)
	periodic string // days between runs, "1" unless another panel had set a longer one
}

// auConfig builds the apt file from validated settings.
func auConfig(s auSettings, r auRules) string {
	if r.periodic == "" {
		r.periodic = "1"
	}
	var b strings.Builder
	b.WriteString("// Managed by ServerNest. Changes here are overwritten.\n")
	if s.Enabled {
		fmt.Fprintf(&b, "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"%s\";\n", r.periodic)
	} else {
		b.WriteString("APT::Periodic::Unattended-Upgrade \"0\";\n")
	}
	// Only what was chosen: drop whatever the package's own list allows, then add ours. Also used by "install now".
	b.WriteString("#clear Unattended-Upgrade::Allowed-Origins;\n#clear Unattended-Upgrade::Origins-Pattern;\n")
	b.WriteString("Unattended-Upgrade::Origins-Pattern {\n")
	for _, o := range s.origins(r.panel) {
		b.WriteString("\t\"" + o + "\";\n")
	}
	b.WriteString("};\n")
	if s.Reboot {
		b.WriteString("Unattended-Upgrade::Automatic-Reboot \"true\";\n")
		b.WriteString("Unattended-Upgrade::Automatic-Reboot-WithUsers \"true\";\n")
		fmt.Fprintf(&b, "Unattended-Upgrade::Automatic-Reboot-Time \"%02d:00\";\n", s.RebootHour)
	} else {
		b.WriteString("Unattended-Upgrade::Automatic-Reboot \"false\";\n")
	}
	return b.String()
}

// auEffective is what apt itself says after reading every file.
type auEffective struct {
	Periodic string
	Reboot   string
	Patterns []string
	Allowed  []string
}

func auParseDump(out string) auEffective {
	var r auEffective
	for _, l := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		val = strings.TrimSuffix(strings.TrimSpace(val), ";")
		val = strings.TrimSuffix(strings.TrimPrefix(val, "\""), "\"")
		switch key {
		case "APT::Periodic::Unattended-Upgrade":
			r.Periodic = val
		case "Unattended-Upgrade::Automatic-Reboot":
			r.Reboot = val
		case "Unattended-Upgrade::Origins-Pattern::":
			if !slices.Contains(r.Patterns, val) {
				r.Patterns = append(r.Patterns, val)
			}
		case "Unattended-Upgrade::Allowed-Origins::":
			r.Allowed = append(r.Allowed, val)
		}
	}
	return r
}

func (a auEffective) securityOnly(panel string) bool {
	return len(a.Allowed) == 0 && slices.Equal(a.Patterns, auSettings{}.origins(panel))
}

func (a auEffective) matches(s auSettings, panel string) bool {
	return len(a.Allowed) == 0 && slices.Equal(a.Patterns, s.origins(panel))
}

// auOn says whether apt's periodic value runs unattended-upgrades at all ("0" or nothing means never).
func auOn(periodic string) bool { return periodic != "" && periodic != "0" }

// auPeriodicRe is a number of days apt accepts for APT::Periodic::Unattended-Upgrade.
var auPeriodicRe = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)

// auBefore is how automatic updates were set up before ServerNest first changed them. It is written
// once and never overwritten, so removing ServerNest can put the server back the way it was
// (servernest.io#570), and a panel's own schedule can be kept (#568).
type auBefore struct {
	Periodic string          `json:"periodic"`         // APT::Periodic::Unattended-Upgrade, "" when not set
	Timers   map[string]bool `json:"timers,omitempty"` // timer unit: was it enabled
}

func (e *AppEnv) auBeforeFile() string { return filepath.Join(e.StateDir, "autoupdates-before.json") }

func (e *AppEnv) auBeforeRead() (auBefore, bool) {
	var b auBefore
	data, err := os.ReadFile(e.auBeforeFile())
	if err != nil || json.Unmarshal(data, &b) != nil {
		return auBefore{}, false
	}
	if b.Periodic != "" && b.Periodic != "0" && !auPeriodicRe.MatchString(b.Periodic) {
		b.Periodic = ""
	}
	return b, true
}

// auRememberBefore writes auBefore the first time ServerNest changes automatic updates. On Debian and
// Ubuntu it only counts while ServerNest's apt file isn't there yet: otherwise apt's values are ours.
func (e *AppEnv) auRememberBefore(ctx context.Context, timers []string) error {
	if _, ok := e.auBeforeRead(); ok {
		return nil
	}
	var b auBefore
	if !rhelLayout {
		if _, err := os.Stat(e.path(auConf)); err == nil {
			return nil // written by an older agent: what was there before is no longer known
		}
		if out, err := e.runLarge(ctx, "apt-config", "dump"); err == nil {
			if p := auParseDump(out).Periodic; p == "0" || auPeriodicRe.MatchString(p) {
				b.Periodic = p
			}
		}
	}
	for _, t := range timers {
		out, _ := e.Run(ctx, "systemctl", "is-enabled", t)
		if b.Timers == nil {
			b.Timers = map[string]bool{}
		}
		b.Timers[t] = strings.TrimSpace(out) == "enabled"
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return writeAtomic(e.auBeforeFile(), string(data), 0o600)
}

// auRulesNow works out the rules for this server: another panel, and the schedule it had set.
func (e *AppEnv) auRulesNow() auRules {
	r := auRules{panel: e.otherPanel(), periodic: "1"}
	if r.panel != "" {
		if b, ok := e.auBeforeRead(); ok && auPeriodicRe.MatchString(b.Periodic) {
			r.periodic = b.Periodic
		}
	}
	return r
}

func (e *AppEnv) auStateFile() string { return filepath.Join(e.StateDir, "autoupdates.json") }

func (e *AppEnv) auSaved() auSettings {
	s := auSettings{RebootHour: 4}
	if b, err := os.ReadFile(e.auStateFile()); err == nil {
		var v auSettings
		if json.Unmarshal(b, &v) == nil {
			if ok, err := auValidate(v); err == nil {
				s = ok
			}
		}
	}
	return s
}

func (e *AppEnv) auInstalled() bool {
	bin := auBin
	if rhelLayout {
		bin = e.dnfAuto().installed
	}
	if suseLayout {
		bin = zypperBin
	}
	_, err := os.Stat(e.path(bin))
	return err == nil
}

// auParseLog reads the outcome of the last run. Only fixed words and a count leave this function.
func auParseLog(log string) (result string, packages int) {
	lines := strings.Split(log, "\n")
	start := 0
	for i, l := range lines {
		if strings.Contains(l, "Starting unattended upgrades script") {
			start = i
		}
	}
	for _, l := range lines[start:] {
		switch {
		case strings.Contains(l, "Packages that will be upgraded:"):
			_, rest, _ := strings.Cut(l, "Packages that will be upgraded:")
			packages = len(strings.Fields(rest))
		case strings.Contains(l, " ERROR "):
			result = "error"
		case strings.Contains(l, "All upgrades installed") && result != "error":
			result = "installed"
		case strings.Contains(l, "No packages found that can be upgraded unattended") && result != "error":
			result = "none"
		}
	}
	return result, packages
}

func (e *AppEnv) auLogTail() string {
	f, err := os.Open(e.path(auLog))
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	if st.Size() > auMaxLogTail {
		if _, err := f.Seek(-auMaxLogTail, io.SeekEnd); err != nil {
			return ""
		}
	}
	var b bytes.Buffer
	_, _ = io.CopyN(&b, f, auMaxLogTail)
	return b.String()
}

// auStatus reports automatic updates, and which other panel manages the server (servernest.io#569).
func (e *AppEnv) auStatus(ctx context.Context) map[string]any {
	res := e.auStatusOf(ctx)
	res["panel"] = e.otherPanel()
	return res
}

func (e *AppEnv) auStatusOf(ctx context.Context) map[string]any {
	if suseLayout {
		return e.zypperAutoStatus(ctx)
	}
	if rhelLayout {
		return e.dnfAutoStatus(ctx)
	}
	if !HasAPT(e.Root) {
		if HasPacman(e.Root) {
			return e.pacmanAutoStatus(ctx)
		}
		if HasEmerge(e.Root) {
			return e.emergeAutoStatus(ctx)
		}
	}
	saved := e.auSaved()
	panel := e.otherPanel()
	res := map[string]any{"installed": e.auInstalled(), "enabled": saved.Enabled, "settings": saved,
		"active": false, "security_only": false, "reboot_required": false, "last_run": "", "last_result": "", "last_packages": 0}
	if _, err := os.Stat(e.path(auRebootF)); err == nil {
		res["reboot_required"] = true
	}
	if !e.auInstalled() {
		return res
	}
	if out, err := e.runLarge(ctx, "apt-config", "dump"); err == nil {
		eff := auParseDump(out)
		res["active"] = auOn(eff.Periodic)
		res["security_only"] = eff.securityOnly(panel)
		res["scope_applied"] = eff.matches(saved, panel)
	}
	if st, err := os.Stat(e.path(auStamp)); err == nil {
		res["last_run"] = st.ModTime().UTC().Format(time.RFC3339)
	}
	result, n := auParseLog(e.auLogTail())
	res["last_result"], res["last_packages"] = result, n
	return res
}

func (e *AppEnv) auSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p auSettings
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	s, err := auValidate(p)
	if err != nil {
		return nil, err
	}
	previous := e.auSaved()
	save := func() error {
		b, _ := json.Marshal(s)
		return writeAtomic(e.auStateFile(), string(b), 0o600)
	}
	if !s.Enabled && !e.auInstalled() {
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"changed": false, "previous": previous, "settings": s, "status": e.auStatus(ctx)}, nil
	}
	installed := false
	if !e.auInstalled() {
		pkg := "unattended-upgrades"
		if rhelLayout {
			pkg = e.dnfAuto().pkg
		}
		if err := aptInstall(ctx, e.Run, pkg); err != nil {
			return nil, err
		}
		if !e.auInstalled() {
			return nil, errors.New("the update tool could not be installed")
		}
		installed = true
	}
	if rhelLayout {
		apply := e.dnfAutoApply
		if suseLayout {
			apply = e.zypperAutoApply
		} else if err := e.auRememberBefore(ctx, []string{e.dnfAuto().timer}); err != nil {
			return nil, err
		}
		if err := apply(ctx, s); err != nil {
			return nil, err
		}
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"changed": true, "installed": installed, "previous": previous, "settings": s, "status": e.auStatus(ctx)}, nil
	}
	if err := e.auRememberBefore(ctx, auAptTimers); err != nil {
		return nil, err
	}
	rules := e.auRulesNow()
	path := e.path(auConf)
	old, oldErr := os.ReadFile(path)
	putBack := func() {
		if oldErr == nil {
			_ = writeAtomic(path, string(old), 0o644)
		} else {
			_ = os.Remove(path)
		}
	}
	if err := writeAtomic(path, auConfig(s, rules), 0o644); err != nil {
		return nil, err
	}
	// apt reads every file here; a syntax error would stop all package work on the server.
	out, err := e.runLarge(ctx, "apt-config", "dump")
	if err != nil {
		putBack()
		return nil, fmt.Errorf("the update settings did not pass the check, nothing was changed: %s", lastLine(out, err))
	}
	if eff := auParseDump(out); s.Enabled && (eff.Periodic != rules.periodic || !eff.matches(s, rules.panel)) {
		putBack()
		return nil, errors.New("another apt setting on this server overrides these update rules, so nothing was changed")
	} else if !s.Enabled && auOn(eff.Periodic) {
		putBack()
		return nil, errors.New("another apt setting on this server keeps automatic updates on, so nothing was changed")
	}
	if s.Enabled {
		if out, err := e.Run(ctx, "systemctl", append([]string{"enable", "--now"}, auAptTimers...)...); err != nil {
			putBack()
			return nil, fmt.Errorf("could not turn on the daily update timers: %s", lastLine(out, err))
		}
	}
	if err := e.auSchedule(ctx, s); err != nil {
		putBack()
		return nil, err
	}
	if err := save(); err != nil {
		return nil, err
	}
	return map[string]any{"changed": true, "installed": installed, "previous": previous, "settings": s, "status": e.auStatus(ctx)}, nil
}

// auSchedule sets when apt's own timer installs updates. No day or hour keeps the system's default.
func (e *AppEnv) auSchedule(ctx context.Context, s auSettings) error {
	if s.Day == 0 && s.Hour == nil {
		if err := os.Remove(e.path(auTimerDrop)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
	} else {
		if err := writeAtomic(e.path(auTimerDrop), "# Written by ServerNest. Changes here are replaced.\n[Timer]\nOnCalendar=\nOnCalendar="+auCalendar(s, 6)+"\nRandomizedDelaySec=15m\nPersistent=true\n", 0o644); err != nil {
			return err
		}
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("could not set the update time: %s", lastLine(out, err))
	}
	if s.Enabled {
		if out, err := e.Run(ctx, "systemctl", "restart", "apt-daily-upgrade.timer"); err != nil {
			return fmt.Errorf("could not set the update time: %s", lastLine(out, err))
		}
	}
	return nil
}

// auInstallPayload is the optional payload of autoupdates.install. Scope runs this one update with another
// kind of update than the saved one, for "update a test server first" (servernest.io#479): the other servers'
// timers run security updates only (or nothing), and ServerNest starts their full update once the test
// server stayed healthy. The saved settings and the timer stay as they were.
type auInstallPayload struct {
	Scope string `json:"scope"`
}

// auInstallSettings returns the settings for one "install now" run: the saved ones, with the kind of update
// from the payload when it has one. An empty payload ({}) keeps the saved settings, as before.
func auInstallSettings(op *ops.Operation, saved auSettings) (auSettings, bool, error) {
	if emptyPayload(op) == nil {
		return saved, false, nil
	}
	var p auInstallPayload
	if err := strictPayload(op, &p); err != nil {
		return saved, false, err
	}
	if p.Scope != auScopeSecurity && p.Scope != auScopeAll {
		return saved, false, errors.New("unknown kind of update")
	}
	run := saved
	run.Scope = p.Scope
	return run, run.Scope != saved.Scope, nil
}

// auInstallNow runs one update with the saved settings, whether or not automatic updates are on.
func (e *AppEnv) auInstallNow(ctx context.Context, op *ops.Operation) (any, error) {
	if !suseLayout && !rhelLayout && !HasAPT(e.Root) {
		if HasPacman(e.Root) {
			return e.pacmanAutoInstall(ctx)
		}
		if HasEmerge(e.Root) {
			return e.emergeAutoInstall(ctx)
		}
	}
	saved := e.auSaved()
	s, override, err := auInstallSettings(op, saved)
	if err != nil {
		return nil, err
	}
	if !e.auInstalled() {
		pkg := "unattended-upgrades"
		if rhelLayout {
			pkg = e.dnfAuto().pkg
		}
		if err := aptInstall(ctx, e.Run, pkg); err != nil {
			return nil, err
		}
	}
	var out string
	switch {
	case suseLayout:
		if err = e.zypperAutoApply(ctx, s); err == nil {
			out, err = e.Run(ctx, "systemctl", "start", "--wait", zypperAutoSvc)
		}
	case rhelLayout:
		if err = e.dnfAutoApply(ctx, s); err == nil {
			out, err = e.Run(ctx, "systemctl", "start", "--wait", e.dnfAuto().service)
		}
	default:
		if err = writeAtomic(e.path(auConf), auConfig(s, e.auRulesNow()), 0o644); err == nil {
			if out, err = e.Run(ctx, "apt-get", "update"); err == nil {
				out, err = e.Run(ctx, "systemd-run", "--wait", "--collect", "--quiet", "-E", "DEBIAN_FRONTEND=noninteractive", "--", auBin)
			}
		}
	}
	// After a one-off kind of update, put the saved rules back on every path, so the timer keeps running
	// only what was chosen for it. The run may have used up the operation's time (a long update, or the
	// operation was stopped), so this gets a short time of its own: with the spent context systemctl
	// fails, and on dnf and zypper the one-off rules would stay for the timer.
	var restoreErr error
	if override {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auRestoreMax)
		restoreErr = e.auRestoreRules(rctx, saved)
		cancel()
	}
	if err != nil {
		return nil, fmt.Errorf("the updates could not be installed: %s", lastLine(out, err))
	}
	if restoreErr != nil {
		return nil, restoreErr
	}
	return map[string]any{"status": e.auStatus(ctx)}, nil
}

// auRestoreRules writes the saved update rules again after a one-off run with another kind of update.
func (e *AppEnv) auRestoreRules(ctx context.Context, saved auSettings) error {
	var err error
	switch {
	case suseLayout:
		err = e.zypperAutoApply(ctx, saved)
	case rhelLayout:
		err = e.dnfAutoApply(ctx, saved)
	default:
		err = writeAtomic(e.path(auConf), auConfig(saved, e.auRulesNow()), 0o644)
	}
	if err != nil {
		return fmt.Errorf("the updates ran, but the saved update rules could not be put back: %w", err)
	}
	return nil
}

// RefreshAutoUpdateRules rewrites ServerNest's apt file when the rules for this server changed: a newer
// agent (Ubuntu Pro's sources, servernest.io#568), or Forge or Ploi set up after updates were turned on.
// Only on Debian and Ubuntu, and only when the file is there. apt must accept the new file, or the old
// one comes back.
func (e *AppEnv) RefreshAutoUpdateRules(ctx context.Context) error {
	if rhelLayout || suseLayout {
		return nil
	}
	path := e.path(auConf)
	old, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	want := auConfig(e.auSaved(), e.auRulesNow())
	if string(old) == want {
		return nil
	}
	if err := writeAtomic(path, want, 0o644); err != nil {
		return err
	}
	if out, err := e.runLarge(ctx, "apt-config", "dump"); err != nil {
		_ = writeAtomic(path, string(old), 0o644)
		return fmt.Errorf("the new update rules did not pass apt's check, the old ones stay: %s", lastLine(out, err))
	}
	return nil
}

// AutoUpdateActions returns the handlers for automatic security updates and package holds (holds.go).
func AutoUpdateActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"autoupdates.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			// Held packages (servernest.io#478) only here, so the security overview and the settings
			// change stay as quick as before.
			return e.holdStatus(ctx, e.auStatus(ctx)), nil
		},
		"autoupdates.set":     e.auSet,
		"autoupdates.install": e.auInstallNow,
		"packages.hold.set":   e.holdSet,
	}
}

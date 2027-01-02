// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// security.patch: an urgent security fix that ServerNest applies when the customer
// allows it (servernest.io#177). It upgrades only the named packages (and the other
// installed packages built from the same source, like php8.3-mysql next to php8.3-fpm,
// which must stay at the same version) to at least the fixed version, from the
// server's normal package sources.
//
// Safety, in order:
//   - The payload is checked here again: known software only, package names from a
//     fixed list per software, versions in a strict form. The signer and the API check
//     the same list.
//   - Nothing starts while another package tool runs (apt, dnf, zypper, automatic
//     updates): the result is "busy", and the API tries again later.
//   - Nothing changes unless the fixed version is offered by the server's sources.
//   - Restore point first: the package files of the installed versions are saved in a
//     root-only folder. If they can't be saved, nothing changes.
//   - Commands are argument lists (never a shell), run as a transient systemd unit
//     with a hard time limit, keeping the server's own config files.
//   - Health checks before and after: the services that use the software must run
//     again, config files must pass their test, and every website must answer as
//     before: ours, and the others this server's Nginx or Apache answers for (set up by
//     Ploi, Forge or the owner; secpatch_sites.go, servernest.io#567). Otherwise the old
//     packages are put back at once (automatic undo).
//   - Never restarts the server. Only services already running are restarted.
//   - The result names packages, versions and counts only: no page text, no app names.

const (
	patchMaxPackages  = 20
	patchMaxSet       = 80 // named packages plus their same-source siblings
	patchMaxChanged   = 100
	patchUpgradeLimit = 12 * time.Minute
	patchUndoLimit    = 8 * time.Minute
	// patchPrepLimit bounds everything before the first change (lists, versions, simulation,
	// restore point, checks); those steps are safe to stop. patchCheckBudget is the time the
	// checks after the upgrade and after an undo need. The operation has 30 minutes in all.
	patchPrepLimit   = 7 * time.Minute
	patchCheckBudget = 3 * time.Minute
	patchMaxSites    = 20
	patchPointDir    = "security-patch"
)

var (
	// patchServiceWait is how long a restarted service may take to run again; tests lower it.
	patchServiceWait = 30 * time.Second
	patchPollEvery   = time.Second
)

// patchSoftware lists the packages each software may name. Same lists as the agent's
// report (internal/agent/packages.go), the signer and the API.
var patchSoftware = map[string]*regexp.Regexp{
	"php":       regexp.MustCompile(`^(php[0-9]\.[0-9]+-(fpm|cli|common)|php[0-9]{2}-php-(fpm|cli|common)|php[0-9]?-(fpm|cli|common))$`),
	"composer":  regexp.MustCompile(`^(composer|php-composer2)$`),
	"redis":     regexp.MustCompile(`^(redis|redis-server)$`),
	"valkey":    regexp.MustCompile(`^(valkey|valkey-server)$`),
	"varnish":   regexp.MustCompile(`^varnish$`),
	"memcached": regexp.MustCompile(`^memcached$`),
	"nginx":     regexp.MustCompile(`^nginx$`),
	"apache":    regexp.MustCompile(`^(apache2|httpd)$`),
	"openssl":   regexp.MustCompile(`^(openssl|openssl-3|openssl-libs|libssl3|libssl3t64|libopenssl3)$`),
	"openssh":   regexp.MustCompile(`^openssh-server$`),
}

var webUnits = []string{"nginx.service", "apache2.service", "httpd.service", "php*-fpm.service", "php-fpm.service"}

// patchUnits are the services that use each software. Only the running ones are
// watched and restarted. Patterns are matched by systemctl, never by a shell.
var patchUnits = map[string][]string{
	"php":       {"php*-fpm.service", "php-fpm.service"},
	"composer":  nil,
	"redis":     {"redis*.service", "servernest-redis@*.service"},
	"valkey":    {"valkey*.service", "servernest-redis@*.service"},
	"varnish":   {"varnish.service", "servernest-varnish@*.service"},
	"memcached": {"memcached.service", "servernest-memcached@*.service"},
	"nginx":     {"nginx.service"},
	"apache":    {"apache2.service", "httpd.service"},
	"openssl":   webUnits, // the library is loaded at start; SSH keeps the old one until it restarts
	"openssh":   {"ssh.service", "sshd.service"},
}

var unitNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,119}\.service$`)

type patchPackage struct {
	Name    string `json:"name"`
	Fixed   string `json:"fixed"`
	Compare string `json:"compare"` // upstream: only the upstream version counts; package: the full package version
}

type patchPayload struct {
	Software string         `json:"software"`
	Packages []patchPackage `json:"packages"`
}

// parsePatchPayload checks a security.patch payload. Anything unexpected is refused.
func parsePatchPayload(raw []byte) (patchPayload, error) {
	var p patchPayload
	// Same strict decode as every other op: no repeated or case-variant keys, nothing after the
	// object (servernest.io#520).
	if err := strictPayload(&ops.Operation{Payload: raw}, &p); err != nil {
		return p, err
	}
	re, ok := patchSoftware[p.Software]
	if !ok {
		return p, errors.New("unknown software")
	}
	if len(p.Packages) == 0 || len(p.Packages) > patchMaxPackages {
		return p, errors.New("name between 1 and 20 packages")
	}
	seen := map[string]bool{}
	for _, pk := range p.Packages {
		if !re.MatchString(pk.Name) || seen[pk.Name] {
			return p, errors.New("a package is not part of this software")
		}
		seen[pk.Name] = true
		if !pkgVerRe.MatchString(pk.Fixed) || (pk.Compare != "upstream" && pk.Compare != "package") {
			return p, errors.New("invalid fixed version")
		}
	}
	return p, nil
}

// --- Installed packages ---

type instPkg struct {
	Name    string
	Version string // without a "0:" epoch
	Source  string
	Arch    string
}

// parseDpkgQuery reads lines of name, version, status, source and architecture.
func parseDpkgQuery(out string) map[string]instPkg {
	m := map[string]instPkg{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 5 || !dpkgInstalledRe.MatchString(f[2]) || !debPkgRe.MatchString(f[0]) || !pkgVerRe.MatchString(f[1]) || !archRe.MatchString(f[4]) {
			continue
		}
		src, _, _ := strings.Cut(strings.TrimSpace(f[3]), " ") // "php8.3 (8.3.27-1)" when the source version differs
		if src == "" || !debPkgRe.MatchString(src) {
			src = f[0]
		}
		m[f[0]] = instPkg{Name: f[0], Version: f[1], Source: src, Arch: f[4]}
	}
	return m
}

var (
	debPkgRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,99}$`)
	rpmPkgRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,99}$`)
	archRe   = regexp.MustCompile(`^[a-z0-9_]{1,20}$`)
	// dpkgInstalledRe is a package that is really installed, whatever is wanted for it: "hold ok installed"
	// is a package held with apt-mark (servernest.io#483), "deinstall ok installed" one marked for removal.
	dpkgInstalledRe = regexp.MustCompile(`^(install|hold|deinstall|purge|unknown) ok installed$`)
)

// parseRpmQuery reads lines of name, epoch:version-release, source rpm and architecture.
// A name installed for two architectures keeps the first.
func parseRpmQuery(out string) map[string]instPkg {
	m := map[string]instPkg{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) != 4 || !rpmPkgRe.MatchString(f[0]) || !archRe.MatchString(f[3]) {
			continue
		}
		v := strings.TrimPrefix(f[1], "0:")
		if !pkgVerRe.MatchString(v) {
			continue
		}
		if _, dup := m[f[0]]; dup {
			continue
		}
		m[f[0]] = instPkg{Name: f[0], Version: v, Source: sourceRpmName(f[2]), Arch: f[3]}
	}
	return m
}

// sourceRpmName turns "php-8.3.19-1.el9.src.rpm" into "php". Unknown forms give "".
func sourceRpmName(s string) string {
	s, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		s, ok = strings.CutSuffix(s, ".nosrc.rpm")
	}
	if !ok {
		return ""
	}
	for range 2 {
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	if !rpmPkgRe.MatchString(s) {
		return ""
	}
	return s
}

func (e *AppEnv) patchTool() string {
	for _, t := range []struct{ bin, kind string }{{"/usr/bin/apt-get", "apt"}, {"/usr/bin/zypper", "zypper"}, {"/usr/bin/dnf", "dnf"}} {
		if _, err := os.Stat(e.path(t.bin)); err == nil {
			return t.kind
		}
	}
	return ""
}

func (e *AppEnv) installedPkgs(ctx context.Context, tool string) (map[string]instPkg, error) {
	if tool == "apt" {
		out, err := e.runLarge(ctx, "dpkg-query", "-W", "-f", `${Package}\t${Version}\t${Status}\t${Source}\t${Architecture}\n`)
		if err != nil {
			return nil, fmt.Errorf("could not read the installed packages: %s", lastLine(out, err))
		}
		return parseDpkgQuery(out), nil
	}
	out, err := e.runLarge(ctx, "rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\n`)
	if err != nil {
		return nil, fmt.Errorf("could not read the installed packages: %s", lastLine(out, err))
	}
	return parseRpmQuery(out), nil
}

// --- Package tool locks ---

var (
	pkgLockFiles = []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock",
		"/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock", "/run/dnf/rpmtransaction.lock"}
	pkgPidFiles = []string{"/run/zypp.pid", "/var/run/zypp.pid", "/var/cache/dnf/metadata_lock.pid", "/var/lib/dnf/rpmdb_lock.pid",
		"/var/cache/dnf/download_lock.pid", "/var/log/log_lock.pid"}
	pkgServices = []string{"apt-daily.service", "apt-daily-upgrade.service", "dnf-automatic.service", "dnf-automatic-install.service",
		"dnf5-automatic.service", zypperAutoSvc, "packagekit-offline-update.service"}
)

// fileLocked says whether another process holds a lock on the file. A file that
// exists but can't be checked counts as locked (fail closed).
func fileLocked(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return true
	}
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk); err != nil {
		return true
	}
	return lk.Type != syscall.F_UNLCK
}

// pidFileAlive says whether the file names a process that still runs.
func (e *AppEnv) pidFileAlive(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 64))
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return false
	}
	_, err = os.Stat(e.path("/proc/" + strconv.Itoa(pid)))
	return err == nil
}

// pkgBusy says why the package tools can't be used now, or "".
func (e *AppEnv) pkgBusy(ctx context.Context) string {
	for _, f := range pkgLockFiles {
		if fileLocked(e.path(f)) {
			return "another program is installing packages"
		}
	}
	for _, f := range pkgPidFiles {
		if e.pidFileAlive(e.path(f)) {
			return "another program is installing packages"
		}
	}
	out, _ := e.Run(ctx, "systemctl", append([]string{"is-active"}, pkgServices...)...)
	for _, l := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(l); s == "active" || s == "activating" || s == "reloading" {
			return "automatic updates are running"
		}
	}
	return ""
}

func lockMessage(out string) bool {
	for _, m := range []string{"Could not get lock", "Unable to acquire the dpkg frontend lock", "is held by process", "Waiting for process with pid",
		"System management is locked", "Waiting for cache lock", "Unable to lock"} {
		if strings.Contains(out, m) {
			return true
		}
	}
	return false
}

// --- Fixed versions offered by the package sources ---

func (e *AppEnv) refreshLists(ctx context.Context, tool string) error {
	var out string
	var err error
	switch tool {
	case "apt":
		out, err = e.Run(ctx, "apt-get", "-q", "update")
	case "dnf":
		out, err = e.Run(ctx, "dnf", "-q", "makecache", "--refresh")
	case "zypper":
		out, err = e.Run(ctx, "zypper", "--non-interactive", "--quiet", "refresh")
	}
	if err != nil {
		if lockMessage(out) {
			return errPkgBusy
		}
		return fmt.Errorf("the package lists could not be updated: %s", scrubPkgText(lastLine(out, err)))
	}
	return nil
}

var errPkgBusy = errors.New("another program is installing packages")

// offered is the newest version of a package the server's sources offer, or "".
func (e *AppEnv) offered(ctx context.Context, tool, name string) (string, error) {
	switch tool {
	case "apt":
		out, err := e.Run(ctx, "apt-cache", "policy", "--", name)
		if err != nil {
			return "", fmt.Errorf("could not read the versions offered: %s", lastLine(out, err))
		}
		_, cand := aptPolicy(out)
		if !pkgVerRe.MatchString(cand) {
			return "", nil
		}
		return cand, nil
	case "dnf":
		out, err := e.Run(ctx, "dnf", "-q", "repoquery", "--latest-limit=1", "--qf", `%{epoch}:%{version}-%{release}\n`, "--", name)
		if err != nil {
			return "", fmt.Errorf("could not read the versions offered: %s", lastLine(out, err))
		}
		return newestVersion(true, strings.Split(out, "\n")), nil
	case "zypper":
		out, err := e.runLarge(ctx, "zypper", "--non-interactive", "--xmlout", "search", "--details", "--match-exact", "--type", "package", "--", name)
		if err != nil && !strings.Contains(out, "<stream>") {
			return "", fmt.Errorf("could not read the versions offered: %s", lastLine(out, err))
		}
		return newestVersion(true, parseZypperSearch(out, name)), nil
	}
	return "", errors.New("unknown package tool")
}

// newestVersion picks the highest well-formed version; "0:" epochs are dropped.
func newestVersion(rpm bool, vs []string) string {
	best := ""
	for _, v := range vs {
		v = strings.TrimPrefix(strings.TrimSpace(v), "0:")
		if !pkgVerRe.MatchString(v) {
			continue
		}
		if best == "" || comparePkgVersion(rpm, v, best) > 0 {
			best = v
		}
	}
	return best
}

// parseZypperSearch reads the versions of one package from "zypper --xmlout search --details".
func parseZypperSearch(out, name string) []string {
	start := strings.Index(out, "<stream>")
	if start < 0 {
		return nil
	}
	dec := xml.NewDecoder(strings.NewReader(out[start:]))
	dec.Strict = true
	var vs []string
	for n := 0; n < 10000; n++ {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "solvable" {
			continue
		}
		attr := map[string]string{}
		for _, a := range se.Attr {
			attr[a.Name.Local] = a.Value
		}
		if attr["name"] == name && attr["kind"] == "package" && attr["repository"] != "(System Packages)" {
			vs = append(vs, attr["edition"])
		}
	}
	return vs
}

// isFixed says whether an installed version has the fix.
func isFixed(rpm bool, installed string, pk patchPackage) bool {
	if pk.Compare == "upstream" {
		return compareUpstream(installed, pk.Fixed) >= 0
	}
	return comparePkgVersion(rpm, installed, pk.Fixed) >= 0
}

// --- Health ---

type patchHealth struct {
	Services []string `json:"services"`       // running services that use this software
	Down     []string `json:"down,omitempty"` // of those, the ones not running any more
	Config   string   `json:"config,omitempty"`
	Sites    int      `json:"sites"`  // websites checked, ours and others
	Broken   int      `json:"broken"` // websites that stopped working
	Other    int      `json:"other"`  // of Sites, the ones ServerNest didn't set up (servernest.io#567)
	OK       bool     `json:"ok"`
}

// parseUnitList reads unit names from "systemctl list-units --plain --no-legend".
func parseUnitList(out string) []string {
	var units []string
	seen := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || !unitNameRe.MatchString(f[0]) || seen[f[0]] || len(units) >= 100 {
			continue
		}
		seen[f[0]] = true
		units = append(units, f[0])
	}
	sort.Strings(units)
	return units
}

func (e *AppEnv) activeUnits(ctx context.Context, patterns []string) []string {
	if len(patterns) == 0 {
		return []string{}
	}
	args := append([]string{"list-units", "--type=service", "--state=active", "--plain", "--no-legend", "--no-pager", "--full", "--"}, patterns...)
	out, err := e.Run(ctx, "systemctl", args...)
	if err != nil {
		return []string{}
	}
	if u := parseUnitList(out); u != nil {
		return u
	}
	return []string{}
}

// waitActive returns the units that are not running within patchServiceWait.
func (e *AppEnv) waitActive(ctx context.Context, units []string) []string {
	deadline := time.Now().Add(patchServiceWait)
	for {
		var down []string
		for _, u := range units {
			if out, err := e.Run(ctx, "systemctl", "is-active", "--", u); err != nil || strings.TrimSpace(out) != "active" {
				down = append(down, u)
			}
		}
		if len(down) == 0 || time.Now().After(deadline) || ctx.Err() != nil {
			return down
		}
		select {
		case <-ctx.Done():
			return down
		case <-time.After(patchPollEvery):
		}
	}
}

// patchConfigTest runs the software's own config check, so a broken service is not restarted. "" is fine.
func (e *AppEnv) patchConfigTest(ctx context.Context, units []string) string {
	has := func(u string) bool {
		for _, x := range units {
			if x == u {
				return true
			}
		}
		return false
	}
	type check struct {
		unit string
		cmd  []string
		code string
	}
	for _, c := range []check{
		{"nginx.service", []string{"nginx", "-t"}, "nginx_config"},
		{"apache2.service", []string{"apache2ctl", "-t"}, "apache_config"},
		{"httpd.service", []string{"apachectl", "-t"}, "apache_config"},
		{"ssh.service", []string{"sshd", "-t"}, "ssh_config"},
		{"sshd.service", []string{"sshd", "-t"}, "ssh_config"},
	} {
		if has(c.unit) {
			if _, err := e.Run(ctx, c.cmd[0], c.cmd[1:]...); err != nil {
				return c.code
			}
		}
	}
	return ""
}

// extraConfigTest runs the caller's own config check (PHP-FPM's "-t"). "" is fine.
func (e *AppEnv) extraConfigTest(ctx context.Context, cmd []string) string {
	if len(cmd) == 0 {
		return ""
	}
	if _, err := e.Run(ctx, cmd[0], cmd[1:]...); err != nil {
		return "php_fpm_config"
	}
	return ""
}

func (e *AppEnv) siteChecks(ctx context.Context) map[string]siteCheck {
	m := map[string]siteCheck{}
	for i, a := range e.allApps() {
		if i >= patchMaxSites {
			break
		}
		m[a.Name] = e.checkSite(ctx, a)
	}
	return m
}

// otherBefore checks the websites ServerNest didn't set up, before a change (servernest.io#567).
func (e *AppEnv) otherBefore(ctx context.Context) map[string]siteCheck {
	if e.Page == nil {
		return map[string]siteCheck{}
	}
	return e.checkOthers(ctx, e.otherSites(ctx), patchOtherMargin)
}

// otherAfter checks again the other websites that worked before, and counts the ones that
// stopped working. A site the round couldn't check in time is left out, never counted as broken.
// margin is the time kept free before ctx's deadline (the undo needs its own minutes).
func (e *AppEnv) otherAfter(ctx context.Context, before map[string]siteCheck, margin time.Duration) (sites, broken int) {
	var domains []string
	for k, b := range before {
		if d, ok := strings.CutPrefix(k, otherSiteKey); ok && b.OK && !b.Skipped {
			domains = append(domains, d)
		}
	}
	sort.Strings(domains)
	after := e.checkOthers(ctx, domains, margin)
	for _, d := range domains {
		a, ok := after[otherSiteKey+d]
		if !ok {
			continue
		}
		sites++
		if !compareCheck(before[otherSiteKey+d], a).OK {
			broken++
		}
	}
	return sites, broken
}

func (e *AppEnv) healthBefore(ctx context.Context, patterns, extraTest []string) (patchHealth, map[string]siteCheck) {
	h := patchHealth{Services: e.activeUnits(ctx, patterns), OK: true}
	h.Config = e.patchConfigTest(ctx, h.Services)
	if h.Config == "" && len(h.Services) > 0 {
		h.Config = e.extraConfigTest(ctx, extraTest)
	}
	h.OK = h.Config == ""
	sites := e.siteChecks(ctx)
	for k, c := range e.otherBefore(ctx) {
		sites[k] = c
		h.Other++
	}
	h.Sites = len(sites)
	for _, c := range sites {
		if !c.OK && !c.Skipped {
			h.Broken++ // already broken: an upgrade can't be blamed for it
		}
	}
	return h, sites
}

// restartAndCheck restarts the running services that use the software and checks
// that they and the websites work as before.
//
// After the upgrade it uses systemctl's "try-" verbs: only units that still run are touched.
// After an undo (undo=true) the units were running before the upgrade (healthBefore lists only
// active ones), so they are started again even if the failed upgrade stopped them: "restart" /
// "reload-or-restart", not "try-", which would leave a stopped unit stopped and still call the
// undo a success (review of servernest.io#286, affects security.patch too).
func (e *AppEnv) restartAndCheck(ctx context.Context, units []string, before map[string]siteCheck, opt patchOpts, undo bool) patchHealth {
	// After the upgrade the undo may still need its own minutes from ctx; after the undo nothing follows.
	margin := patchOtherMargin
	if !undo {
		margin += patchUndoLimit
	}
	h := patchHealth{Services: units}
	code := e.patchConfigTest(ctx, units)
	if code == "" && len(units) > 0 {
		code = e.extraConfigTest(ctx, opt.configTest)
	}
	if code != "" {
		h.Config = code
		return h
	}
	if len(units) > 0 {
		verb := "restart"
		if opt.reload {
			// PHP-FPM reloads when its unit has ExecReload; a unit without one is restarted.
			verb = "reload-or-restart"
		}
		if !undo {
			verb = "try-" + verb
		}
		args := append([]string{verb, "--"}, units...)
		_, _ = e.Run(ctx, "systemctl", args...) // a unit that fails shows up below
		h.Down = e.waitActive(ctx, units)
	}
	if e.Page != nil {
		for i, a := range e.allApps() {
			if i >= patchMaxSites {
				break
			}
			b, ok := before[a.Name]
			if !ok {
				continue
			}
			h.Sites++
			if after := compareCheck(b, e.checkSite(ctx, a)); b.OK && !after.OK {
				h.Broken++
			}
		}
		n, broken := e.otherAfter(ctx, before, margin)
		h.Sites, h.Other, h.Broken = h.Sites+n, n, h.Broken+broken
	}
	h.OK = len(h.Down) == 0 && h.Broken == 0
	return h
}

// --- Running the package tools ---

// pkgRun runs a package tool outside the helper's sandbox as a transient unit that
// systemd stops after limit. Needrestart is told to stay out: we restart what we watch.
//
// No --pipe: with SELinux (Rocky, RHEL), systemd refuses the helper's pipes and the unit never
// starts ("Connection reset by peer", found in the first live rollout, servernest.io#177; see also
// runUnitInput). systemd writes the tool's output to a private file in the helper's runtime
// folder instead, and --wait still returns the tool's exit status.
func (e *AppEnv) pkgRun(ctx context.Context, limit time.Duration, cmd ...string) (string, error) {
	f, err := os.CreateTemp(e.path(fwRunDir), "pkgrun-*.log")
	if err != nil {
		return "", err
	}
	log := f.Name()
	_ = f.Close()
	defer os.Remove(log)
	args := append([]string{"--wait", "--collect", "--quiet", "--property=RuntimeMaxSec=" + strconv.Itoa(int(limit/time.Second)),
		// At the limit, ask the package tool to stop and give it two minutes before a hard kill.
		"--property=KillMode=mixed", "--property=TimeoutStopSec=120",
		"--property=StandardInput=null", "--property=StandardOutput=truncate:" + log, "--property=StandardError=inherit",
		"-E", "DEBIAN_FRONTEND=noninteractive", "-E", "NEEDRESTART_SUSPEND=1", "-E", "LC_ALL=C", "--"}, cmd...)
	ctx, cancel := context.WithTimeout(ctx, limit+3*time.Minute)
	defer cancel()
	out, err := e.Run(ctx, "systemd-run", args...)
	// The tool's own output first, then anything systemd-run printed (its errors).
	if b, rerr := readTail(log, 64<<10); rerr == nil && len(b) > 0 {
		out = string(b) + out
	}
	return out, err
}

// readTail reads the last max bytes of a file.
func readTail(name string, max int64) ([]byte, error) {
	f, err := os.Open(name) // #nosec G304 -- our own file in the helper's root-only runtime folder
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > max {
		if _, err := f.Seek(st.Size()-max, io.SeekStart); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func debFileName(p instPkg) string {
	return p.Name + "_" + strings.ReplaceAll(p.Version, ":", "%3a") + "_" + p.Arch + ".deb"
}

func rpmFileName(p instPkg) string {
	v := p.Version
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	return p.Name + "-" + v + "." + p.Arch + ".rpm"
}

// takePatchPoint saves the package files of the installed versions. Every file must be there.
func (e *AppEnv) takePatchPoint(ctx context.Context, tool string, set []instPkg) (string, []string, error) {
	base := filepath.Join(e.StateDir, patchPointDir)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", nil, err
	}
	_ = os.Chmod(base, 0o700)
	dir := filepath.Join(base, "point")
	if err := os.RemoveAll(dir); err != nil { // one restore point at a time; a new fix replaces it
		return "", nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", nil, err
	}
	if err := checkFree(base, minFreeBytes); err != nil {
		return dir, nil, err
	}
	var files, missing []string
	var specs []string
	for _, p := range set {
		switch tool {
		case "apt":
			name := debFileName(p)
			files = append(files, filepath.Join(dir, name))
			if copyPlainFile(e.path("/var/cache/apt/archives/"+name), filepath.Join(dir, name)) == nil {
				continue
			}
			specs = append(specs, p.Name+"="+p.Version)
		default:
			files = append(files, filepath.Join(dir, rpmFileName(p)))
			v := p.Version
			if !strings.Contains(v, ":") {
				v = "0:" + v
			}
			if tool == "zypper" {
				specs = append(specs, p.Name+"="+p.Version)
			} else {
				specs = append(specs, p.Name+"-"+v+"."+p.Arch)
			}
		}
	}
	if len(specs) > 0 {
		var out string
		var err error
		switch tool {
		case "apt":
			if err := os.Mkdir(filepath.Join(dir, "partial"), 0o700); err != nil {
				return dir, nil, err
			}
			args := append([]string{"-q", "-y", "--download-only", "--reinstall", "--no-install-recommends", "-o", "Dir::Cache::Archives=" + dir + "/", "install", "--"}, specs...)
			out, err = e.Run(ctx, "apt-get", args...)
			_ = os.RemoveAll(filepath.Join(dir, "partial"))
			_ = os.Remove(filepath.Join(dir, "lock"))
		case "dnf":
			// "reinstall --downloadonly" is built into dnf 4 and 5; "dnf download" needs a plugin on dnf 4.
			// dnf 4 deletes what it downloaded to --destdir after its next transaction (seen on Rocky 9),
			// so the files are moved out of that folder right away.
			args := append([]string{"-q", "-y", "reinstall", "--downloadonly", "--destdir", filepath.Join(dir, "dl"), "--"}, specs...)
			out, err = e.Run(ctx, "dnf", args...)
			if err == nil {
				err = flattenRpms(dir)
			}
			_ = os.RemoveAll(filepath.Join(dir, "dl"))
		case "zypper":
			args := append([]string{"--non-interactive", "--quiet", "--pkg-cache-dir", filepath.Join(dir, "dl"), "download", "--"}, specs...)
			out, err = e.Run(ctx, "zypper", args...)
			if err == nil {
				err = flattenRpms(dir)
			}
			_ = os.RemoveAll(filepath.Join(dir, "dl"))
		}
		if err != nil {
			if lockMessage(out) {
				return dir, nil, errPkgBusy
			}
			return dir, nil, fmt.Errorf("the installed versions could not be saved: %s", scrubPkgText(lastLine(out, err)))
		}
	}
	for _, f := range files {
		if fi, err := os.Lstat(f); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			missing = append(missing, filepath.Base(f))
		}
	}
	if len(missing) > 0 {
		return dir, nil, fmt.Errorf("the installed versions could not be saved (%d missing)", len(missing))
	}
	return dir, files, nil
}

// flattenRpms moves the files zypper put in repo/arch folders up into dir.
func flattenRpms(dir string) error {
	var found []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(p, ".rpm") && filepath.Dir(p) != dir {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range found {
		if err := os.Rename(p, filepath.Join(dir, filepath.Base(p))); err != nil {
			return err
		}
	}
	return nil
}

func copyPlainFile(from, to string) error {
	in, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("not a plain file")
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, 1<<30))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(to)
	}
	return err
}

func upgradeCommand(tool string, pinned map[string]string, rest []string) []string {
	names := make([]string, 0, len(pinned))
	for n := range pinned {
		names = append(names, n)
	}
	sort.Strings(names)
	switch tool {
	case "apt":
		cmd := []string{"apt-get", "-q", "-y", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef", "--only-upgrade", "install", "--"}
		for _, n := range names {
			cmd = append(cmd, n+"="+pinned[n])
		}
		return append(cmd, rest...)
	case "dnf":
		cmd := []string{"dnf", "-q", "-y", "--setopt=install_weak_deps=False", "upgrade", "--"}
		for _, n := range names {
			v := pinned[n]
			if i := strings.IndexByte(v, ':'); i >= 0 {
				v = v[i+1:]
			}
			cmd = append(cmd, n+"-"+v)
		}
		return append(cmd, rest...)
	default:
		cmd := []string{"zypper", "--non-interactive", "install", "--no-recommends", "--"}
		for _, n := range names {
			cmd = append(cmd, n+"="+pinned[n])
		}
		return append(cmd, rest...)
	}
}

func undoCommand(tool string, files []string) []string {
	if tool == "apt" {
		return append([]string{"dpkg", "--force-confold", "--force-confdef", "-i", "--"}, files...)
	}
	return append([]string{"rpm", "-U", "--oldpackage", "--replacepkgs", "--"}, files...)
}

// --- The operation ---

type patchPkgResult struct {
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Fixed  string `json:"fixed"`
	Status string `json:"status"` // fixed | already_fixed | not_installed | not_fixed
}

type pkgChange struct {
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// patchOutcome is the report. Result:
//
//	updated        the fix is installed and everything works
//	already_fixed  nothing to do
//	busy           another package tool was running; nothing changed, try later
//	not_available  the server's sources don't offer the fixed version yet; nothing changed
//	not_started    something stopped it before any change (Reason says what)
//	undone         the fix broke something or failed, and the old versions are back
//	undo_failed    the fix failed and putting the old versions back failed too: check by hand
type patchOutcome struct {
	Result    string           `json:"result"`
	Reason    string           `json:"reason,omitempty"`
	Error     string           `json:"error,omitempty"`
	Manager   string           `json:"manager"`
	Software  string           `json:"software"`
	Packages  []patchPkgResult `json:"packages"`
	Changed   []pkgChange      `json:"changed"`
	Before    *patchHealth     `json:"before,omitempty"`
	After     *patchHealth     `json:"after,omitempty"`
	AfterUndo *patchHealth     `json:"after_undo,omitempty"`
	Undone    bool             `json:"undone"`
	UndoError string           `json:"undo_error,omitempty"`
	Seconds   int              `json:"seconds"`
}

// SecurityPatchActions returns the security.patch handler, and the PHP security status and
// "Update PHP now" handlers that share its engine (phpsec.go, servernest.io#286).
func SecurityPatchActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{"security.patch": e.securityPatch, "php.security.status": e.phpSecurityStatus, "php.security.update": e.phpSecurityUpdate}
}

// patchOpts change how the engine runs for a caller that knows more than security.patch does.
// The zero value is security.patch's own behaviour.
type patchOpts struct {
	listsFresh bool     // the caller already refreshed the package lists
	units      []string // service patterns to watch instead of patchUnits[software]
	reload     bool     // reload the services gracefully (PHP-FPM lets running requests finish) instead of restarting them
	configTest []string // one more config check before any change and before the reload (a fixed command, never input)
	// branch, when set, is the only PHP version every changed package may end up on (php.security.update).
	// The simulation already allows only the restore set (one source package, so one version);
	// this checks what really happened and undoes anything else (servernest.io#286 review).
	branch string
}

func (e *AppEnv) securityPatch(ctx context.Context, op *ops.Operation) (any, error) {
	p, err := parsePatchPayload(op.Payload)
	if err != nil {
		return nil, err
	}
	tool := e.patchTool()
	if tool == "" {
		return nil, errors.New("this server has no supported package tool")
	}
	started := time.Now()
	o := e.patch(ctx, tool, p, patchOpts{})
	o.Seconds = int(time.Since(started) / time.Second)
	return o, nil
}

func (e *AppEnv) patch(ctx context.Context, tool string, p patchPayload, opt patchOpts) *patchOutcome {
	rpm := tool != "apt"
	o := &patchOutcome{Manager: tool, Software: p.Software, Packages: []patchPkgResult{}, Changed: []pkgChange{}}
	stop := func(result, reason string, err error) *patchOutcome {
		o.Result, o.Reason = result, reason
		if err != nil {
			o.Error = scrubPkgText(err.Error())
		}
		return o
	}
	if why := e.pkgBusy(ctx); why != "" {
		return stop("busy", "locked", errors.New(why))
	}
	before, err := e.installedPkgs(ctx, tool)
	if err != nil {
		return stop("not_started", "read_failed", err)
	}
	var need []patchPackage
	for _, pk := range p.Packages {
		inst, ok := before[pk.Name]
		switch {
		case !ok:
			o.Packages = append(o.Packages, patchPkgResult{Name: pk.Name, Fixed: pk.Fixed, Status: "not_installed"})
		case isFixed(rpm, inst.Version, pk):
			o.Packages = append(o.Packages, patchPkgResult{Name: pk.Name, Before: inst.Version, After: inst.Version, Fixed: pk.Fixed, Status: "already_fixed"})
		default:
			need = append(need, pk)
		}
	}
	if len(need) == 0 {
		return stop("already_fixed", "", nil)
	}
	// Everything up to the first change has its own time limit and is safe to stop.
	prep, cancelPrep := context.WithTimeout(ctx, patchPrepLimit)
	defer cancelPrep()
	if !opt.listsFresh {
		if err := e.refreshLists(prep, tool); err != nil {
			if errors.Is(err, errPkgBusy) {
				return stop("busy", "locked", err)
			}
			return stop("not_started", "lists_failed", err)
		}
	}
	pinned := map[string]string{}
	for _, pk := range need {
		cand, err := e.offered(prep, tool, pk.Name)
		if err != nil {
			return stop("not_started", "lists_failed", err)
		}
		inst := before[pk.Name]
		if cand == "" || comparePkgVersion(rpm, cand, inst.Version) <= 0 || !isFixed(rpm, cand, pk) {
			for _, n := range need {
				b := before[n.Name]
				o.Packages = append(o.Packages, patchPkgResult{Name: n.Name, Before: b.Version, After: b.Version, Fixed: n.Fixed, Status: "not_fixed"})
			}
			return stop("not_available", "", fmt.Errorf("the fixed version of %s is not offered by this server's package sources yet", pk.Name))
		}
		pinned[pk.Name] = cand
	}

	// The restore point covers the named packages and the others built from the same source.
	set, siblings := patchSet(before, need)
	if len(set) > patchMaxSet {
		return stop("not_started", "too_many", fmt.Errorf("the fix would change more than %d packages", patchMaxSet))
	}
	// Simulate first: nothing outside the restore set may change, and nothing may be removed,
	// because the undo could not put that back.
	plan, err := e.simulateUpgrade(prep, tool, pinned, siblings)
	if err != nil {
		return stop("not_started", "simulate_failed", err)
	}
	if bad := outsideSet(plan, set); len(bad) > 0 {
		return stop("not_started", "other_packages", fmt.Errorf("the update would also change or remove other packages (%s), so nothing was changed", strings.Join(bad, ", ")))
	}
	dir, files, err := e.takePatchPoint(prep, tool, set)
	if err != nil {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
		if errors.Is(err, errPkgBusy) {
			return stop("busy", "locked", err)
		}
		return stop("not_started", "no_restore_point", err)
	}

	units := patchUnits[p.Software]
	if opt.units != nil {
		units = opt.units
	}
	health, sites := e.healthBefore(prep, units, opt.configTest)
	o.Before = &health
	if health.Config != "" { // already broken: a restart would take the service down
		_ = os.RemoveAll(dir)
		return stop("not_started", "config_broken", errors.New("a config file test fails already, so nothing was changed"))
	}
	// Only start when there is time for the upgrade, an undo and the checks after both.
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < patchUpgradeLimit+patchUndoLimit+2*patchCheckBudget {
		_ = os.RemoveAll(dir)
		return stop("not_started", "no_time", errors.New("not enough time was left to update safely, so nothing was changed"))
	}

	// The upgrade. From here on, anything wrong puts the old versions back.
	out, upErr := e.pkgRun(ctx, patchUpgradeLimit, upgradeCommand(tool, pinned, siblings)...)
	afterPkgs, readErr := e.installedPkgs(context.WithoutCancel(ctx), tool)
	if readErr != nil {
		afterPkgs = nil
	}
	o.Changed = diffPkgs(before, afterPkgs)
	if len(o.Changed) == 0 && afterPkgs != nil {
		_ = os.RemoveAll(dir) // nothing changed
		if upErr != nil && lockMessage(out) {
			return stop("busy", "locked", errPkgBusy)
		}
		if upErr == nil {
			upErr = errors.New("no package changed")
		}
		return stop("not_started", "upgrade_failed", fmt.Errorf("the update could not be installed: %s", scrubPkgText(lastLine(out, upErr))))
	}
	failed := upErr != nil || readErr != nil
	// The simulation said nothing else changes; if something did anyway, undo.
	outside := changedOutside(o.Changed, set)
	if len(outside) > 0 {
		failed = true
	}
	offBranch := offBranchChanges(o.Changed, opt.branch)
	if len(offBranch) > 0 {
		failed = true
	}
	for _, pk := range need {
		b, a := before[pk.Name], afterPkgs[pk.Name]
		st := "fixed"
		if a.Version == "" || !isFixed(rpm, a.Version, pk) {
			st, failed = "not_fixed", true
		}
		o.Packages = append(o.Packages, patchPkgResult{Name: pk.Name, Before: b.Version, After: a.Version, Fixed: pk.Fixed, Status: st})
	}
	var after patchHealth
	if failed {
		after = patchHealth{Services: health.Services}
		if upErr != nil {
			o.Error = scrubPkgText("the update did not finish: " + lastLine(out, upErr))
		} else if len(outside) > 0 {
			o.Error = scrubPkgText("the update also changed other packages: " + strings.Join(outside, ", "))
		} else if len(offBranch) > 0 {
			o.Error = scrubPkgText("the update would have moved these packages to another PHP version: " + strings.Join(offBranch, ", "))
		} else {
			o.Error = "the update did not reach the fixed version"
		}
	} else {
		after = e.restartAndCheck(ctx, health.Services, sites, opt, false)
	}
	o.After = &after
	if !failed && after.OK {
		_ = os.RemoveAll(dir)
		o.Result = "updated"
		return o
	}

	// Automatic undo, with its own time: the upgrade may have used most of the operation's.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), patchUndoLimit)
	defer cancel()
	if tool == "apt" {
		// An interrupted dpkg refuses new work until its open changes are finished.
		_, _ = e.pkgRun(uctx, 3*time.Minute, "dpkg", "--force-confold", "--force-confdef", "--configure", "-a")
	}
	uout, uerr := e.pkgRun(uctx, patchUndoLimit-3*time.Minute, undoCommand(tool, files)...)
	back, berr := e.installedPkgs(uctx, tool)
	if uerr == nil && berr == nil {
		// Everything must be as before, not only the restore set.
		if left := diffPkgs(before, back); len(left) > 0 {
			names := make([]string, 0, len(left))
			for i, c := range left {
				if i == 5 {
					names = append(names, "...")
					break
				}
				names = append(names, c.Name)
			}
			uerr = fmt.Errorf("these packages are not as before: %s", strings.Join(names, ", "))
		}
	} else if uerr == nil {
		uerr = berr
	}
	undoHealth := e.restartAndCheck(uctx, health.Services, sites, opt, true)
	o.AfterUndo = &undoHealth
	if uerr != nil {
		o.Result, o.UndoError = "undo_failed", scrubPkgText(lastLine(uout, uerr))
		return o // the saved package files stay for a manual undo
	}
	// "undone" means working as before, not only the old packages back.
	if !undoHealth.OK {
		o.Result, o.UndoError = "undo_failed", undoHealthText(undoHealth)
		return o // the saved package files stay, in case they are needed by hand
	}
	_ = os.RemoveAll(dir)
	for i := range o.Packages {
		if v := back[o.Packages[i].Name].Version; v != "" && o.Packages[i].Status != "not_installed" {
			o.Packages[i].After, o.Packages[i].Status = v, "undone"
		}
	}
	o.Result, o.Undone = "undone", true
	return o
}

// offBranchChanges lists changed packages whose new version is not on branch ("" = no check).
func offBranchChanges(changed []pkgChange, branch string) []string {
	if branch == "" {
		return nil
	}
	var bad []string
	for _, c := range changed {
		if c.After == "" || branchOfVersion(c.After) != branch {
			bad = append(bad, c.Name)
		}
	}
	return bad
}

// undoHealthText says what still does not work after the old versions were put back.
func undoHealthText(h patchHealth) string {
	switch {
	case h.Config != "":
		return "the old versions are back, but a config test still fails (" + h.Config + "), so the services were not restarted"
	case len(h.Down) > 0:
		return "the old versions are back, but these services are not running: " + strings.Join(h.Down, ", ")
	default:
		return fmt.Sprintf("the old versions are back, but %d website(s) still do not answer as before", h.Broken)
	}
}

// patchSet is every installed package from the same source as a named one, and the
// siblings (not named) among them.
func patchSet(installed map[string]instPkg, need []patchPackage) ([]instPkg, []string) {
	named := map[string]bool{}
	sources := map[string]bool{}
	for _, pk := range need {
		named[pk.Name] = true
		if s := installed[pk.Name].Source; s != "" {
			sources[s] = true
		}
	}
	var set []instPkg
	var siblings []string
	for _, p := range installed {
		if named[p.Name] || (p.Source != "" && sources[p.Source]) {
			set = append(set, p)
			if !named[p.Name] {
				siblings = append(siblings, p.Name)
			}
		}
	}
	sort.Slice(set, func(i, j int) bool { return set[i].Name < set[j].Name })
	sort.Strings(siblings)
	return set, siblings
}

// diffPkgs lists packages whose version changed, appeared or went away.
func diffPkgs(before, after map[string]instPkg) []pkgChange {
	out := []pkgChange{}
	if after == nil {
		return out
	}
	for n, b := range before {
		if a, ok := after[n]; !ok || a.Version != b.Version {
			out = append(out, pkgChange{Name: n, Before: b.Version, After: a.Version})
		}
	}
	for n, a := range after {
		if _, ok := before[n]; !ok {
			out = append(out, pkgChange{Name: n, After: a.Version})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > patchMaxChanged {
		out = out[:patchMaxChanged]
	}
	return out
}

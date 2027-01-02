// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// PHP security releases (servernest.io#286): which PHP on this server still needs a
// security fix, and "Update PHP now".
//
// php.security.status (changes no packages, but refreshes the package lists) reports, for each
// installed PHP branch (8.3, 8.4 ...):
//   - where it came from: "sury" (deb.sury.org or the ondrej/php PPA) or "remi" use the
//     PHP project's own version numbers, so the API compares them with php.net; "distro"
//     is the system's own PHP, whose security team backports fixes WITHOUT changing the
//     version number, so it is never judged by its version. For it, the package manager
//     is asked whether a pending SECURITY update exists (apt: a newer version from a
//     "-security" suite; dnf: "updateinfo --security"; zypper: a needed security patch that
//     names the branch's packages, see phpsec_suse.go).
//   - the installed version and the newest version offered in the same branch.
//
// php.security.update upgrades one branch's packages to the newest version the server's
// sources offer IN THAT BRANCH. Package names come from a fixed list built from the branch
// (php8.3-fpm, php83-php-fpm, php-fpm ...); a candidate from another branch is refused, so
// it can never jump versions. It runs through the security.patch engine (secpatch.go):
// restore point, simulation (nothing outside the PHP packages may change), PHP-FPM config
// test, "systemctl try-reload-or-restart" of that branch's PHP-FPM only (a reload where the
// unit supports one, else a restart), site checks and automatic undo.
//
// Fail closed (review of servernest.io#286): "security_update" is false only when the package
// manager can really say so. It is null (unknown) when the sources have no security suite, the
// lists could not be refreshed and are older than a day, or dnf's repositories carry no
// security advisories. A branch whose packages come from two families (php8.3-fpm next to
// php83-php-fpm) is reported as mixed and never updated.

const (
	phpSecMaxBranches = 10
	phpSecListsLimit  = 4 * time.Minute
	phpSecListsMaxAge = 24 * time.Hour
)

// phpBranchRe is a PHP branch as the API sends it: "8.3".
var phpBranchRe = regexp.MustCompile(`^[1-9][0-9]?\.[0-9]{1,2}$`)

// phpPkgBranchRe finds the branch in a versioned package name: php8.3-fpm, php83-php-fpm.
var (
	debPHPNameRe  = regexp.MustCompile(`^php([0-9])\.([0-9]+)-(fpm|cli|common)$`)
	remiPHPNameRe = regexp.MustCompile(`^php([0-9])([0-9])-php-(fpm|cli|common)$`)
	anyPHPNameRe  = regexp.MustCompile(`^php[0-9]?-(fpm|cli|common)$`) // php-fpm (EL, Fedora), php8-fpm (openSUSE)
	upstreamBrRe  = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.`)
	// Sury's own version forms, for an installed version no source lists any more:
	// 8.3.14-1+0~20241128.48+debian12~1.gbpf0f2fa (Debian), 8.3.14-1+ubuntu24.04.1+deb.sury.org+1 (PPA).
	suryVersionRe = regexp.MustCompile(`\+0~20[0-9]{6}\.[0-9]+\+debian[0-9]+~|deb\.sury\.org`)
)

// branchOfVersion is "8.3" for "8.3.14-1+deb12u1", or "".
func branchOfVersion(v string) string {
	m := upstreamBrRe.FindStringSubmatch(upstreamVersion(v) + ".")
	if m == nil {
		return ""
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return strconv.Itoa(a) + "." + strconv.Itoa(b)
}

// phpPkgBranch is the branch an installed PHP package belongs to, or "".
func phpPkgBranch(p instPkg) string {
	if m := debPHPNameRe.FindStringSubmatch(p.Name); m != nil {
		return m[1] + "." + m[2]
	}
	if m := remiPHPNameRe.FindStringSubmatch(p.Name); m != nil {
		return m[1] + "." + m[2]
	}
	if anyPHPNameRe.MatchString(p.Name) {
		return branchOfVersion(p.Version)
	}
	return ""
}

// phpFamily is the naming family of a PHP package: "deb" (php8.3-fpm), "remi" (php83-php-fpm)
// or "plain" (php-fpm, php8-fpm). Each family is a separate build with its own service.
func phpFamily(name string) string {
	switch {
	case debPHPNameRe.MatchString(name):
		return "deb"
	case remiPHPNameRe.MatchString(name):
		return "remi"
	}
	return "plain"
}

// mixedFamilies says whether one branch's packages come from more than one family.
func mixedFamilies(pkgs []instPkg) bool {
	for _, p := range pkgs {
		if phpFamily(p.Name) != phpFamily(pkgs[0].Name) {
			return true
		}
	}
	return false
}

// phpBranchPkgs are the installed packages of one branch, from the fixed list of names
// (fpm first, then cli, then common). Every name also passes security.patch's PHP list.
func phpBranchPkgs(installed map[string]instPkg, branch string) []instPkg {
	if !phpBranchRe.MatchString(branch) {
		return nil
	}
	compact := strings.ReplaceAll(branch, ".", "")
	major, _, _ := strings.Cut(branch, ".")
	var out []instPkg
	for _, kind := range []string{"fpm", "cli", "common"} {
		for _, name := range []string{"php" + branch + "-" + kind, "php" + compact + "-php-" + kind, "php-" + kind, "php" + major + "-" + kind} {
			p, ok := installed[name]
			if !ok || !patchSoftware["php"].MatchString(name) || phpPkgBranch(p) != branch {
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

// phpBranches lists the installed PHP branches, oldest first.
func phpBranches(installed map[string]instPkg) []string {
	seen := map[string]bool{}
	for _, p := range installed {
		if !patchSoftware["php"].MatchString(p.Name) {
			continue
		}
		if b := phpPkgBranch(p); b != "" && phpBranchRe.MatchString(b) {
			seen[b] = true
		}
	}
	out := make([]string, 0, len(seen))
	for b := range seen {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return versionLess(out[i], out[j]) })
	if len(out) > phpSecMaxBranches {
		out = out[:phpSecMaxBranches]
	}
	return out
}

// --- apt-cache policy ---

type aptSource struct {
	URL   string // "https://packages.sury.org/php" or "/var/lib/dpkg/status"
	Suite string // "bookworm-security/main"
}

type aptVersion struct {
	Version   string
	Installed bool
	Sources   []aptSource
}

// parseAptVersionTable reads the "Version table" of apt-cache policy for one package.
func parseAptVersionTable(out string) []aptVersion {
	var vs []aptVersion
	inTable := false
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if t == "Version table:" {
			inTable = true
			continue
		}
		if !inTable || t == "" {
			continue
		}
		f := strings.Fields(t)
		installed := false
		if f[0] == "***" {
			installed, f = true, f[1:]
		}
		// A version line is "<version> <priority>"; a source line is "<priority> <url> <suite> ..."
		// or "100 /var/lib/dpkg/status", whose second field is never a number.
		if len(f) == 2 && pkgVerRe.MatchString(f[0]) && isPriority(f[1]) {
			if len(vs) >= 50 {
				break
			}
			vs = append(vs, aptVersion{Version: f[0], Installed: installed})
			continue
		}
		if len(f) >= 2 && isPriority(f[0]) && len(vs) > 0 {
			src := aptSource{URL: f[1]}
			if len(f) >= 3 {
				src.Suite = f[2]
			}
			if cur := &vs[len(vs)-1]; len(cur.Sources) < 10 {
				cur.Sources = append(cur.Sources, src)
			}
		}
	}
	return vs
}

func isPriority(s string) bool {
	s = strings.TrimPrefix(s, "-")
	return s != "" && len(s) <= 5 && isDigits(s)
}

// suryURL says whether a source is the PHP maintainer's repository (deb.sury.org or the ondrej/php PPA).
func suryURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "packages.sury.org":
		return true
	case "ppa.launchpadcontent.net", "ppa.launchpad.net":
		return strings.HasPrefix(u.Path, "/ondrej/php")
	}
	return false
}

// securitySuite: Debian 11+ and Ubuntu use "<codename>-security"; Debian 10 and older "<codename>/updates".
func securitySuite(suite string) bool {
	first, _, _ := strings.Cut(suite, "/")
	return strings.HasSuffix(first, "-security") || strings.Contains(suite, "/updates/") || strings.HasSuffix(suite, "/updates")
}

// aptHasSecuritySuite says whether any source in the table is a security suite. Without one,
// "no security update waits" can't be known (fail closed: unknown, never up to date).
func aptHasSecuritySuite(table []aptVersion) bool {
	for _, v := range table {
		for _, s := range v.Sources {
			if securitySuite(s.Suite) && !suryURL(s.URL) {
				return true
			}
		}
	}
	return false
}

// aptListsStale says whether apt's package lists are older than a day (or unreadable).
func (e *AppEnv) aptListsStale() bool {
	fi, err := os.Stat(e.path("/var/lib/apt/lists"))
	return err != nil || time.Since(fi.ModTime()) > phpSecListsMaxAge
}

// aptOrigin works out where the installed version came from, and whether a newer version
// from a security suite waits (for the system's own PHP).
func aptOrigin(installed string, table []aptVersion) (origin string, security bool) {
	origin = ""
	for _, v := range table {
		if !v.Installed && v.Version != installed {
			continue
		}
		for _, s := range v.Sources {
			if suryURL(s.URL) {
				origin = "sury"
			} else if origin == "" && strings.Contains(s.URL, "://") {
				origin = "distro"
			}
		}
	}
	if origin == "" { // only in the dpkg status file: the version's own form tells
		origin = "distro"
		if suryVersionRe.MatchString(installed) {
			origin = "sury"
		}
	}
	for _, v := range table {
		if v.Installed || comparePkgVersion(false, v.Version, installed) <= 0 {
			continue
		}
		for _, s := range v.Sources {
			if securitySuite(s.Suite) && !suryURL(s.URL) {
				security = true
			}
		}
	}
	return origin, security
}

// aptVersionOrigin is the origin of one version in the table: sury when any of its sources is
// Sury or the ondrej PPA, distro when it has another source, "" when the version is not listed.
func aptVersionOrigin(version string, table []aptVersion) string {
	origin := ""
	for _, v := range table {
		if v.Version != version {
			continue
		}
		for _, s := range v.Sources {
			if suryURL(s.URL) {
				return "sury"
			}
			if strings.Contains(s.URL, "://") {
				origin = "distro"
			}
		}
	}
	return origin
}

// --- dnf and zypper ---

// rpmOrigin: Remi's packages carry "remi" in their release ("8.3.14-1.el9.remi").
func rpmOrigin(version string) string {
	if i := strings.LastIndexByte(version, '-'); i >= 0 && strings.Contains(strings.ToLower(version[i+1:]), "remi") {
		return "remi"
	}
	return "distro"
}

// dnfSecurityNames reads "dnf updateinfo list --security" (dnf 4 and 5 forms) and returns
// which of names have a pending security update.
func dnfSecurityNames(out string, names []string) map[string]bool {
	found := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		for _, f := range strings.Fields(l) {
			for _, n := range names {
				rest, ok := strings.CutPrefix(f, n+"-")
				if ok && rest != "" && isDigit(rest[0]) {
					found[n] = true
				}
			}
		}
	}
	return found
}

// --- php.security.status ---

type phpBranchStatus struct {
	Branch    string   `json:"branch"`
	Origin    string   `json:"origin"`              // sury | remi | distro
	Package   string   `json:"package"`             // the package the versions are read from (php8.3-fpm)
	Packages  []string `json:"packages"`            // the branch's installed packages from the fixed list
	Installed string   `json:"installed"`           // full package version
	Candidate string   `json:"candidate,omitempty"` // newest offered in the same branch, when newer than installed
	// CandidateOrigin is where the candidate comes from (sury | remi | distro). It can differ from
	// Origin: with Sury added, the system's own PHP is replaced by Sury's build of the same version.
	// The dashboard names it before and after "Update PHP now" (owner decision on servernest.io#286).
	CandidateOrigin string `json:"candidate_origin,omitempty"`
	// Mixed: the branch has packages of two families (see phpFamily). Nothing is judged or updated.
	Mixed    bool  `json:"mixed,omitempty"`
	Security *bool `json:"security_update"` // distro only: a pending security update; null for sury/remi or when unknown
}

type phpSecStatus struct {
	Manager  string            `json:"manager"` // apt | dnf | zypper
	Lists    string            `json:"lists"`   // fresh | cached (another package tool was busy, so the lists were not refreshed)
	Branches []phpBranchStatus `json:"branches"`
}

func (e *AppEnv) phpSecurityStatus(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	tool := e.patchTool()
	if tool == "" {
		return nil, errors.New("this server has no supported package tool")
	}
	installed, err := e.installedPkgs(ctx, tool)
	if err != nil {
		return nil, err
	}
	res := phpSecStatus{Manager: tool, Lists: "cached", Branches: []phpBranchStatus{}}
	branches := phpBranches(installed)
	if len(branches) == 0 {
		res.Lists = "fresh" // nothing to ask about
		return res, nil
	}
	lctx, cancel := context.WithTimeout(ctx, phpSecListsLimit)
	defer cancel()
	if e.pkgBusy(lctx) == "" {
		if err := e.refreshLists(lctx, tool); err == nil {
			res.Lists = "fresh"
		} else if !errors.Is(err, errPkgBusy) {
			return nil, err
		}
	}
	var dnfSec string
	var dnfSecOK bool
	if tool == "dnf" && res.Lists == "fresh" {
		// Repositories without security advisories (updateinfo) list nothing at all, even for
		// installed packages; then "nothing pending" proves nothing, so it stays unknown.
		all, aerr := e.runLarge(ctx, "dnf", "-q", "updateinfo", "list", "--all", "--security")
		if aerr == nil && strings.TrimSpace(all) != "" {
			out, err := e.runLarge(ctx, "dnf", "-q", "updateinfo", "list", "--security")
			dnfSec, dnfSecOK = out, err == nil
		}
	}
	// Lists not refreshed (another tool held the lock): apt's may still be recent; dnf and
	// zypper give no cheap age, so their answer is unknown.
	aptFresh := res.Lists == "fresh" || (tool == "apt" && !e.aptListsStale())
	var zyp zypSecurity
	var zypOK bool
	if tool == "zypper" && res.Lists == "fresh" {
		zyp, zypOK = e.zypperSecurity(ctx) // phpsec_suse.go (servernest.io#293)
	}
	for _, b := range branches {
		pkgs := phpBranchPkgs(installed, b)
		if len(pkgs) == 0 {
			continue
		}
		lead := pkgs[0]
		st := phpBranchStatus{Branch: b, Package: lead.Name, Installed: lead.Version, Packages: make([]string, 0, len(pkgs))}
		for _, p := range pkgs {
			st.Packages = append(st.Packages, p.Name)
		}
		if mixedFamilies(pkgs) {
			st.Mixed, st.Origin = true, "distro"
			res.Branches = append(res.Branches, st)
			continue
		}
		var cand, candOrigin string
		switch tool {
		case "apt":
			out, err := e.Run(ctx, "apt-cache", "policy", "--", lead.Name)
			if err != nil {
				return nil, fmt.Errorf("could not read the versions offered: %s", scrubPkgText(lastLine(out, err)))
			}
			_, c := aptPolicy(out)
			if pkgVerRe.MatchString(c) {
				cand = c
			}
			table := parseAptVersionTable(out)
			origin, sec := aptOrigin(lead.Version, table)
			st.Origin = origin
			if cand != "" {
				candOrigin = aptVersionOrigin(cand, table)
			}
			// A pending security version is evidence on its own (the installed version is read
			// from dpkg now). "None pending" needs fresh lists that include a security suite.
			if origin == "distro" && (sec || (aptFresh && aptHasSecuritySuite(table))) {
				st.Security = &sec
			}
		default:
			st.Origin = rpmOrigin(lead.Version)
			if c, err := e.offered(ctx, tool, lead.Name); err == nil {
				cand = c
				candOrigin = rpmOrigin(c)
			}
			if st.Origin == "distro" {
				switch {
				case tool == "dnf" && dnfSecOK:
					sec := len(dnfSecurityNames(dnfSec, st.Packages)) > 0
					st.Security = &sec
				case tool == "zypper" && zypOK:
					// The search lists the installed version too: only a newer one needs explaining.
					newer := ""
					if cand != "" && comparePkgVersion(true, cand, lead.Version) > 0 {
						newer = cand
					}
					st.Security = zypperBranchSecurity(zyp, pkgs, newer)
				}
			}
		}
		if cand != "" && branchOfVersion(cand) == b && comparePkgVersion(tool != "apt", cand, lead.Version) > 0 {
			st.Candidate = cand
			st.CandidateOrigin = candOrigin
		}
		res.Branches = append(res.Branches, st)
	}
	return res, nil
}

// --- php.security.update ---

type phpUpdateOutcome struct {
	Branch string `json:"branch"`
	*patchOutcome
}

func (e *AppEnv) phpSecurityUpdate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Branch string `json:"branch"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !phpBranchRe.MatchString(p.Branch) {
		return nil, errors.New("invalid PHP version")
	}
	tool := e.patchTool()
	if tool == "" {
		return nil, errors.New("this server has no supported package tool")
	}
	started := time.Now()
	o := e.phpUpdate(ctx, tool, p.Branch)
	o.Seconds = int(time.Since(started) / time.Second)
	return phpUpdateOutcome{Branch: p.Branch, patchOutcome: o}, nil
}

func (e *AppEnv) phpUpdate(ctx context.Context, tool, branch string) *patchOutcome {
	rpm := tool != "apt"
	o := &patchOutcome{Manager: tool, Software: "php", Packages: []patchPkgResult{}, Changed: []pkgChange{}}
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
	installed, err := e.installedPkgs(ctx, tool)
	if err != nil {
		return stop("not_started", "read_failed", err)
	}
	pkgs := phpBranchPkgs(installed, branch)
	if len(pkgs) == 0 {
		return stop("not_started", "not_installed", fmt.Errorf("PHP %s is not installed on this server", branch))
	}
	if mixedFamilies(pkgs) {
		return stop("not_started", "mixed_sources", fmt.Errorf("PHP %s is installed from two different package sets, so nothing was changed", branch))
	}
	prep, cancel := context.WithTimeout(ctx, phpSecListsLimit)
	defer cancel()
	if err := e.refreshLists(prep, tool); err != nil {
		if errors.Is(err, errPkgBusy) {
			return stop("busy", "locked", err)
		}
		return stop("not_started", "lists_failed", err)
	}
	var want []patchPackage
	for _, pk := range pkgs {
		cand, err := e.offered(prep, tool, pk.Name)
		if err != nil {
			return stop("not_started", "lists_failed", err)
		}
		if cand == "" || comparePkgVersion(rpm, cand, pk.Version) <= 0 {
			continue
		}
		// Never another branch: a candidate from 8.4 for an 8.3 package stops everything.
		if branchOfVersion(cand) != branch {
			return stop("not_started", "other_branch", fmt.Errorf("the newest %s offered is not PHP %s, so nothing was changed", pk.Name, branch))
		}
		want = append(want, patchPackage{Name: pk.Name, Fixed: cand, Compare: "package"})
	}
	if len(want) == 0 {
		for _, pk := range pkgs {
			o.Packages = append(o.Packages, patchPkgResult{Name: pk.Name, Before: pk.Version, After: pk.Version, Fixed: pk.Version, Status: "already_fixed"})
		}
		return stop("not_available", "no_newer", fmt.Errorf("no newer PHP %s package is offered by this server's package sources yet", branch))
	}
	unit, bin := phpFpmFor(pkgs, branch)
	return e.patch(ctx, tool, patchPayload{Software: "php", Packages: want}, patchOpts{
		listsFresh: true,
		units:      []string{unit},
		reload:     true,
		configTest: []string{bin, "-t"},
		branch:     branch,
	})
}

// phpFpmFor is the PHP-FPM service and program of a branch, read from its package names
// (not from how ServerNest would have installed it: the PHP may be the system's own).
func phpFpmFor(pkgs []instPkg, branch string) (unit, bin string) {
	name := ""
	if len(pkgs) > 0 {
		name = pkgs[0].Name
	}
	compact := strings.ReplaceAll(branch, ".", "")
	switch {
	case debPHPNameRe.MatchString(name):
		return "php" + branch + "-fpm.service", "php-fpm" + branch
	case remiPHPNameRe.MatchString(name):
		return "php" + compact + "-php-fpm.service", "/opt/remi/php" + compact + "/root/usr/sbin/php-fpm"
	default: // php-fpm (Red Hat family, Fedora), php8-fpm (openSUSE)
		return "php-fpm.service", "php-fpm"
	}
}

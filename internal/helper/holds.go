// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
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
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Package holds (servernest.io#478): keep one package at its version while everything else keeps
// updating.
//
//   - Debian and Ubuntu: "apt-mark hold". apt and unattended-upgrades skip held packages.
//   - Red Hat family: "dnf versionlock". The plugin (python3-dnf-plugin-versionlock) comes from the
//     system's own repositories, the same way auditd is installed; dnf-automatic honours the lock.
//   - openSUSE: "zypper addlock".
//
// packages.hold.set takes the full list ({"holds":["mariadb-server"]}); the API works out expiry and
// sends a new list when a hold ends. The helper keeps its own list of what IT held (holds.json in its
// state folder) and only ever releases those; holds made by someone else are reported read only and
// are never taken over. The servernest-agent package is never held, so the agent can still update
// itself. Names are checked with one anchored pattern, at most 20, and must be installed.
//
// autoupdates.status reports every held package (ours and others) with its installed version, the
// newer version the sources offer and whether that is a security fix (true, false or unknown).

const (
	holdMax        = 20
	holdAgentPkg   = "servernest-agent"
	holdPlugin     = "python3-dnf-plugin-versionlock"
	holdReportMax  = 50               // held packages reported, ours first
	holdFileMax    = 1 << 20          // lock files read at most this much
	holdReportTime = 35 * time.Second // status budget for versions and security fixes
	dnfLockList    = "/etc/dnf/plugins/versionlock.list"
	dnf5LockList   = "/etc/dnf/versionlock.toml"
	zyppLocksFile  = "/etc/zypp/locks"
	holdStateName  = "holds.json"
	holdStateMax   = 64 << 10
)

// holdNameRe is the package name a customer may hold. The same pattern is in the API (PackageHolds::NAME)
// and the signer (validHoldPayload). It can't start with "-", so it is never read as an option.
var holdNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,99}$`)

// holdOtherRe is a name held outside ServerNest, only ever shown (rpm names may have capitals and "_").
var holdOtherRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,99}$`)

type holdPayload struct {
	Holds []string `json:"holds"`
}

// parseHoldNames checks a packages.hold.set list. Anything unexpected is refused, nothing is changed.
func parseHoldNames(names []string) ([]string, error) {
	if names == nil {
		return nil, errors.New("invalid options for this action")
	}
	if len(names) > holdMax {
		return nil, fmt.Errorf("at most %d packages can be held on one server", holdMax)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if !holdNameRe.MatchString(n) {
			return nil, errors.New("that is not a valid package name")
		}
		if n == holdAgentPkg {
			return nil, errors.New("the servernest-agent package can't be held, so the agent can still update itself")
		}
		if seen[n] {
			return nil, errors.New("a package is listed twice")
		}
		seen[n] = true
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

// --- Holds made by anyone (what the package tool itself says) ---

// parseAptShowhold reads "apt-mark showhold": one name per line, "name:arch" for another architecture.
func parseAptShowhold(out string) []string {
	var names []string
	for _, l := range strings.Split(out, "\n") {
		n, _, _ := strings.Cut(strings.TrimSpace(l), ":")
		if holdOtherRe.MatchString(n) && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// rpmNameOf turns a versionlock entry "mariadb-server-3:10.5.22-1.el9.*" into "mariadb-server".
func rpmNameOf(s string) string {
	for range 2 {
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	if !holdOtherRe.MatchString(s) {
		return ""
	}
	return s
}

// parseDnfLockList reads dnf 4's versionlock.list. Lines starting with "!" are excludes, not locks.
func parseDnfLockList(content string) []string {
	var names []string
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "!") {
			continue
		}
		if n := rpmNameOf(l); n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// parseDnf5LockList reads dnf 5's versionlock.toml: name = "pkg" inside [[packages]].
func parseDnf5LockList(content string) []string {
	var names []string
	in := false
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			in = l == "[[packages]]"
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !in || !ok || strings.TrimSpace(k) != "name" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			continue
		}
		if n := v[1 : len(v)-1]; holdOtherRe.MatchString(n) && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// parseZyppLocks reads /etc/zypp/locks: blocks of "key: value" lines split by blank lines. Only
// package locks on one exact name count; a pattern such as "php*" is not a package name.
func parseZyppLocks(content string) []string {
	var names []string
	flush := func(b map[string]string) {
		if t, ok := b["type"]; ok && t != "package" {
			return
		}
		if n := b["solvable_name"]; holdOtherRe.MatchString(n) && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	block := map[string]string{}
	for _, l := range strings.Split(content+"\n", "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			if len(block) > 0 {
				flush(block)
				block = map[string]string{}
			}
			continue
		}
		if strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok {
			block[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return names
}

// readSmall reads a root-owned config file without following a symlink, at most holdFileMax bytes.
func (e *AppEnv) readSmall(p string) (string, error) {
	f, err := os.OpenFile(e.path(p), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, holdFileMax))
	return string(b), err
}

// heldNow lists every package the package tool holds now, whoever held it.
func (e *AppEnv) heldNow(ctx context.Context, tool string) ([]string, error) {
	switch tool {
	case "apt":
		out, err := e.Run(ctx, "apt-mark", "showhold")
		if err != nil {
			return nil, fmt.Errorf("could not read the held packages: %s", scrubPkgText(lastLine(out, err)))
		}
		return parseAptShowhold(out), nil
	case "dnf":
		var names []string
		for _, f := range []struct {
			path  string
			parse func(string) []string
		}{{dnfLockList, parseDnfLockList}, {dnf5LockList, parseDnf5LockList}} {
			c, err := e.readSmall(f.path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, errors.New("could not read the version locks")
			}
			for _, n := range f.parse(c) {
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
		}
		return names, nil
	case "zypper":
		c, err := e.readSmall(zyppLocksFile)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, errors.New("could not read the package locks")
		}
		return parseZyppLocks(c), nil
	}
	return nil, errors.New("this server has no supported package tool")
}

// --- Our own list ---

func (e *AppEnv) holdStateFile() string { return filepath.Join(e.StateDir, holdStateName) }

// holdsOurs is the list of packages ServerNest held. A damaged file counts as empty for holding, but
// is never overwritten blindly: the caller re-reads what is held before saving.
func (e *AppEnv) holdsOurs() []string {
	b, err := os.ReadFile(e.holdStateFile())
	if err != nil || len(b) > holdStateMax {
		return nil
	}
	var v struct {
		Held []string `json:"held"`
	}
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	var out []string
	for _, n := range v.Held {
		if holdNameRe.MatchString(n) && n != holdAgentPkg && !slices.Contains(out, n) && len(out) < holdMax {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (e *AppEnv) saveHolds(names []string) error {
	if names == nil {
		names = []string{}
	}
	slices.Sort(names)
	b, err := json.Marshal(map[string]any{"held": names})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(e.holdStateFile(), string(b), 0o600)
}

// --- Changing holds ---

// versionlockReady makes sure dnf can lock versions, installing the plugin from the system's own
// repositories when it is missing (dnf 5 has the command built in).
func (e *AppEnv) versionlockReady(ctx context.Context) error {
	if _, err := e.Run(ctx, "dnf", "-q", "versionlock", "list"); err == nil {
		return nil
	}
	if out, err := e.Run(ctx, "systemd-run", "--wait", "--collect", "--quiet", "--", "dnf", "install", "-y", "--setopt=install_weak_deps=False", holdPlugin); err != nil {
		return fmt.Errorf("couldn't install the version lock tool: %s", scrubPkgText(lastLine(out, err)))
	}
	if out, err := e.Run(ctx, "dnf", "-q", "versionlock", "list"); err != nil {
		return fmt.Errorf("couldn't install the version lock tool: %s", scrubPkgText(lastLine(out, err)))
	}
	return nil
}

// holdCmd is the fixed command that holds (on) or releases (off) names. Names passed the anchored
// pattern, so none starts with "-"; the "--" is there as well, except for dnf: dnf 5 refuses "--"
// after "versionlock add/delete" ("Unknown argument"), so there the pattern alone keeps names from
// being read as options.
func holdCmd(tool string, on bool, names []string) (string, []string) {
	switch tool {
	case "apt":
		verb := "unhold"
		if on {
			verb = "hold"
		}
		return "apt-mark", append([]string{verb, "--"}, names...)
	case "dnf":
		verb := "delete"
		if on {
			verb = "add"
		}
		return "dnf", append([]string{"-q", "versionlock", verb}, names...)
	case "zypper":
		verb := "removelock"
		if on {
			verb = "addlock"
		}
		return "zypper", append([]string{"--non-interactive", verb, "--"}, names...)
	}
	return "", nil
}

func (e *AppEnv) holdSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p holdPayload
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	want, err := parseHoldNames(p.Holds)
	if err != nil {
		return nil, err
	}
	tool := e.patchTool()
	if tool == "" {
		return nil, errors.New("this server has no supported package tool")
	}
	if why := e.pkgBusy(ctx); why != "" {
		return nil, fmt.Errorf("%s, so nothing was changed. Try again in a few minutes", why)
	}
	ours := e.holdsOurs()
	held, err := e.heldNow(ctx, tool)
	if err != nil {
		return nil, err
	}
	// A hold of ours that someone removed by hand is no longer ours to release.
	ours = slices.DeleteFunc(ours, func(n string) bool { return !slices.Contains(held, n) })
	var add, remove []string
	for _, n := range want {
		if !slices.Contains(ours, n) {
			add = append(add, n)
		}
	}
	for _, n := range ours {
		if !slices.Contains(want, n) {
			remove = append(remove, n)
		}
	}
	if len(add) > 0 {
		installed, err := e.installedPkgs(ctx, tool)
		if err != nil {
			return nil, err
		}
		for _, n := range add {
			if slices.Contains(held, n) {
				return nil, fmt.Errorf("%s is already held on the server outside ServerNest, so it was left as it is", n)
			}
			if _, ok := installed[n]; !ok {
				return nil, fmt.Errorf("that package isn't installed on this server: %s", n)
			}
		}
	}
	if len(add) > 0 && tool == "dnf" {
		if err := e.versionlockReady(ctx); err != nil {
			return nil, err
		}
	}
	// Releases first, then holds. Whatever happens, our list is then rebuilt from what the tool
	// really holds, so a failure halfway never loses track of a hold we made.
	var runErr error
	for _, step := range []struct {
		on    bool
		names []string
	}{{false, remove}, {true, add}} {
		if len(step.names) == 0 || runErr != nil {
			continue
		}
		name, args := holdCmd(tool, step.on, step.names)
		if out, err := e.Run(ctx, name, args...); err != nil {
			what := "release"
			if step.on {
				what = "hold"
			}
			runErr = fmt.Errorf("could not %s %s: %s", what, strings.Join(step.names, ", "), scrubPkgText(lastLine(out, err)))
		}
	}
	now, err := e.heldNow(ctx, tool)
	next := append(slices.Clone(ours), add...)
	if err == nil {
		next = slices.DeleteFunc(next, func(n string) bool { return !slices.Contains(now, n) })
	}
	if err := e.saveHolds(next); err != nil {
		return nil, fmt.Errorf("could not save the list of held packages: %w", err)
	}
	if runErr != nil {
		return nil, runErr
	}
	if err == nil {
		for _, n := range add {
			if !slices.Contains(now, n) {
				return nil, fmt.Errorf("the package tool did not hold %s", n)
			}
		}
	}
	// openSUSE: a service written by an older agent still runs plain "zypper patch", which stops at the
	// first patch that touches a held package (servernest.io#484). Write the current one.
	if tool == "zypper" {
		if _, err := os.Stat(e.path(zypperSvcPath)); err == nil {
			_ = e.zypperAutoApply(ctx, e.auSaved())
		}
	}
	// Always a list, also when nothing is held any more: the API reads "held": null as "no usable
	// answer" and would keep a hold that was just released (servernest.io lab test of 0.49.0).
	list := e.holdsOurs()
	if list == nil {
		list = []string{}
	}
	return map[string]any{"held": list, "holds": e.holdReport(ctx, tool)}, nil
}

// --- Reporting ---

type holdItem struct {
	Name      string `json:"name"`
	Ours      bool   `json:"ours"`
	Installed string `json:"installed"`
	Newer     string `json:"newer,omitempty"`
	Security  *bool  `json:"security"` // a newer version that fixes a security problem; null when unknown
}

// holdReport lists every held package, ours first, with versions and whether a security fix waits.
// It never fails: what can't be read is left empty or unknown.
func (e *AppEnv) holdReport(ctx context.Context, tool string) []holdItem {
	items := []holdItem{}
	if tool == "" {
		return items
	}
	ctx, cancel := context.WithTimeout(ctx, holdReportTime)
	defer cancel()
	held, err := e.heldNow(ctx, tool)
	if err != nil {
		return items
	}
	ours := e.holdsOurs()
	var names []string
	for _, n := range ours {
		if slices.Contains(held, n) {
			names = append(names, n)
		}
	}
	for _, n := range held {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if len(names) > holdReportMax {
		names = names[:holdReportMax]
	}
	if len(names) == 0 {
		return items
	}
	installed, _ := e.installedPkgs(ctx, tool)
	var dnfSec map[string]bool
	dnfSecOK := false
	var zyp zypSecurity
	zypOK := false
	switch tool {
	case "dnf":
		// The lock hides newer versions from dnf, so these reads leave the plugin out (dnf 4). Without
		// security advisories in the sources, "nothing pending" proves nothing: unknown.
		all, aerr := e.runLarge(ctx, "dnf", "-q", "--disableplugin=versionlock", "updateinfo", "list", "--all", "--security")
		if aerr == nil && strings.TrimSpace(all) != "" {
			out, err := e.runLarge(ctx, "dnf", "-q", "--disableplugin=versionlock", "updateinfo", "list", "--security")
			if err == nil {
				dnfSec, dnfSecOK = dnfSecurityNames(out, names), true
			}
		}
	case "zypper":
		zyp, zypOK = e.zypperSecurity(ctx)
	}
	aptFresh := tool == "apt" && !e.aptListsStale()
	for _, n := range names {
		it := holdItem{Name: n, Ours: slices.Contains(ours, n)}
		p, isInstalled := installed[n]
		if isInstalled {
			it.Installed = p.Version
		}
		if ctx.Err() != nil || !isInstalled {
			items = append(items, it)
			continue
		}
		switch tool {
		case "apt":
			out, err := e.Run(ctx, "apt-cache", "policy", "--", n)
			if err != nil {
				break
			}
			_, cand := aptPolicy(out)
			if pkgVerRe.MatchString(cand) && comparePkgVersion(false, cand, p.Version) > 0 {
				it.Newer = cand
			}
			table := parseAptVersionTable(out)
			_, sec := aptOrigin(p.Version, table)
			if sec || (aptFresh && aptHasSecuritySuite(table)) {
				it.Security = &sec
			}
		case "dnf":
			out, err := e.Run(ctx, "dnf", "-q", "--disableplugin=versionlock", "repoquery", "--latest-limit=1", "--qf", `%{epoch}:%{version}-%{release}\n`, "--", n)
			if err == nil {
				if c := newestVersion(true, strings.Split(out, "\n")); c != "" && comparePkgVersion(true, c, p.Version) > 0 {
					it.Newer = c
				}
			}
			if dnfSecOK {
				sec := dnfSec[n]
				it.Security = &sec
			}
		case "zypper":
			if c, err := e.offered(ctx, tool, n); err == nil && c != "" && comparePkgVersion(true, c, p.Version) > 0 {
				it.Newer = c
			}
			if zypOK {
				it.Security = zypperBranchSecurity(zyp, []instPkg{p}, it.Newer)
			}
		}
		if it.Newer == "" && it.Security != nil && *it.Security {
			it.Security = nil // a fix we can't name a version for: unknown, never a false "all fine"
		}
		items = append(items, it)
	}
	return items
}

// holdStatus adds the held packages to autoupdates.status.
func (e *AppEnv) holdStatus(ctx context.Context, res map[string]any) map[string]any {
	res["holds"] = e.holdReport(ctx, e.patchTool())
	return res
}

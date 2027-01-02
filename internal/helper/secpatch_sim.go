// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Before an urgent security fix changes anything, the package tool simulates it. The fix only
// goes ahead when every package it would touch is in the restore set (so the undo can put it
// back) and nothing would be removed (servernest.io#177, review of app PR #91).

// pkgPlan is what a simulated upgrade would do: package name → "upgrade", "install" or "remove".
type pkgPlan map[string]string

var archWords = map[string]bool{"x86_64": true, "noarch": true, "aarch64": true, "i686": true, "i386": true, "ppc64le": true, "s390x": true, "src": true}

// parseAptSimulation reads `apt-get -s` output: "Inst name [old] (new ...)", "Remv name [old]".
func parseAptSimulation(out string) pkgPlan {
	plan := pkgPlan{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !pkgNameRe.MatchString(f[1]) {
			continue
		}
		switch f[0] {
		case "Inst":
			if len(f) > 2 && strings.HasPrefix(f[2], "[") {
				plan[f[1]] = "upgrade"
			} else {
				plan[f[1]] = "install"
			}
		case "Remv", "Purg":
			plan[f[1]] = "remove"
		}
	}
	return plan
}

// parseDnfSimulation reads the transaction table that `dnf --assumeno` prints (dnf 4 and dnf 5).
// Section headers ("Upgrading:", "Installing dependencies:", "Removing:") are not indented;
// package lines are. dnf 5's "replacing ..." lines and dnf 4's wrapped lines are skipped.
func parseDnfSimulation(out string) pkgPlan {
	plan := pkgPlan{}
	kind := ""
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if !strings.HasPrefix(l, " ") {
			h := strings.ToLower(t)
			switch {
			case !strings.HasSuffix(t, ":"):
				kind = "" // "Transaction Summary", "Dependencies resolved.", table borders...
			case strings.Contains(h, "remov"), strings.Contains(h, "obsolet"), strings.Contains(h, "downgrad"), strings.Contains(h, "erasing"):
				kind = "remove"
			case strings.Contains(h, "upgrad"):
				kind = "upgrade"
			case strings.Contains(h, "install"):
				kind = "install"
			default:
				kind = "other"
			}
			continue
		}
		f := strings.Fields(t)
		if kind == "" || len(f) == 0 || f[0] == "replacing" || archWords[f[0]] || !pkgNameRe.MatchString(f[0]) {
			continue
		}
		if kind == "other" {
			plan[f[0]] = "remove" // a section we don't know: treat as the worst case
			continue
		}
		plan[f[0]] = kind
	}
	return plan
}

// parseZypperSimulation reads `zypper --xmlout install --dry-run`: <to-upgrade>, <to-install>,
// <to-remove>, <to-downgrade> ... with <solvable name="..."/> inside.
func parseZypperSimulation(out string) (pkgPlan, error) {
	plan := pkgPlan{}
	d := xml.NewDecoder(strings.NewReader(out))
	section := ""
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return plan, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch name := t.Name.Local; {
			case strings.HasPrefix(name, "to-"):
				section = name
			case name == "solvable" && section != "":
				var n string
				for _, a := range t.Attr {
					if a.Name.Local == "name" {
						n = a.Value
					}
				}
				if !pkgNameRe.MatchString(n) {
					continue
				}
				switch section {
				case "to-upgrade":
					plan[n] = "upgrade"
				case "to-install":
					plan[n] = "install"
				case "to-reinstall":
					// same version again: nothing changes
				default: // to-remove, to-downgrade, to-change-arch, to-change-vendor ...
					plan[n] = "remove"
				}
			}
		case xml.EndElement:
			if strings.HasPrefix(t.Name.Local, "to-") {
				section = ""
			}
		}
	}
}

// simulateUpgrade asks the package tool what the upgrade would change, without changing anything.
func (e *AppEnv) simulateUpgrade(ctx context.Context, tool string, pinned map[string]string, rest []string) (pkgPlan, error) {
	cmd := upgradeCommand(tool, pinned, rest)
	var out string
	var err error
	switch tool {
	case "apt":
		// apt-get -s: same command, simulated. No lock is taken.
		args := append([]string{"-s"}, cmd[1:]...)
		out, err = e.runLarge(ctx, "apt-get", args...)
		if err != nil {
			return nil, fmt.Errorf("the update could not be checked first: %s", scrubPkgText(lastLine(out, err)))
		}
		return parseAptSimulation(out), nil
	case "dnf":
		// --assumeno answers "no" at the end, so dnf prints the plan and stops (exit code 1).
		args := []string{"--assumeno"}
		for _, a := range cmd[1:] {
			if a != "-q" && a != "-y" { // the plan must be printed in full
				args = append(args, a)
			}
		}
		out, _ = e.runLarge(ctx, "dnf", args...)
		if !strings.Contains(out, "Transaction Summary") && !strings.Contains(strings.ToLower(out), "transaction summary") {
			if strings.Contains(out, "Nothing to do") {
				return pkgPlan{}, nil
			}
			return nil, fmt.Errorf("the update could not be checked first: %s", scrubPkgText(lastLine(out, nil)))
		}
		return parseDnfSimulation(out), nil
	default:
		args := append([]string{"--non-interactive", "--xmlout"}, cmd[2:]...) // cmd[1] is --non-interactive
		args = insertAfter(args, "install", "--dry-run")
		out, err = e.runLarge(ctx, "zypper", args...)
		if err != nil {
			return nil, fmt.Errorf("the update could not be checked first: %s", scrubPkgText(lastLine(out, err)))
		}
		return parseZypperSimulation(out)
	}
}

func insertAfter(args []string, after, add string) []string {
	for i, a := range args {
		if a == after {
			out := append([]string{}, args[:i+1]...)
			out = append(out, add)
			return append(out, args[i+1:]...)
		}
	}
	return args
}

// outsideSet lists what the plan would remove, or change outside the restore set. Sorted, at most 5.
func outsideSet(plan pkgPlan, set []instPkg) []string {
	in := map[string]bool{}
	for _, p := range set {
		in[p.Name] = true
	}
	var bad []string
	for n, k := range plan {
		if k == "remove" || !in[n] {
			bad = append(bad, n)
		}
	}
	sort.Strings(bad)
	if len(bad) > 5 {
		bad = append(bad[:5], "...")
	}
	return bad
}

// changedOutside lists changes (from diffPkgs) to packages that are not in the restore set.
func changedOutside(changed []pkgChange, set []instPkg) []string {
	in := map[string]bool{}
	for _, p := range set {
		in[p.Name] = true
	}
	var bad []string
	for _, c := range changed {
		if !in[c.Name] {
			bad = append(bad, c.Name)
		}
	}
	if len(bad) > 5 {
		bad = append(bad[:5], "...")
	}
	return bad
}

var (
	pkgNameRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,99}$`)
	anyURLRe    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s'"<>]+`)
	ipv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`)
	ipv6Re      = regexp.MustCompile(`\[?\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}\b\]?(?::\d+)?`)
	resolveRe   = regexp.MustCompile(`(?i)(resolv(?:e|ing)(?: host)?:?\s*'?)[^\s']+`)
	hostWordsRe = regexp.MustCompile(`(?i)\b((?:host|server|mirror|repository|repo)\s+'?)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
)

// scrubPkgText cleans text from package tools before it leaves the server: no secrets, no web
// addresses (repository links can carry logins or private hosts), no IP addresses or host names.
func scrubPkgText(s string) string {
	s = scrubSecrets(scrubSecret(s))
	s = anyURLRe.ReplaceAllString(s, "[address]")
	s = ipv4Re.ReplaceAllString(s, "[address]")
	s = ipv6Re.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") >= 2 && strings.ContainsAny(m, "abcdefABCDEF:") && !strings.Contains(m, ".") {
			return "[address]"
		}
		return m
	})
	s = resolveRe.ReplaceAllString(s, "${1}[address]")
	s = hostWordsRe.ReplaceAllString(s, "${1}[address]")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

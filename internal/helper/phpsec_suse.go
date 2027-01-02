// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"
)

// PHP security status on openSUSE (servernest.io#293). The system's own PHP is judged by
// zypper's patches, never by its version number, and only with proof per package:
//
//  1. "zypper --xmlout list-patches --category security" lists the needed patches. In the
//     lab (Leap 16.0) the XML also held needed "recommended" patches, so the category is
//     read from each patch, not trusted from the filter.
//  2. "zypper info -t patch -- NAME ..." lists the packages each patch updates ("Conflicts":
//     php8-fpm.x86_64 < 8.4.27-160000.1.1). A patch counts for a PHP branch only when it
//     names one of that branch's installed packages at a newer version. Summaries are not
//     used: "Security update for php-composer2" is not about PHP itself.
//
// Fail closed: "no security update" needs fresh lists, no expired repository, every needed
// security patch read in full (the Conflicts count must match), and either nothing newer
// offered for the branch or the newer package explained by a needed non-security patch.
// Anything else is unknown. Repositories without patches (Tumbleweed, third-party PHP
// repositories) therefore stay unknown whenever a newer package is offered.

const (
	zypInfoBatch    = 8  // patches per "zypper info" call (php8 patches list about 270 packages)
	zypInfoMaxNames = 40 // needed patches read at most; more means "not complete"
)

var (
	zypPatchNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:+-]{0,127}$`)
	// A Conflicts entry: "php8-fpm.x86_64 < 8.4.27-160000.1.1", "srcpackage:php8 < 8.2.30-150600.3.25.1".
	zypConflictRe = regexp.MustCompile(`^\s+(?:([a-z]+):)?([A-Za-z0-9_][A-Za-z0-9_+.-]{0,127}) (<|<=|=|>=|>) ([0-9][0-9A-Za-z.+~:_-]{0,99})$`)
	zypCountRe    = regexp.MustCompile(`^\[([0-9]{1,6})\]$`)
	zypArches     = map[string]bool{"x86_64": true, "noarch": true, "aarch64": true, "ppc64le": true, "s390x": true,
		"i586": true, "i686": true, "armv7hl": true, "riscv64": true, "src": true, "nosrc": true}
	zypPHPRe = regexp.MustCompile(`(?i)php`)
)

// zypPatch is one needed patch from "zypper --xmlout list-patches".
type zypPatch struct {
	Name, Category, Summary string
}

// zypPatchList is what list-patches said. Stale: a repository's metadata expired or is
// outdated, or zypper reported an error, so "nothing needed" proves nothing.
type zypPatchList struct {
	Needed []zypPatch
	Stale  bool
}

// parseZypperPatches reads "zypper --xmlout list-patches". ok is false unless the whole
// stream was read (a cut-off or broken answer proves nothing).
func parseZypperPatches(out string) (zypPatchList, bool) {
	var res zypPatchList
	start := strings.Index(out, "<stream>")
	if start < 0 {
		return res, false
	}
	dec := xml.NewDecoder(strings.NewReader(out[start:]))
	dec.Strict = true
	var cur *zypPatch
	var text strings.Builder
	inMsg, inSummary := "", false
	for n := 0; n < 400000; n++ {
		tok, err := dec.Token()
		if err != nil {
			return res, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "message":
				inMsg = "info"
				for _, a := range t.Attr {
					if a.Name.Local == "type" {
						inMsg = a.Value
					}
				}
				text.Reset()
			case "update":
				attr := map[string]string{}
				for _, a := range t.Attr {
					attr[a.Name.Local] = a.Value
				}
				cur = nil
				if attr["kind"] == "patch" && attr["status"] == "needed" {
					cur = &zypPatch{Name: attr["name"], Category: attr["category"]}
				}
			case "summary":
				inSummary = cur != nil
				text.Reset()
			}
		case xml.CharData:
			if (inMsg != "" || inSummary) && text.Len() < 1000 {
				text.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "message":
				msg := strings.ToLower(text.String())
				if inMsg == "error" || (inMsg == "warning" && (strings.Contains(msg, "expired") || strings.Contains(msg, "outdated"))) {
					res.Stale = true
				}
				inMsg = ""
			case "summary":
				if inSummary {
					cur.Summary = strings.TrimSpace(text.String())
				}
				inSummary = false
			case "update":
				if cur != nil {
					res.Needed = append(res.Needed, *cur)
					if len(res.Needed) > 5000 {
						return res, false
					}
				}
				cur = nil
			case "stream":
				return res, true
			}
		}
	}
	return res, false
}

// zypConflict is one package a patch updates: installed versions below Version need it.
type zypConflict struct {
	Name, Op, Version string
}

// zypPatchInfo is one patch as "zypper info -t patch" describes it.
type zypPatchInfo struct {
	Status, Category string
	Conflicts        []zypConflict
}

// parseZypperPatchInfo reads "zypper -q info -t patch -- NAME ...". A patch is only kept when
// its Conflicts list is complete: the number of entries must match zypper's own count, so a
// cut-off answer can't hide a package. zypper prints a single entry on the Conflicts line itself.
func parseZypperPatchInfo(out string) map[string]zypPatchInfo {
	res := map[string]zypPatchInfo{}
	var name string
	var cur zypPatchInfo
	want, got := -1, 0
	inConf, bad := false, false
	finish := func() {
		if name != "" && !bad && want >= 0 && got == want {
			res[name] = cur
		}
		name, cur, want, got, inConf, bad = "", zypPatchInfo{}, -1, 0, false, false
	}
	// A last line without its newline was cut off (the output is capped) and is dropped: a
	// version in it may be cut short. The Conflicts count then no longer matches.
	lines := strings.Split(out, "\n")
	lines = lines[:len(lines)-1]
	for _, l := range lines {
		l = strings.TrimRight(l, "\r")
		if rest, ok := strings.CutPrefix(l, "Information for patch "); ok {
			finish()
			if n, ok := strings.CutSuffix(rest, ":"); ok && zypPatchNameRe.MatchString(n) {
				name = n
			}
			continue
		}
		if name == "" {
			continue
		}
		if inConf {
			if strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") {
				got++
				c, ok := zypConflictOf(l)
				if !ok {
					bad = true
				} else if c != nil {
					cur.Conflicts = append(cur.Conflicts, *c)
				}
				continue
			}
			inConf = false
		}
		key, val, ok := strings.Cut(l, ":")
		if !ok || strings.HasPrefix(l, " ") {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "Name":
			if val != name {
				bad = true
			}
		case "Status":
			cur.Status = val
		case "Category":
			cur.Category = val
		case "Conflicts":
			if want >= 0 {
				bad = true // two lists: not the shape we know
			}
			if m := zypCountRe.FindStringSubmatch(val); m != nil {
				want, _ = strconv.Atoi(m[1])
				inConf = true
			} else if c, ok := zypConflictOf(" " + val); ok {
				// One entry is printed on the same line, without a count (seen in the lab:
				// "Conflicts   : php-composer2 < 2.8.9-160000.3.1").
				want, got = 1, 1
				if c != nil {
					cur.Conflicts = append(cur.Conflicts, *c)
				}
			} else {
				bad = true
			}
		}
	}
	finish()
	return res
}

// zypConflictOf reads one indented Conflicts entry. It is nil (but ok) for entries that are
// not packages, such as "srcpackage:php8 < 8.2.30".
func zypConflictOf(l string) (*zypConflict, bool) {
	m := zypConflictRe.FindStringSubmatch(l)
	if m == nil {
		return nil, false
	}
	if m[1] != "" && m[1] != "package" {
		return nil, true
	}
	pkg := m[2]
	if i := strings.LastIndexByte(pkg, '.'); i > 0 && zypArches[pkg[i+1:]] {
		pkg = pkg[:i]
	}
	return &zypConflict{Name: pkg, Op: m[3], Version: m[4]}, true
}

// zypUpdates says whether the patch updates one of pkgs, and the newest version it brings for them.
func zypUpdates(info zypPatchInfo, pkgs []instPkg) (bool, string) {
	hit, newest := false, ""
	for _, c := range info.Conflicts {
		for _, p := range pkgs {
			if c.Name != p.Name {
				continue
			}
			cmp := comparePkgVersion(true, p.Version, c.Version)
			if (c.Op == "<" && cmp < 0) || (c.Op == "<=" && cmp <= 0) {
				hit = true
				if newest == "" || comparePkgVersion(true, c.Version, newest) > 0 {
					newest = c.Version
				}
			}
		}
	}
	return hit, newest
}

// zypSecurity is what zypper proved for the distro PHP branches.
type zypSecurity struct {
	list     zypPatchList
	infos    map[string]zypPatchInfo
	complete bool // every needed security patch was read in full
}

// zypperBranchSecurity decides "security_update" for one distro branch: true, false or unknown (nil).
func zypperBranchSecurity(z zypSecurity, pkgs []instPkg, cand string) *bool {
	yes, no := true, false
	explained := false
	for _, p := range z.list.Needed {
		info, ok := z.infos[p.Name]
		if !ok || info.Status != "needed" {
			continue
		}
		hit, newest := zypUpdates(info, pkgs)
		if !hit {
			continue
		}
		if p.Category == "security" || info.Category == "security" { // when they disagree, the safer answer
			return &yes
		}
		if cand != "" && comparePkgVersion(true, newest, cand) >= 0 {
			explained = true
		}
	}
	if !z.complete || z.list.Stale {
		return nil
	}
	if cand == "" || explained {
		return &no
	}
	return nil
}

// zypperSecurity asks zypper for the needed patches and reads the ones that may touch PHP.
// ok is false when zypper's answer can't be used at all.
func (e *AppEnv) zypperSecurity(ctx context.Context) (zypSecurity, bool) {
	z := zypSecurity{infos: map[string]zypPatchInfo{}}
	// zypper exits 100/101 when patches are needed; the XML is what counts, so the error is not.
	out, _ := e.runLarge(ctx, "zypper", "--non-interactive", "--xmlout", "list-patches", "--category", "security")
	list, ok := parseZypperPatches(out)
	if !ok {
		return z, false
	}
	z.list = list
	// Every needed security patch is read; other needed patches only when their summary
	// names PHP (they can only explain a newer package, never hide a security fix).
	var names []string
	z.complete = true
	for _, p := range list.Needed {
		sec := p.Category == "security"
		if !sec && !zypPHPRe.MatchString(p.Summary) {
			continue
		}
		if !zypPatchNameRe.MatchString(p.Name) || len(names) >= zypInfoMaxNames {
			if sec {
				z.complete = false
			}
			continue
		}
		names = append(names, p.Name)
	}
	for i := 0; i < len(names); i += zypInfoBatch {
		batch := names[i:min(i+zypInfoBatch, len(names))]
		args := append([]string{"-q", "--non-interactive", "info", "-t", "patch", "--"}, batch...)
		out, _ := e.runLarge(ctx, "zypper", args...)
		for n, info := range parseZypperPatchInfo(out) {
			z.infos[n] = info
		}
	}
	for _, p := range list.Needed {
		if _, read := z.infos[p.Name]; p.Category == "security" && !read {
			z.complete = false
		}
	}
	return z, true
}

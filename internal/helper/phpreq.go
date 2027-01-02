// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// The PHP version an app asks for in composer.json ("require": {"php": "^8.2"}).
// Only the common constraint forms are understood: ^ ~ >= > <= < = != , x.y.*,
// AND (space or comma) and OR (|| or |). Anything else is "unknown", which
// never blocks a switch.

type semver [3]int

func (a semver) cmp(b semver) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

var verPartRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+|\*|x))?(?:\.(\d+|\*|x))?(?:\.\d+)?$`)

// parseVer returns the version, how many parts were given, and where a wildcard is (-1 for none).
func parseVer(s string) (v semver, parts, wild int, ok bool) {
	m := verPartRe.FindStringSubmatch(s)
	if m == nil {
		return v, 0, -1, false
	}
	wild = -1
	for i := 1; i <= 3; i++ {
		switch m[i] {
		case "":
			return v, parts, wild, true
		case "*", "x":
			if wild < 0 {
				wild = i - 1
			}
		default:
			if wild >= 0 {
				return v, 0, -1, false
			}
			v[i-1], _ = strconv.Atoi(m[i])
		}
		parts = i
	}
	return v, parts, wild, true
}

type bound struct {
	op string // ">=", ">", "<", "<=", "=", "!="
	v  semver
}

// atom turns one constraint ("^8.1", ">=8.2", "8.3.*") into bounds that must all hold.
func atom(s string) ([]bound, bool) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i] // stability flags (@dev) don't matter for PHP itself
	}
	if s == "*" {
		return nil, true
	}
	op := ""
	for _, p := range []string{">=", "<=", "!=", "==", "^", "~", ">", "<", "="} {
		if strings.HasPrefix(s, p) {
			op, s = p, strings.TrimSpace(s[len(p):])
			break
		}
	}
	v, parts, wild, ok := parseVer(s)
	if !ok {
		return nil, false
	}
	next := func(i int) semver { // the first version above v at part i
		n := semver{}
		copy(n[:i+1], v[:i+1])
		n[i]++
		return n
	}
	if wild >= 0 { // 8.2.* means >=8.2.0 <8.3.0
		if op != "" && op != "=" && op != "==" {
			return nil, false
		}
		if wild == 0 {
			return nil, true
		}
		return []bound{{">=", v}, {"<", next(wild - 1)}}, true
	}
	switch op {
	case "^":
		// Up to the next change of the first non-zero part.
		i := 0
		for i < parts-1 && v[i] == 0 {
			i++
		}
		return []bound{{">=", v}, {"<", next(i)}}, true
	case "~":
		if parts <= 1 {
			return []bound{{">=", v}, {"<", next(0)}}, true
		}
		return []bound{{">=", v}, {"<", next(parts - 2)}}, true
	case "", "=", "==":
		if parts < 3 { // "8.2" means 8.2.0 exactly in Composer; treat it as the 8.2 branch, which is what people mean
			return []bound{{">=", v}, {"<", next(parts - 1)}}, true
		}
		return []bound{{"=", v}}, true
	case "!=":
		return []bound{{"!=", v}}, true
	default:
		return []bound{{op, v}}, true
	}
}

func (b bound) ok(v semver) bool {
	c := v.cmp(b.v)
	switch b.op {
	case ">=":
		return c >= 0
	case ">":
		return c > 0
	case "<=":
		return c <= 0
	case "<":
		return c < 0
	case "=":
		return c == 0
	case "!=":
		return c != 0
	}
	return false
}

var orRe = regexp.MustCompile(`\s*\|\|?\s*`)
var andRe = regexp.MustCompile(`\s*,\s*|\s+`)

// phpSatisfies reports whether version (like "8.3.27") meets the constraint.
// known is false when the constraint can't be read; then it never blocks.
func phpSatisfies(constraint, version string) (ok, known bool) {
	v, parts, wild, good := parseVer(version)
	if !good || parts < 2 || wild >= 0 || len(constraint) > 200 {
		return true, false
	}
	// Join operators with their version ("> = 8.1" is not valid; ">= 8.1" is).
	c := regexp.MustCompile(`(>=|<=|!=|==|[\^~<>=])\s+`).ReplaceAllString(strings.TrimSpace(constraint), "$1")
	if c == "" || strings.Contains(c, " - ") {
		return true, false
	}
	for _, group := range orRe.Split(c, -1) {
		all := true
		for _, a := range andRe.Split(strings.TrimSpace(group), -1) {
			if a == "" {
				continue
			}
			bs, good := atom(a)
			if !good {
				return true, false
			}
			for _, b := range bs {
				if !b.ok(v) {
					all = false
				}
			}
		}
		if all {
			return true, true
		}
	}
	return false, true
}

// composerPHPRequirement reads require.php from the app's composer.json ("" if none).
func (e *AppEnv) composerPHPRequirement(app string) (string, error) {
	// The app's user owns its folder and can swap this file at any time, so it is opened
	// once without following links or blocking (a FIFO), and checked on the open file.
	home := e.path(filepath.Join(appsDir, app))
	f, err := os.OpenFile(filepath.Join(home, "composer.json"), logOpenFlags, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("composer.json is not a plain file")
	}
	defer f.Close()
	fi, err := f.Stat()
	hi, herr := os.Lstat(home)
	if err != nil || herr != nil || !fi.Mode().IsRegular() || !sameOwner(fi, hi) {
		return "", errors.New("composer.json is not a plain file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return "", err
	}
	var c struct {
		Require map[string]json.RawMessage `json:"require"`
	}
	if json.Unmarshal(b, &c) != nil {
		return "", errors.New("composer.json is not valid JSON")
	}
	var req string
	if raw, ok := c.Require["php"]; ok && json.Unmarshal(raw, &req) == nil {
		return clip(req, 200), nil
	}
	return "", nil
}

// sameOwner is true when both files have the same owner (a hard link to a root file is not).
func sameOwner(a, b os.FileInfo) bool {
	sa, ok1 := a.Sys().(*syscall.Stat_t)
	sb, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && sa.Uid == sb.Uid
}

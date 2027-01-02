// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"regexp"
	"strconv"
	"strings"
)

// Package version order, the way dpkg and rpm compare versions. Used by
// security.patch (secpatch.go) to check that an upgrade reached the fixed
// version. The API has the same rules (apps/api/app/Support/PackageVersion.php),
// with the same test cases.

// pkgVerRe is what a package version may look like (Debian and rpm forms).
var pkgVerRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:_-]{0,99}$`)

// comparePkgVersion returns -1, 0 or 1. rpm selects rpm's rules, otherwise dpkg's.
func comparePkgVersion(rpm bool, a, b string) int {
	ea, ua, ra := splitPkgVersion(rpm, a)
	eb, ub, rb := splitPkgVersion(rpm, b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	cmp := dpkgVerCmp
	if rpm {
		cmp = rpmVerCmp
	}
	if c := cmp(ua, ub); c != 0 {
		return c
	}
	return cmp(ra, rb)
}

// upstreamVersion is the version without epoch and Debian revision or rpm release.
func upstreamVersion(v string) string {
	if i := strings.IndexByte(v, ':'); i > 0 && isDigits(v[:i]) {
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return v
}

// compareUpstream compares only the upstream parts, with Debian's rules.
func compareUpstream(a, b string) int {
	return dpkgVerCmp(upstreamVersion(a), upstreamVersion(b))
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func splitPkgVersion(rpm bool, v string) (int, string, string) {
	epoch := 0
	if i := strings.IndexByte(v, ':'); i > 0 && isDigits(v[:i]) {
		e := v[:i]
		if len(e) > 9 {
			e = e[:9]
		}
		epoch, _ = strconv.Atoi(e)
		v = v[i+1:]
	}
	i := strings.LastIndexByte(v, '-')
	if i < 0 {
		if rpm {
			return epoch, v, ""
		}
		return epoch, v, "0"
	}
	return epoch, v[:i], v[i+1:]
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// dpkgOrder: "~" first, then the end, then letters, then everything else.
func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func dpkgVerCmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		diff := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if diff == 0 {
				diff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if diff != 0 {
			return sign(diff)
		}
	}
	return 0
}

func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	sep := func(c byte) bool { return !isDigit(c) && !isAlpha(c) && c != '~' && c != '^' }
	for i < len(a) || j < len(b) {
		for i < len(a) && sep(a[i]) {
			i++
		}
		for j < len(b) && sep(b[j]) {
			j++
		}
		// "~" sorts before everything, even the end.
		ta, tb := i < len(a) && a[i] == '~', j < len(b) && b[j] == '~'
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			i++
			j++
			continue
		}
		// "^" sorts after the end but before anything else.
		ca, cb := i < len(a) && a[i] == '^', j < len(b) && b[j] == '^'
		if ca || cb {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if !ca {
				return 1
			}
			if !cb {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		numeric := isDigit(a[i])
		test := isAlpha
		if numeric {
			test = isDigit
		}
		si, sj := i, j
		for i < len(a) && test(a[i]) {
			i++
		}
		for j < len(b) && test(b[j]) {
			j++
		}
		sa, sb := a[si:i], b[sj:j]
		if sb == "" {
			if numeric {
				return 1 // numbers are newer than letters
			}
			return -1
		}
		if numeric {
			sa, sb = strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")
			if len(sa) != len(sb) {
				return sign(len(sa) - len(sb))
			}
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	if i >= len(a) && j >= len(b) {
		return 0
	}
	if i >= len(a) {
		return -1
	}
	return 1
}

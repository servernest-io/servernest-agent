// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Multi-distro package history parsers (servernest.io#622, servernest.io#638):
//   - RHEL / Rocky / AlmaLinux: /var/log/dnf.rpm.log (and rotated), /var/log/yum.log
//   - openSUSE / SLES:          /var/log/zypp/history (and rotated)
//   - Arch Linux:               /var/log/pacman.log
//   - Gentoo Linux:             /var/log/emerge.log
//
// Every parser reads regular files only (never symlinks), caps reads at historyMaxFileSize,
// and emits the same HistoryEvent / HistoryChange model as aptHistory.

const (
	historyDnfLog    = "/var/log/dnf.rpm.log"
	historyZyppLog   = "/var/log/zypp/history"
	historyPacmanLog = "/var/log/pacman.log"
	historyEmergeLog = "/var/log/emerge.log"
	historyGroupGap  = 60 * time.Second
)

// distroPackageHistory picks the package log for this system and returns (events, supported).
func (e *AppEnv) distroPackageHistory(since time.Time, loc *time.Location) ([]HistoryEvent, bool) {
	if rhelLayout {
		files := historyRotatedFiles(e.path(historyDnfLog))
		if len(files) == 0 {
			return nil, false
		}
		return readHistoryFiles(files, since, func(r io.Reader) []HistoryEvent {
			return parseDnfHistory(r, loc)
		}), true
	}
	if suseLayout {
		files := historyRotatedFiles(e.path(historyZyppLog))
		if len(files) == 0 {
			return nil, false
		}
		return readHistoryFiles(files, since, func(r io.Reader) []HistoryEvent {
			return parseZyppHistory(r, loc)
		}), true
	}
	// Debian / Ubuntu (apt) takes priority when /var/log/apt exists.
	if st, err := os.Stat(e.path(historyAptDir)); err == nil && st.IsDir() {
		return e.aptHistory(since, loc), true
	}
	// Arch Linux (/var/log/pacman.log).
	if files := historySingleFile(e.path(historyPacmanLog)); len(files) > 0 {
		return readHistoryFiles(files, since, func(r io.Reader) []HistoryEvent {
			return parsePacmanHistory(r, loc)
		}), true
	}
	// Gentoo Linux (/var/log/emerge.log).
	if files := historySingleFile(e.path(historyEmergeLog)); len(files) > 0 {
		return readHistoryFiles(files, since, func(r io.Reader) []HistoryEvent {
			return parseEmergeHistory(r)
		}), true
	}
	// Fallback: if apt history files are missing and no other distro log exists, keep aptSupported=false.
	return nil, false
}

func historySingleFile(path string) []string {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	return []string{path}
}

// historyRotatedFiles returns base and its rotated siblings (base.1, base.2.gz, base-YYYYMMDD, ...),
// regular files only, capped at historyMaxFiles.
func historyRotatedFiles(base string) []string {
	matches, _ := filepath.Glob(base + "*")
	baseName := filepath.Base(base)
	var out []string
	for _, p := range matches {
		b := filepath.Base(p)
		if b != baseName && !strings.HasPrefix(b, baseName+".") && !strings.HasPrefix(b, baseName+"-") {
			continue
		}
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > historyMaxFiles {
		out = out[:historyMaxFiles]
	}
	return out
}

func readHistoryFiles(files []string, since time.Time, parse func(io.Reader) []HistoryEvent) []HistoryEvent {
	seen := map[string]bool{}
	var out []HistoryEvent
	for _, p := range files {
		for _, ev := range readOneHistoryFile(p, parse) {
			key := ev.At + "\x00" + ev.Command + "\x00" + strconv.Itoa(ev.ChangesTotal)
			if seen[key] {
				continue
			}
			seen[key] = true
			if !since.IsZero() {
				if t, _ := time.Parse(time.RFC3339, ev.At); t.Before(since) {
					continue
				}
			}
			out = append(out, ev)
		}
	}
	return out
}

func readOneHistoryFile(path string, parse func(io.Reader) []HistoryEvent) []HistoryEvent {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path) // #nosec G304 -- fixed /var/log paths verified by caller
	if err != nil {
		return nil
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil
		}
		defer gz.Close()
		r = gz
	}
	return parse(io.LimitReader(r, historyMaxFileSize))
}

func appendHistoryChange(ev *HistoryEvent, c HistoryChange) {
	if historyKernelPkg(c.Name) {
		ev.Kernel = true
	}
	ev.ChangesTotal++
	if len(ev.Changes) < historyMaxChanges {
		ev.Changes = append(ev.Changes, c)
	}
}

// --- RHEL / Rocky / AlmaLinux (dnf.rpm.log) ---
// Example lines:
//
//	2026-12-10T06:25:13+0000 SUBDEBUG Installed: openssl-3.2.2-6.el9.x86_64
//	2026-12-10T06:25:14Z SUBDEBUG Upgraded: kernel-core-5.14.0-503.el9.x86_64
var dnfLineRe = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d{4}|[+-]\d\d:\d\d))\s+\S+\s+(Installed|Upgraded|Downgraded|Erased|Reinstalled):\s+(\S+)`)

func parseDnfHistory(r io.Reader, loc *time.Location) []HistoryEvent {
	var out []HistoryEvent
	var cur *HistoryEvent
	var lastT time.Time
	flush := func() {
		if cur != nil && cur.ChangesTotal > 0 {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		m := dnfLineRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		t, ok := parseISOOffsetTime(m[1], loc)
		if !ok {
			continue
		}
		if cur == nil || t.Sub(lastT) > historyGroupGap || t.Before(lastT) {
			flush()
			cur = &HistoryEvent{Kind: "packages", At: t.UTC().Format(time.RFC3339), Command: "dnf", By: "other"}
		}
		lastT = t
		cur.End = t.UTC().Format(time.RFC3339)

		action := dnfAction(m[2])
		name, ver := splitRpmNevra(m[3])
		c := HistoryChange{Name: historyClip(name, historyMaxName), Action: action}
		if action == "remove" {
			c.From = historyClip(ver, historyMaxVersion)
		} else {
			c.To = historyClip(ver, historyMaxVersion)
		}
		appendHistoryChange(cur, c)
	}
	flush()
	return out
}

func dnfAction(s string) string {
	switch s {
	case "Installed":
		return "install"
	case "Upgraded":
		return "upgrade"
	case "Downgraded":
		return "downgrade"
	case "Erased":
		return "remove"
	case "Reinstalled":
		return "reinstall"
	default:
		return "upgrade"
	}
}

// splitRpmNevra splits "kernel-core-5.14.0-503.el9.x86_64" into ("kernel-core", "5.14.0-503.el9").
func splitRpmNevra(s string) (string, string) {
	// Drop known arch suffix if present.
	if idx := strings.LastIndex(s, "."); idx > 0 {
		arch := s[idx+1:]
		switch arch {
		case "x86_64", "aarch64", "noarch", "i686", "ppc64le", "s390x", "riscv64":
			s = s[:idx]
		}
	}
	// RPM format: name-version-release (last two '-' separate version and release).
	relIdx := strings.LastIndex(s, "-")
	if relIdx <= 0 {
		return s, ""
	}
	verIdx := strings.LastIndex(s[:relIdx], "-")
	if verIdx <= 0 {
		return s[:relIdx], s[relIdx+1:]
	}
	return s[:verIdx], s[verIdx+1:]
}

// --- openSUSE / SLES (/var/log/zypp/history) ---
// Pipe-delimited:
//
//	# 2026-12-10 06:25:13 zypper patch
//	2026-12-10 06:25:14|install|openssl-3|3.1.4-150600.5.12.1|x86_64|root@host|repo-sle-update|...
//	2026-12-10 06:25:15|remove |oldpkg|1.0-1|x86_64|root@host|
func parseZyppHistory(r io.Reader, loc *time.Location) []HistoryEvent {
	var out []HistoryEvent
	var cur *HistoryEvent
	var lastT time.Time
	var pendingCmd string
	flush := func() {
		if cur != nil && cur.ChangesTotal > 0 {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			// Command header: "# 2026-12-10 06:25:13 zypper ..."
			parts := strings.Fields(strings.TrimPrefix(line, "#"))
			if len(parts) >= 3 && strings.Contains(parts[2], "zypper") {
				pendingCmd = historyClip(strings.Join(parts[2:], " "), historyMaxText)
			}
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 4 {
			continue
		}
		action := strings.TrimSpace(cols[1])
		if action != "install" && action != "remove" {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(cols[0]), loc)
		if err != nil {
			continue
		}
		if cur == nil || t.Sub(lastT) > historyGroupGap || t.Before(lastT) {
			flush()
			cmd := pendingCmd
			if cmd == "" {
				cmd = "zypper"
			}
			pendingCmd = ""
			cur = &HistoryEvent{Kind: "packages", At: t.UTC().Format(time.RFC3339), Command: cmd, By: "other"}
			if len(cols) > 5 {
				if user, _, ok := strings.Cut(strings.TrimSpace(cols[5]), "@"); ok && user != "" {
					cur.RequestedBy = historyClip(user, historyMaxName)
					cur.By = "user"
				}
			}
		}
		lastT = t
		cur.End = t.UTC().Format(time.RFC3339)
		c := HistoryChange{Name: historyClip(strings.TrimSpace(cols[2]), historyMaxName), Action: action}
		ver := historyClip(strings.TrimSpace(cols[3]), historyMaxVersion)
		if action == "remove" {
			c.From = ver
		} else {
			c.To = ver
		}
		appendHistoryChange(cur, c)
	}
	flush()
	return out
}

// --- Arch Linux (/var/log/pacman.log) ---
// Example lines:
//
//	[2026-12-10T06:25:13+0000] [PACMAN] Running 'pacman -Syu'
//	[2026-12-10T06:25:14+0000] [ALPM] upgraded openssl (3.4.0-1 -> 3.4.1-1)
//	[2026-12-10T06:25:15+0000] [ALPM] installed htop (3.3.0-2)
//	[2026-12-10T06:25:16+0000] [ALPM] transaction completed
var (
	pacmanCmdRe = regexp.MustCompile(`^\[([^\]]+)\]\s+\[PACMAN\]\s+Running '([^']*)'`)
	pacmanPkgRe = regexp.MustCompile(`^\[([^\]]+)\]\s+\[ALPM\]\s+(installed|upgraded|downgraded|removed|reinstalled)\s+(\S+)\s+\(([^)]*)\)`)
	pacmanEndRe = regexp.MustCompile(`^\[([^\]]+)\]\s+\[ALPM\]\s+transaction completed`)
)

func parsePacmanHistory(r io.Reader, loc *time.Location) []HistoryEvent {
	var out []HistoryEvent
	var cur *HistoryEvent
	var lastT time.Time
	var pendingCmd string
	flush := func() {
		if cur != nil && cur.ChangesTotal > 0 {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if m := pacmanCmdRe.FindStringSubmatch(line); m != nil {
			pendingCmd = historyClip(m[2], historyMaxText)
			continue
		}
		if m := pacmanEndRe.FindStringSubmatch(line); m != nil {
			if cur != nil {
				if t, ok := parseISOOffsetTime(m[1], loc); ok {
					cur.End = t.UTC().Format(time.RFC3339)
				}
				flush()
			}
			continue
		}
		m := pacmanPkgRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		t, ok := parseISOOffsetTime(m[1], loc)
		if !ok {
			continue
		}
		if cur == nil || t.Sub(lastT) > historyGroupGap || t.Before(lastT) {
			flush()
			cmd := pendingCmd
			if cmd == "" {
				cmd = "pacman"
			}
			pendingCmd = ""
			cur = &HistoryEvent{Kind: "packages", At: t.UTC().Format(time.RFC3339), Command: cmd, By: "other"}
		}
		lastT = t
		cur.End = t.UTC().Format(time.RFC3339)

		action := pacmanAction(m[2])
		c := HistoryChange{Name: historyClip(m[3], historyMaxName), Action: action}
		ver := strings.TrimSpace(m[4])
		if from, to, hasArrow := strings.Cut(ver, " -> "); hasArrow {
			c.From = historyClip(strings.TrimSpace(from), historyMaxVersion)
			c.To = historyClip(strings.TrimSpace(to), historyMaxVersion)
		} else if action == "remove" {
			c.From = historyClip(ver, historyMaxVersion)
		} else {
			c.To = historyClip(ver, historyMaxVersion)
		}
		appendHistoryChange(cur, c)
	}
	flush()
	return out
}

func pacmanAction(s string) string {
	switch s {
	case "installed":
		return "install"
	case "upgraded":
		return "upgrade"
	case "downgraded":
		return "downgrade"
	case "removed":
		return "remove"
	case "reinstalled":
		return "reinstall"
	default:
		return "upgrade"
	}
}

// --- Gentoo Linux (/var/log/emerge.log) ---
// Example lines (Unix epoch prefix):
//
//	1765347913:  *** emerge --update --deep @world
//	1765347940:  ::: completed emerge (1 of 2) dev-libs/openssl-3.4.1 to /
//	1765347945:  >>> unmerge success: app-misc/foo-1.0
//	1765347950:  *** terminating.
var (
	emergeCmdRe      = regexp.MustCompile(`^(\d{9,12}):\s+\*\*\*\s+(emerge\b.*)$`)
	emergeCompleteRe = regexp.MustCompile(`^(\d{9,12}):\s+:::\s+completed emerge \(\d+ of \d+\)\s+(\S+)\s+to\s+`)
	emergeUnmergeRe  = regexp.MustCompile(`^(\d{9,12}):\s+>>>\s+unmerge success:\s+(\S+)`)
	emergeTermRe     = regexp.MustCompile(`^(\d{9,12}):\s+\*\*\*\s+terminating\.`)
	gentooVerSplitRe = regexp.MustCompile(`^(.*)-(\d[\d.]*[a-z]?(?:_(?:alpha|beta|pre|rc|p)\d*)*(?:-r\d+)?)$`)
)

func parseEmergeHistory(r io.Reader) []HistoryEvent {
	var out []HistoryEvent
	var cur *HistoryEvent
	var pendingCmd string
	flush := func() {
		if cur != nil && cur.ChangesTotal > 0 {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if m := emergeCmdRe.FindStringSubmatch(line); m != nil {
			flush()
			pendingCmd = historyClip(strings.TrimSpace(m[2]), historyMaxText)
			continue
		}
		if m := emergeTermRe.FindStringSubmatch(line); m != nil {
			if cur != nil {
				if t, ok := parseUnixTime(m[1]); ok {
					cur.End = t.UTC().Format(time.RFC3339)
				}
				flush()
			}
			continue
		}
		if m := emergeCompleteRe.FindStringSubmatch(line); m != nil {
			t, ok := parseUnixTime(m[1])
			if !ok {
				continue
			}
			if cur == nil {
				cmd := pendingCmd
				if cmd == "" {
					cmd = "emerge"
				}
				pendingCmd = ""
				cur = &HistoryEvent{Kind: "packages", At: t.UTC().Format(time.RFC3339), Command: cmd, By: "other"}
			}
			cur.End = t.UTC().Format(time.RFC3339)
			name, ver := splitGentooAtom(m[2])
			appendHistoryChange(cur, HistoryChange{
				Name:   historyClip(name, historyMaxName),
				Action: "upgrade",
				To:     historyClip(ver, historyMaxVersion),
			})
			continue
		}
		if m := emergeUnmergeRe.FindStringSubmatch(line); m != nil {
			t, ok := parseUnixTime(m[1])
			if !ok {
				continue
			}
			if cur == nil {
				cmd := pendingCmd
				if cmd == "" {
					cmd = "emerge"
				}
				pendingCmd = ""
				cur = &HistoryEvent{Kind: "packages", At: t.UTC().Format(time.RFC3339), Command: cmd, By: "other"}
			}
			cur.End = t.UTC().Format(time.RFC3339)
			name, ver := splitGentooAtom(m[2])
			appendHistoryChange(cur, HistoryChange{
				Name:   historyClip(name, historyMaxName),
				Action: "remove",
				From:   historyClip(ver, historyMaxVersion),
			})
		}
	}
	flush()
	return out
}

func splitGentooAtom(atom string) (string, string) {
	if m := gentooVerSplitRe.FindStringSubmatch(atom); m != nil {
		return m[1], m[2]
	}
	return atom, ""
}

func parseISOOffsetTime(s string, loc *time.Location) (time.Time, bool) {
	for _, layout := range []string{
		time.RFC3339,
		"2006-01-02T15:04:05-0700",
		"2006-01-02 15:04:05-0700",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, loc); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func parseUnixTime(s string) (time.Time, bool) {
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil || sec < 946684800 || sec > 253402300799 { // 2000-01-01 .. 9999-12-31 (4-digit RFC3339 year)
		return time.Time{}, false
	}
	return time.Unix(sec, 0).UTC(), true
}

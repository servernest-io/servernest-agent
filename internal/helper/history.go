// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Server history (servernest.io#622): what changed on this server, when, and who or what did it.
// history.read only reads: the package manager's own history and the journal's list of boots.
// It changes nothing and runs nothing but journalctl. The API asks with the time of the newest
// event it has (since) and removes duplicates, so the same entry may come twice at the edge.

const (
	historyAptDir      = "/var/log/apt"
	historyMaxFiles    = 30                                 // history.log, .1 and up to 28 rotated .gz files
	historyMaxFileSize = 16 << 20                           // per file, after unzipping
	historyMaxEvents   = 300                                // per answer; "more" tells the API to ask again
	historyMaxChanges  = 500                                // packages listed per run; changes_total has the real count
	historyMaxText     = 300                                // command line, error text
	historyMaxName     = 128                                // package name, user name
	historyMaxVersion  = 128                                // package version
	historyJournalStop = "d93fb3c9c24d451a97cea615ce59c00b" // journald: "Journal stopped"
	historyShutdown    = "98268866d1d54a499c4e98921d93bc40" // systemd: shutdown started
)

// HistoryChange is one package in a package run.
type HistoryChange struct {
	Name   string `json:"name"`
	Action string `json:"action"` // install, upgrade, downgrade, remove, purge, reinstall
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
}

// HistoryEvent is one entry of the server's history: a package run or a boot.
type HistoryEvent struct {
	Kind string `json:"kind"` // packages or boot
	At   string `json:"at"`   // RFC 3339, UTC: when the run started, or the boot's first journal entry
	End  string `json:"end,omitempty"`
	// Package runs.
	Command      string          `json:"command,omitempty"`
	RequestedBy  string          `json:"requested_by,omitempty"` // the login that ran it (apt's Requested-By)
	By           string          `json:"by,omitempty"`           // unattended-upgrades, user or other
	Changes      []HistoryChange `json:"changes,omitempty"`
	ChangesTotal int             `json:"changes_total,omitempty"`
	Kernel       bool            `json:"kernel,omitempty"` // a kernel package changed
	Error        string          `json:"error,omitempty"`
	// Boots.
	BootID  string `json:"boot_id,omitempty"`
	Current bool   `json:"current,omitempty"`
	// Clean is false when the boot ended without a shutdown (a crash or power loss); nil for the current boot.
	Clean *bool `json:"clean,omitempty"`
}

// HistoryActions returns the history.read handler.
func HistoryActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{"history.read": e.historyRead}
}

func (e *AppEnv) historyRead(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Since string `json:"since"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	var since time.Time
	if p.Since != "" {
		t, err := time.Parse(time.RFC3339, p.Since)
		if err != nil || len(p.Since) > 40 {
			return nil, errors.New("since must be a time like 2026-12-01T00:00:00Z")
		}
		since = t
	}
	events, pkgSupported := e.distroPackageHistory(since, time.Local)
	boots, persistent := e.bootHistory(ctx, since)
	events = append(events, boots...)
	sort.SliceStable(events, func(i, j int) bool { return events[i].At < events[j].At })
	more := false
	if len(events) > historyMaxEvents {
		events, more = events[:historyMaxEvents], true
	}
	if events == nil {
		events = []HistoryEvent{}
	}
	return map[string]any{"events": events, "more": more, "packages_supported": pkgSupported, "journal_persistent": persistent}, nil
}

// aptHistory reads apt's history.log and its rotated copies. Times in the log are the server's
// local time without a zone, so they are read in loc.
func (e *AppEnv) aptHistory(since time.Time, loc *time.Location) []HistoryEvent {
	dir := e.path(historyAptDir)
	names, _ := filepath.Glob(filepath.Join(dir, "history.log*"))
	sort.Slice(names, func(i, j int) bool { return historyFileOrder(names[i]) < historyFileOrder(names[j]) })
	if len(names) > historyMaxFiles {
		names = names[:historyMaxFiles]
	}
	seen := map[string]bool{}
	var out []HistoryEvent
	for _, name := range names {
		if historyFileOrder(name) < 0 {
			continue
		}
		for _, ev := range readAptHistoryFile(name, loc) {
			key := ev.At + "\x00" + ev.Command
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

// historyFileOrder gives history.log 0, history.log.1 1, history.log.2.gz 2; anything else -1.
func historyFileOrder(path string) int {
	b := filepath.Base(path)
	if b == "history.log" {
		return 0
	}
	rest, ok := strings.CutPrefix(b, "history.log.")
	if !ok {
		return -1
	}
	rest = strings.TrimSuffix(rest, ".gz")
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 || n > 999 {
		return -1
	}
	return n
}

// readAptHistoryFile reads one regular file (never a link), unzipping .gz, at most historyMaxFileSize.
func readAptHistoryFile(path string, loc *time.Location) []HistoryEvent {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path) // #nosec G304 -- a fixed folder and a checked file name (historyFileOrder)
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
	return parseAptHistory(io.LimitReader(r, historyMaxFileSize), loc)
}

// parseAptHistory reads apt history entries: blocks of "Key: value" lines from Start-Date to End-Date.
func parseAptHistory(r io.Reader, loc *time.Location) []HistoryEvent {
	var out []HistoryEvent
	var cur *HistoryEvent
	flush := func() {
		if cur != nil && cur.At != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		key, val, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Start-Date":
			flush()
			if t, ok := aptTime(val, loc); ok {
				cur = &HistoryEvent{Kind: "packages", At: t, By: "other"}
			}
		case "End-Date":
			if cur != nil {
				if t, ok := aptTime(val, loc); ok {
					cur.End = t
				}
				flush()
			}
		case "Commandline":
			if cur != nil {
				cur.Command = historyClip(val, historyMaxText)
				if strings.Contains(val, "unattended-upgrade") && cur.RequestedBy == "" {
					cur.By = "unattended-upgrades"
				}
			}
		case "Requested-By":
			if cur != nil {
				name, _, _ := strings.Cut(val, " (")
				cur.RequestedBy = historyClip(name, historyMaxName)
				cur.By = "user"
			}
		case "Error":
			if cur != nil {
				cur.Error = historyClip(val, historyMaxText)
			}
		case "Install", "Upgrade", "Downgrade", "Remove", "Purge", "Reinstall":
			if cur != nil {
				addAptChanges(cur, strings.ToLower(key), val)
			}
		}
	}
	flush()
	return out
}

var aptPkgRe = regexp.MustCompile(`([^\s,()]+) \(([^)]*)\)`)

func addAptChanges(ev *HistoryEvent, action, list string) {
	for _, m := range aptPkgRe.FindAllStringSubmatch(list, -1) {
		name, _, _ := strings.Cut(m[1], ":") // drop the architecture
		vers := strings.Split(m[2], ", ")
		c := HistoryChange{Name: historyClip(name, historyMaxName), Action: action}
		switch action {
		case "upgrade", "downgrade":
			c.From = historyClip(vers[0], historyMaxVersion)
			if len(vers) > 1 {
				c.To = historyClip(vers[1], historyMaxVersion)
			}
		case "remove", "purge":
			c.From = historyClip(vers[0], historyMaxVersion)
		default:
			c.To = historyClip(vers[0], historyMaxVersion)
		}
		if historyKernelPkg(c.Name) {
			ev.Kernel = true
		}
		ev.ChangesTotal++
		if len(ev.Changes) < historyMaxChanges {
			ev.Changes = append(ev.Changes, c)
		}
	}
}

func historyKernelPkg(name string) bool {
	return strings.HasPrefix(name, "linux-image-") ||
		name == "kernel" || name == "kernel-core" ||
		name == "kernel-default" || name == "kernel-default-base" || name == "kernel-longterm" ||
		name == "linux" || name == "linux-lts" || name == "linux-zen" || name == "linux-hardened" ||
		name == "sys-kernel/gentoo-kernel" || name == "sys-kernel/gentoo-kernel-bin" ||
		name == "sys-kernel/vanilla-kernel" || name == "sys-kernel/gentoo-sources"
}

// aptTime reads "2026-12-10  06:25:13" (apt writes two spaces) in loc and returns it in UTC.
func aptTime(s string, loc *time.Location) (string, bool) {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.Join(strings.Fields(s), " "), loc)
	if err != nil {
		return "", false
	}
	return t.UTC().Format(time.RFC3339), true
}

// historyClip cuts s to n bytes without leaving half a character.
func historyClip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// journalctl --list-boots --utc: "IDX BOOT_ID Day YYYY-MM-DD HH:MM:SS UTC[—]Day YYYY-MM-DD HH:MM:SS UTC".
// Older systemd puts an em dash between the two times; newer ones a space and a header line.
var bootLineRe = regexp.MustCompile(`^\s*(-?\d+)\s+([0-9a-f]{32})\s+\S+ (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC.*?(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC\s*$`)

// bootHistory lists the journal's boots since the given time. A boot before the current one is
// clean when the journal has a shutdown message for it. persistent is false when the journal only
// knows the current boot (not kept on disk), so the dashboard can say why there are no restarts.
func (e *AppEnv) bootHistory(ctx context.Context, since time.Time) ([]HistoryEvent, bool) {
	out, err := e.runLarge(ctx, "journalctl", "--list-boots", "--utc", "--no-pager", "-q")
	if err != nil {
		return nil, false
	}
	boots := parseBoots(out)
	persistent := len(boots) > 1
	if _, err := os.Stat(e.path("/var/log/journal")); err == nil {
		persistent = true
	}
	clean := map[string]bool{}
	if len(boots) > 1 {
		args := []string{"--utc", "--no-pager", "-q", "-o", "json", "--output-fields=_BOOT_ID",
			"MESSAGE_ID=" + historyShutdown, "+", "MESSAGE_ID=" + historyJournalStop}
		if !since.IsZero() {
			args = append(args, "--since", since.Add(-24*time.Hour).UTC().Format("2006-01-02 15:04:05"))
		}
		if j, err := e.runLarge(ctx, "journalctl", args...); err == nil {
			for _, l := range strings.Split(j, "\n") {
				var m struct {
					Boot string `json:"_BOOT_ID"`
				}
				if json.Unmarshal([]byte(l), &m) == nil && m.Boot != "" {
					clean[m.Boot] = true
				}
			}
		}
	}
	var res []HistoryEvent
	for _, b := range boots {
		if !since.IsZero() {
			if t, _ := time.Parse(time.RFC3339, b.At); t.Before(since) && !b.Current {
				// The boot started earlier, but how it ended may be new: keep it when it ended after since.
				if t2, err := time.Parse(time.RFC3339, b.End); err != nil || t2.Before(since) {
					continue
				}
			}
		}
		if !b.Current {
			c := clean[b.BootID]
			b.Clean = &c
		} else {
			b.End = ""
		}
		res = append(res, b)
	}
	return res, persistent
}

func parseBoots(out string) []HistoryEvent {
	var res []HistoryEvent
	for _, l := range strings.Split(out, "\n") {
		m := bootLineRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		first, err1 := time.Parse("2006-01-02 15:04:05", m[3])
		last, err2 := time.Parse("2006-01-02 15:04:05", m[4])
		if err1 != nil || err2 != nil {
			continue
		}
		res = append(res, HistoryEvent{Kind: "boot", BootID: m[2], Current: m[1] == "0",
			At: first.UTC().Format(time.RFC3339), End: last.UTC().Format(time.RFC3339)})
	}
	return res
}

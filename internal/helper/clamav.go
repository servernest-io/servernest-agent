// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"servernest.io/agent/internal/ops"
)

// ClamAV malware scanning. Report only: it never deletes or moves a file.
//
// Choice: clamscan on a timer, with no always-on daemon. clamd keeps about 1 GB
// of signatures in memory all day; clamscan loads them only while it runs, and
// its service has a memory limit. freshclam's own background service is turned
// off too; the scan updates signatures just before it runs. Everything runs
// inside a systemd unit: low priority (Nice, ionice) and a memory limit, with
// a read-only view of the system so the scan physically can't change app files.
// The helper is too small for this (MemoryMax=384M), so it only starts the unit.

const (
	clamBin           = "/usr/bin/clamscan"
	clamFreshBin      = "/usr/bin/freshclam"
	clamDBDir         = "/var/lib/clamav"
	clamScanSvc       = "servernest-clamscan.service"
	clamScanTimer     = "servernest-clamscan.timer"
	clamMinMemMB      = 900  // refuse below about 1 GB (a "1 GB" server reports a little under)
	clamWarnMemMB     = 1900 // warn below about 2 GB
	clamMaxMemMB      = 1600
	clamMaxInfected   = 100
	clamMaxPerApp     = 50
	clamMaxPathBytes  = 300
	clamMaxLogBytes   = 16 << 20
	clamMaxWalkFiles  = 2_000_000
	clamMaxResultSize = 256 << 10
)

// ClamScanArg is the agent subcommand the scan unit runs.
const ClamScanArg = "clamav-scan"

var clamSigRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,120}$`)

type clamSettings struct {
	Enabled    bool `json:"enabled"`
	Scheduled  bool `json:"scheduled"`
	ScanHour   int  `json:"scan_hour"`
	ScanMinute int  `json:"scan_minute"`
	// FullScanDay is the weekday (0 = Sunday) the nightly scan reads every file. On the other nights it
	// reads only files changed since the last finished scan (servernest.io#422). Its presence in the
	// status also tells the API that this agent knows the field.
	FullScanDay int `json:"full_scan_day"`
}

func clamValidate(s clamSettings) (clamSettings, error) {
	if s.ScanHour < 0 || s.ScanHour > 23 || s.ScanMinute < 0 || s.ScanMinute > 59 {
		return s, errors.New("the scan time must be a valid hour and minute")
	}
	if s.FullScanDay < 0 || s.FullScanDay > 6 {
		return s, errors.New("the full scan day must be a day of the week")
	}
	return s, nil
}

type clamInfected struct {
	Path      string `json:"path"`
	Signature string `json:"signature"`
}

type clamAppResult struct {
	Name     string         `json:"name"`
	Files    int            `json:"files"`
	Infected []clamInfected `json:"infected"`
}

type clamResult struct {
	At    string `json:"at"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Full is true when every file was read, false when only new and changed files were (servernest.io#422).
	Full bool `json:"full"`
	// LastFullAt is when the last full scan finished, carried over by the changed-files scans.
	LastFullAt    string          `json:"last_full_at,omitempty"`
	ScannedFiles  int             `json:"scanned_files"`
	InfectedFiles int             `json:"infected_files"`
	Truncated     bool            `json:"truncated"`
	Apps          []clamAppResult `json:"apps"`
}

func (e *AppEnv) clamDir() string        { return filepath.Join(e.StateDir, "clamav") }
func (e *AppEnv) clamStateFile() string  { return filepath.Join(e.clamDir(), "state.json") }
func (e *AppEnv) clamResultFile() string { return filepath.Join(e.clamDir(), "last-scan.json") }
func (e *AppEnv) clamLogFile() string    { return filepath.Join(e.clamDir(), "scan.log") }
func (e *AppEnv) clamListFile() string   { return filepath.Join(e.clamDir(), "nightly-files.txt") }

// clamSinceFile holds when the last finished scan started (Unix seconds): the next changed-files scan
// reads what changed after it. It only moves forward after a finished scan, so nothing is skipped.
func (e *AppEnv) clamSinceFile() string { return filepath.Join(e.clamDir(), "nightly-since") }

// clamFullFile is left by "Scan now", so the next run reads every file.
func (e *AppEnv) clamFullFile() string { return filepath.Join(e.clamDir(), "full-requested") }

func (e *AppEnv) clamInstalled() bool { _, err := os.Stat(e.path(clamBin)); return err == nil }

func (e *AppEnv) clamSaved() clamSettings {
	s := clamSettings{Scheduled: true, ScanHour: 3}
	if b, err := os.ReadFile(e.clamStateFile()); err == nil {
		var v clamSettings
		if json.Unmarshal(b, &v) == nil {
			if ok, err := clamValidate(v); err == nil {
				s = ok
			}
		}
	}
	return s
}

// clamMemoryMB reads the server's memory. 0 means unknown.
func (e *AppEnv) clamMemoryMB() int {
	b, err := os.ReadFile(e.path("/proc/meminfo"))
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			if kb, err := strconv.Atoi(f[1]); err == nil {
				return kb / 1024
			}
		}
	}
	return 0
}

// clamMemoryLimit is the scan's limit: as much as ClamAV needs, but leaving room for the server's own work.
func clamMemoryLimit(ramMB int) int {
	limit := ramMB - 150
	if limit > clamMaxMemMB {
		limit = clamMaxMemMB
	}
	if limit < 256 {
		limit = 256
	}
	return limit
}

// clamUnit and clamTimer are built from validated numbers only.
func clamUnit(self, stateDir string, memMB int) string {
	return fmt.Sprintf(`# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest malware scan (report only)

[Service]
Type=oneshot
ExecStart=%s %s -state-dir %s
Nice=19
IOSchedulingClass=idle
CPUQuota=50%%
MemoryMax=%dM
TimeoutStartSec=6h
ProtectSystem=strict
ReadWritePaths=-/var/lib/clamav -/var/log/clamav %s
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
`, self, ClamScanArg, stateDir, memMB, filepath.Join(stateDir, "clamav"))
}

func clamTimer(hour, minute int) string {
	return fmt.Sprintf(`# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest malware scan schedule

[Timer]
OnCalendar=*-*-* %02d:%02d:00
Unit=%s

[Install]
WantedBy=timers.target
`, hour, minute, clamScanSvc)
}

// clamEscape makes a hostile file name safe to store and show: control and format characters
// and invalid bytes become visible \xNN text, and the result has a size limit.
func clamEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r):
			for _, c := range []byte(string(r)) {
				fmt.Fprintf(&b, "\\x%02x", c)
			}
		default:
			b.WriteRune(r)
		}
		i += n
		if b.Len() > clamMaxPathBytes {
			return b.String()[:clamMaxPathBytes] + "…"
		}
	}
	return b.String()
}

type clamParsed struct {
	Scanned   int
	Infected  []clamInfected // escaped, capped
	Total     int
	Truncated bool
	Summary   bool
}

func clamAppFor(path string, dirs map[string]string) string {
	for dir, name := range dirs {
		if strings.HasPrefix(path, dir+"/") {
			return name
		}
	}
	return ""
}

// clamParseLog reads a clamscan log. File names are hostile: one can contain a newline and a fake
// "FOUND" line. So a line only counts when its path is inside an app folder and really exists, and
// the summary only counts after the last marker, which only clamscan can write last.
func (e *AppEnv) clamParseLog(r io.Reader, dirs map[string]string) clamParsed {
	var p clamParsed
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var infected []clamInfected
	summaryAt := -1
	lines := 0
	var tail []string
	for sc.Scan() {
		l := sc.Text()
		lines++
		if strings.Contains(l, "SCAN SUMMARY") {
			summaryAt = lines
			tail = nil
			continue
		}
		if summaryAt >= 0 {
			tail = append(tail, l)
			if len(tail) > 20 {
				tail = tail[1:]
			}
		}
		if !strings.HasSuffix(l, " FOUND") {
			continue
		}
		rest := strings.TrimSuffix(l, " FOUND")
		i := strings.LastIndex(rest, ": ")
		if i < 0 {
			continue
		}
		path, sig := rest[:i], rest[i+2:]
		if !clamSigRe.MatchString(sig) || clamAppFor(path, dirs) == "" {
			continue
		}
		// Counts files that exist, inside an app folder, and are not symlinks.
		if st, err := os.Lstat(e.path(path)); err != nil || !st.Mode().IsRegular() {
			continue
		}
		p.Total++
		if len(infected) < clamMaxInfected {
			infected = append(infected, clamInfected{Path: path, Signature: sig})
		} else {
			p.Truncated = true
		}
	}
	if err := sc.Err(); err != nil {
		p.Truncated = true
	}
	p.Infected = infected
	for _, l := range tail {
		if v, ok := strings.CutPrefix(l, "Scanned files:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				p.Scanned = n
				p.Summary = true
			}
		}
	}
	return p
}

// clamBuildResult groups findings per app, with limits and escaped paths.
func (e *AppEnv) clamBuildResult(p clamParsed, apps []appRecord, dirs map[string]string, files map[string]int) clamResult {
	res := clamResult{At: time.Now().UTC().Format(time.RFC3339), OK: true, ScannedFiles: p.Scanned, InfectedFiles: p.Total, Truncated: p.Truncated, Apps: []clamAppResult{}}
	byApp := map[string]*clamAppResult{}
	res.Apps = make([]clamAppResult, len(apps)) // sized first: pointers into a growing slice go stale
	for i, a := range apps {
		res.Apps[i] = clamAppResult{Name: a.Name, Files: files[a.Name], Infected: []clamInfected{}}
		byApp[a.Name] = &res.Apps[i]
	}
	for _, f := range p.Infected {
		r := byApp[clamAppFor(f.Path, dirs)]
		if r == nil {
			continue
		}
		if len(r.Infected) >= clamMaxPerApp {
			res.Truncated = true
			continue
		}
		r.Infected = append(r.Infected, clamInfected{Path: clamEscape(f.Path), Signature: f.Signature})
	}
	return res
}

// countFiles walks a folder for the per-app figure. Symlinks are never followed; a limit keeps a hostile tree short.
func countFiles(root string) int {
	n := 0
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if n++; n >= clamMaxWalkFiles {
				return filepath.SkipAll
			}
		}
		return nil
	})
	return n
}

func (e *AppEnv) clamHasSignatures() bool {
	m, _ := filepath.Glob(e.path(filepath.Join(clamDBDir, "*.cvd")))
	c, _ := filepath.Glob(e.path(filepath.Join(clamDBDir, "*.cld")))
	return len(m)+len(c) > 0
}

// clamMaxChanged is how many changed files a nightly scan lists; more than that and it reads everything.
const clamMaxChanged = 200_000

// clamFullEvery is the longest time between two full scans, for a server that was off on its full-scan day.
const clamFullEvery = 8 * 24 * time.Hour

// clamWantFull decides whether this run reads every file: the first scan, "Scan now", the chosen weekday,
// or a full scan that is overdue. It returns the time to read changes from when it is not full.
func (e *AppEnv) clamWantFull(now time.Time, saved clamSettings, last *clamResult) (bool, time.Time) {
	if _, err := os.Stat(e.clamFullFile()); err == nil {
		return true, time.Time{}
	}
	b, err := os.ReadFile(e.clamSinceFile())
	sec, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || perr != nil || sec <= 0 || sec > now.Unix() {
		return true, time.Time{}
	}
	if int(now.Weekday()) == saved.FullScanDay {
		return true, time.Time{}
	}
	if last == nil || last.LastFullAt == "" {
		return true, time.Time{}
	}
	lf, err := time.Parse(time.RFC3339, last.LastFullAt)
	if err != nil || now.Sub(lf) > clamFullEvery {
		return true, time.Time{}
	}
	return false, time.Unix(sec, 0)
}

// changedAppFiles lists every regular file in the apps changed after since (real paths, no root prefix).
// Unlike the website check it skips no folder and no file type: the nightly scan must see what the full
// scan would. It reads only file details, never contents. Links are never followed.
func (e *AppEnv) changedAppFiles(apps []appRecord, since time.Time, limit int) (files []string, perApp map[string]int, truncated bool) {
	perApp = map[string]int{}
	for _, a := range apps {
		root := e.path(filepath.Join(appsDir, a.Name))
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil || !fileChanged(info).After(since) {
				return nil
			}
			real := strings.TrimPrefix(p, strings.TrimSuffix(e.Root, "/"))
			if strings.ContainsAny(real, "\n\r") {
				return nil // clamscan's file list is one name per line; the weekly full scan still reads it
			}
			if len(files) >= limit {
				truncated = true
				return filepath.SkipAll
			}
			files = append(files, real)
			perApp[a.Name]++
			return nil
		})
		if truncated {
			break
		}
	}
	return files, perApp, truncated
}

// ClamScanRun is one nightly scan, run inside the scan unit: signatures, then clamscan over every app folder
// (full) or over the files changed since the last finished scan (servernest.io#422).
func (e *AppEnv) ClamScanRun(ctx context.Context) error {
	start := e.now()
	last := e.clamLastScan()
	full, since := e.clamWantFull(start, e.clamSaved(), last)
	lastFull := ""
	if last != nil {
		lastFull = last.LastFullAt
	}
	finish := func(res clamResult) error {
		if res.At == "" {
			res.At = time.Now().UTC().Format(time.RFC3339)
		}
		res.Full = full
		res.LastFullAt = lastFull
		if res.OK {
			if full {
				res.LastFullAt = res.At
			}
			// Only a finished scan moves "since" forward. A file changed during this scan is newer than
			// start, so the next scan reads it again.
			if err := writeAtomic(e.clamSinceFile(), strconv.FormatInt(start.Unix(), 10), 0o600); err != nil {
				return err
			}
			if full {
				_ = os.Remove(e.clamFullFile())
			}
		}
		b, err := json.Marshal(res)
		if err != nil {
			return err
		}
		return writeAtomic(e.clamResultFile(), string(b), 0o600)
	}
	if err := os.MkdirAll(e.clamDir(), 0o700); err != nil {
		return err
	}
	fail := func(msg string) error {
		_ = finish(clamResult{OK: false, Error: msg, Apps: []clamAppResult{}})
		return errors.New(msg)
	}
	if !e.clamInstalled() {
		return fail("ClamAV is not installed")
	}
	// A failed update is not fatal while older signatures exist; none at all is.
	updateErr := ""
	if out, err := e.Run(ctx, "freshclam", "--quiet"); err != nil {
		updateErr = lastLine(out, err)
	}
	if !e.clamHasSignatures() {
		return fail("the malware signatures could not be downloaded: " + updateErr)
	}
	apps := e.allApps()
	dirs := map[string]string{}
	for _, a := range apps {
		dirs[filepath.Join(appsDir, a.Name)] = a.Name
	}
	if len(apps) == 0 {
		return finish(clamResult{At: time.Now().UTC().Format(time.RFC3339), OK: true, Apps: []clamAppResult{}})
	}
	args := []string{"--infected", "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--log=" + e.clamLogFile()}
	files := map[string]int{}
	if !full {
		changed, perApp, truncated := e.changedAppFiles(apps, since, clamMaxChanged)
		switch {
		case truncated:
			full = true // too many changes to list: read everything tonight
		case len(changed) == 0:
			// Nothing new: no need to load about 1 GB of signatures.
			res := clamResult{At: time.Now().UTC().Format(time.RFC3339), OK: true, Apps: []clamAppResult{}}
			for _, a := range apps {
				res.Apps = append(res.Apps, clamAppResult{Name: a.Name, Infected: []clamInfected{}})
			}
			return finish(res)
		default:
			if err := writeAtomic(e.clamListFile(), strings.Join(changed, "\n")+"\n", 0o600); err != nil {
				return fail("could not prepare the scan")
			}
			args = append(args, "--file-list="+e.clamListFile())
			files = perApp
		}
	}
	if full {
		args = append([]string{"--recursive"}, args...)
		for _, a := range apps {
			d := filepath.Join(appsDir, a.Name)
			files[a.Name] = countFiles(e.path(d))
			args = append(args, d)
		}
	}
	_ = os.Remove(e.clamLogFile())
	out, runErr := e.Run(ctx, "clamscan", args...)
	// clamscan exits 1 when it found something; that is a normal result.
	var ee *exec.ExitError
	infectedFound := errors.As(runErr, &ee) && ee.ExitCode() == 1
	if runErr != nil && !infectedFound {
		return fail("the scan did not finish: " + lastLine(out, runErr))
	}
	f, err := os.Open(e.clamLogFile())
	if err != nil {
		return fail("the scan did not produce a report")
	}
	defer f.Close()
	parsed := e.clamParseLog(io.LimitReader(f, clamMaxLogBytes), dirs)
	res := e.clamBuildResult(parsed, apps, dirs, files)
	if !parsed.Summary {
		// Very large log, or the scan was cut off: say so rather than show a wrong count.
		res.OK = false
		res.Error = "the scan's report was too long to read in full"
	}
	return finish(res)
}

func (e *AppEnv) clamLastScan() *clamResult {
	st, err := os.Stat(e.clamResultFile())
	if err != nil || st.Size() > clamMaxResultSize {
		return nil
	}
	b, err := os.ReadFile(e.clamResultFile())
	if err != nil {
		return nil
	}
	var r clamResult
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}

func (e *AppEnv) clamStatus(ctx context.Context) map[string]any {
	saved := e.clamSaved()
	mem := e.clamMemoryMB()
	res := map[string]any{"installed": e.clamInstalled(), "enabled": saved.Enabled, "settings": saved, "memory_mb": mem,
		"memory_low": mem > 0 && mem < clamWarnMemMB, "memory_too_small": mem > 0 && mem < clamMinMemMB,
		"scanning": false, "signatures_at": "", "signature_age_hours": -1, "scan_problem": "", "last_scan": nil}
	if !e.clamInstalled() {
		return res
	}
	if out, _ := e.Run(ctx, "systemctl", "is-active", clamScanSvc); strings.HasPrefix(strings.TrimSpace(out), "activ") {
		res["scanning"] = true
	}
	if out, _ := e.Run(ctx, "systemctl", "show", "-p", "Result", "--value", clamScanSvc); strings.TrimSpace(out) == "oom-kill" {
		res["scan_problem"] = "The last scan ran out of memory and was stopped. ClamAV needs about 1 GB."
	}
	var newest time.Time
	for _, g := range []string{"*.cvd", "*.cld"} {
		m, _ := filepath.Glob(e.path(filepath.Join(clamDBDir, g)))
		for _, f := range m {
			if st, err := os.Stat(f); err == nil && st.ModTime().After(newest) {
				newest = st.ModTime()
			}
		}
	}
	if !newest.IsZero() {
		res["signatures_at"] = newest.UTC().Format(time.RFC3339)
		res["signature_age_hours"] = int(time.Since(newest).Hours())
	}
	if last := e.clamLastScan(); last != nil {
		res["last_scan"] = last
	}
	return res
}

func (e *AppEnv) clamSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p clamSettings
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	s, err := clamValidate(p)
	if err != nil {
		return nil, err
	}
	previous := e.clamSaved()
	save := func() error {
		if err := os.MkdirAll(e.clamDir(), 0o700); err != nil {
			return err
		}
		b, _ := json.Marshal(s)
		return writeAtomic(e.clamStateFile(), string(b), 0o600)
	}
	result := func(changed, installed bool) map[string]any {
		return map[string]any{"changed": changed, "installed": installed, "previous": previous, "settings": s, "status": e.clamStatus(ctx)}
	}
	if !s.Enabled {
		if e.clamInstalled() {
			// Turning off stops the schedule and any scan. ClamAV stays installed; it uses no memory while idle.
			if out, err := e.Run(ctx, "systemctl", "disable", "--now", clamScanTimer); err != nil && !strings.Contains(out, "not loaded") && !strings.Contains(out, "does not exist") {
				return nil, fmt.Errorf("could not turn ClamAV off: %s", lastLine(out, err))
			}
			_, _ = e.Run(ctx, "systemctl", "stop", clamScanSvc)
		}
		if err := save(); err != nil {
			return nil, err
		}
		_ = e.webScanSync(ctx)
		return result(true, false), nil
	}
	mem := e.clamMemoryMB()
	if mem > 0 && mem < clamMinMemMB {
		return nil, fmt.Errorf("this server has %d MB of memory. ClamAV needs about 1 GB just for its signatures, so it was not installed", mem)
	}
	installed := false
	if !e.clamInstalled() {
		if err := aptInstall(ctx, e.Run, "clamav", "clamav-freshclam"); err != nil {
			return nil, err
		}
		if !e.clamInstalled() {
			return nil, errors.New("ClamAV could not be installed")
		}
		installed = true
	}
	// The scan updates signatures itself, so nothing needs to run all the time.
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", "clamav-freshclam")
	_ = os.MkdirAll(e.clamDir(), 0o700)
	self := e.self()
	if !safeSelfPath(self) {
		return nil, errors.New("the agent is installed in an unexpected place, so the schedule was not set up")
	}
	unit, timer := e.path(filepath.Join(unitDir, clamScanSvc)), e.path(filepath.Join(unitDir, clamScanTimer))
	if err := writeAtomic(unit, clamUnit(self, e.StateDir, clamMemoryLimit(mem)), 0o644); err != nil {
		return nil, err
	}
	if err := writeAtomic(timer, clamTimer(s.ScanHour, s.ScanMinute), 0o644); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("could not set up the schedule: %s", lastLine(out, err))
	}
	if s.Scheduled {
		if out, err := e.Run(ctx, "systemctl", "enable", "--now", clamScanTimer); err != nil {
			return nil, fmt.Errorf("could not turn on the schedule: %s", lastLine(out, err))
		}
		// A time change needs the timer to read its file again.
		if out, err := e.Run(ctx, "systemctl", "restart", clamScanTimer); err != nil {
			return nil, fmt.Errorf("could not turn on the schedule: %s", lastLine(out, err))
		}
	} else if out, err := e.Run(ctx, "systemctl", "disable", "--now", clamScanTimer); err != nil && !strings.Contains(out, "not loaded") {
		return nil, fmt.Errorf("could not stop the schedule: %s", lastLine(out, err))
	}
	if err := save(); err != nil {
		return nil, err
	}
	_ = e.webScanSync(ctx) // the website check needs ClamAV on
	return result(true, installed), nil
}

var safePathRe = regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)

func safeSelfPath(p string) bool { return safePathRe.MatchString(p) }

func (e *AppEnv) clamScanNow(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	saved := e.clamSaved()
	if !saved.Enabled || !e.clamInstalled() {
		return nil, errors.New("turn ClamAV on first")
	}
	if out, _ := e.Run(ctx, "systemctl", "is-active", clamScanSvc); strings.HasPrefix(strings.TrimSpace(out), "activ") {
		return nil, errors.New("a scan is already running")
	}
	// "Scan now" reads every file (servernest.io#422).
	if err := os.MkdirAll(e.clamDir(), 0o700); err != nil {
		return nil, err
	}
	if err := writeAtomic(e.clamFullFile(), "1\n", 0o600); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "systemctl", "start", "--no-block", clamScanSvc); err != nil {
		return nil, fmt.Errorf("could not start the scan: %s", lastLine(out, err))
	}
	return map[string]any{"started": true, "status": e.clamStatus(ctx)}, nil
}

// ClamAVActions returns the ClamAV handlers.
func ClamAVActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"clamav.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.clamStatus(ctx), nil
		},
		"clamav.set":  e.clamSet,
		"clamav.scan": e.clamScanNow,
	}
}

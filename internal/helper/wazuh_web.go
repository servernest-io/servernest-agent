// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Wazuh for websites. On a server with the Wazuh agent, every app folder is
// watched (Wazuh file integrity monitoring, in real time) and every app's web
// server logs are read, so Wazuh's own web attack rules apply. Each app can be
// turned off. Changed website files are also checked with ClamAV: a timer looks
// for files whose change time (which a hacked site can't fake) is newer than the
// last check and scans them in one batch. Anything found is written as a
// standard clamd log line, which stock Wazuh rule 52502 already alerts on.
//
// On a Wazuh server that ServerNest installed, ServerNest's rules file lowers
// routine website file changes (deploys change thousands) and raises the
// classic signs of a hacked site.

const (
	wazuhWebBegin    = "<!-- ServerNest websites: managed by ServerNest, changes here are overwritten -->"
	wazuhWebEnd      = "<!-- ServerNest websites: end -->"
	wazuhWebLog      = "/var/log/servernest/website-malware.log"
	wazuhWebLogMax   = 5 << 20
	wazuhRulesFile   = wazuhDir + "/etc/rules/servernest_websites.xml"
	webScanSvc       = "servernest-webscan.service"
	webScanTimer     = "servernest-webscan.timer"
	webScanMaxFiles  = 20_000
	webScanMaxBytes  = 64 << 20 // ClamAV's own default scan size limit is close to this
	inotifyFile      = "/proc/sys/fs/inotify/max_user_watches"
	inotifySysctl    = "/etc/sysctl.d/60-servernest-inotify.conf"
	inotifyWantWatch = 524288
)

// Each Wazuh part checks its own settings with -t.
var wazuhAgentTests = []string{wazuhDir + "/bin/wazuh-agentd", wazuhDir + "/bin/wazuh-logcollector", wazuhDir + "/bin/wazuh-syscheckd"}

// WebScanArg is the agent subcommand the website scan unit runs.
const WebScanArg = "website-scan"

// Folders that change all the time and hold no code worth watching.
var webSkipDirs = []string{"node_modules", ".git", ".servernest-restore", "logs", "tmp", "sessions"}

// Folders that only hold generated files (caches, compiled views, logs): never worth starting ClamAV for.
var webSkipPaths = []string{"/wp-content/cache", "/storage/framework", "/storage/logs", "/bootstrap/cache", "/var/cache", "/var/log"}

// File types that can't run or hide code on a website: changes to these don't start ClamAV,
// which loads about 1 GB of signatures each time. Scripts, pages, SVG, archives and documents are still checked.
var webInertExt = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".avif": true, ".bmp": true, ".ico": true, ".tif": true, ".tiff": true,
	".mp4": true, ".webm": true, ".mov": true, ".m4v": true, ".mp3": true, ".ogg": true, ".wav": true, ".m4a": true, ".flac": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".css": true, ".map": true, ".log": true, ".txt": true, ".csv": true, ".md": true, ".lock": true,
}

// webScanGap is the least time between two ClamAV runs. Changes in between are kept and checked together,
// so nothing is missed; Wazuh still reports a PHP file in an upload folder straight away.
const webScanGap = 15 * time.Minute

// Substrings Wazuh skips (its "sregex" is a plain match with ^, $ and |).
const wazuhWebIgnore = "/node_modules/|/.git/|/wp-content/cache/|/storage/framework/|/storage/logs/|/var/cache/|.log$"

type wazuhWebSettings struct {
	Enabled bool     `json:"enabled"`
	Off     []string `json:"off"`
	// Who: watch website folders with Wazuh who-data (auditd), so alerts name the user and program
	// (servernest.io#428). Off by default: it costs about twice the agent's CPU while many files change.
	Who bool `json:"who,omitempty"`
}

// auditctlBin is where the audit tools live on every family we support (/sbin links here).
const auditctlBin = "/usr/sbin/auditctl"

type webScanResult struct {
	At        string         `json:"at"`
	OK        bool           `json:"ok"`
	Error     string         `json:"error,omitempty"`
	Files     int            `json:"files"`
	Truncated bool           `json:"truncated"`
	Infected  []clamInfected `json:"infected"`
}

func (e *AppEnv) wazuhWebStateFile() string { return filepath.Join(e.StateDir, "wazuh-websites.json") }
func (e *AppEnv) webScanSinceFile() string  { return filepath.Join(e.clamDir(), "website-since") }
func (e *AppEnv) webScanResultFile() string { return filepath.Join(e.clamDir(), "website-last.json") }
func (e *AppEnv) webScanListFile() string   { return filepath.Join(e.clamDir(), "website-files.txt") }
func (e *AppEnv) webScanLogFile() string    { return filepath.Join(e.clamDir(), "website-scan.log") }
func (e *AppEnv) webScanRanFile() string    { return filepath.Join(e.clamDir(), "website-clamscan-at") }

// wazuhWebSaved is on by default: nothing saved means every app is watched.
func (e *AppEnv) wazuhWebSaved() wazuhWebSettings {
	s := wazuhWebSettings{Enabled: true, Off: []string{}}
	b, err := os.ReadFile(e.wazuhWebStateFile())
	if err != nil {
		return s
	}
	var v wazuhWebSettings
	if json.Unmarshal(b, &v) != nil {
		return s
	}
	off := []string{}
	for _, n := range v.Off {
		if appNameRe.MatchString(n) && !slices.Contains(off, n) {
			off = append(off, n)
		}
	}
	return wazuhWebSettings{Enabled: v.Enabled, Off: off, Who: v.Who}
}

// watchedApps are the apps Wazuh watches with these settings.
func (e *AppEnv) watchedApps(s wazuhWebSettings) []string {
	out := []string{}
	if !s.Enabled {
		return out
	}
	for _, a := range e.allApps() {
		if !slices.Contains(s.Off, a.Name) {
			out = append(out, a.Name)
		}
	}
	return out
}

// Upload folders inside an app, as rule 100901 knows them. Their files are pictures and documents
// that can be large and many, so Wazuh checks them by size, date, owner and permissions, without
// reading them in full (servernest.io#423). A new PHP file there is still reported at once.
var (
	webUploadBases = []string{"", "public/", "public_html/", "web/"}
	webUploadDirs  = []string{"wp-content/uploads", "uploads", "storage/app/public"}
	webPartRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
)

const webMaxUploadDirs = 20

// realDir is true when every part of rel below root is a plain folder: no links, no odd names.
func realDir(root, rel string) bool {
	p := root
	for _, part := range strings.Split(rel, "/") {
		if !webPartRe.MatchString(part) {
			return false
		}
		p = filepath.Join(p, part)
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() {
			return false
		}
	}
	return true
}

// realDirName checks a relative folder name again where it goes into the settings file.
func realDirName(rel string) bool {
	parts := strings.Split(rel, "/")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !webPartRe.MatchString(p) {
			return false
		}
	}
	return true
}

// uploadDirs lists the app's upload folders that exist, relative to the app folder, at most webMaxUploadDirs.
func (e *AppEnv) uploadDirs(app string) []string {
	root := e.path(filepath.Join(appsDir, app))
	out := []string{}
	add := func(rel string) {
		if len(out) < webMaxUploadDirs && !slices.Contains(out, rel) && realDir(root, rel) {
			out = append(out, rel)
		}
	}
	for _, base := range webUploadBases {
		for _, d := range webUploadDirs {
			add(base + d)
		}
		// Drupal: sites/<site>/files, one per site.
		sites := base + "sites"
		if !realDir(root, sites) {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(root, sites))
		if err != nil {
			continue
		}
		for _, en := range entries {
			if en.IsDir() {
				add(sites + "/" + en.Name() + "/files")
			}
		}
	}
	return out
}

// wazuhWebBlock is the agent settings section. Built from validated app names and checked folder names only.
// When Nginx sits in front of Apache both log each request, so only Nginx's access log is read.
// uploads holds each app's upload folders (uploadDirs): a more specific entry, so its own settings apply there.
func wazuhWebBlock(apps, all []string, viaNginx map[string]bool, uploads map[string][]string, who bool) string {
	if len(apps) == 0 {
		return ""
	}
	// Real-time by default; who-data (auditd) when the owner asked to see who changed files (servernest.io#428).
	mode := "realtime"
	if who {
		mode = "whodata"
	}
	var b strings.Builder
	b.WriteString(wazuhWebBegin + "\n<ossec_config>\n  <syscheck>\n")
	for _, a := range apps {
		fmt.Fprintf(&b, "    <directories %s=\"yes\" check_all=\"yes\" tags=\"servernest-website,%s\">%s/%s</directories>\n", mode, a, appsDir, a)
		for _, d := range []string{"logs", "tmp", "sessions", ".servernest-restore"} {
			fmt.Fprintf(&b, "    <ignore>%s/%s/%s</ignore>\n", appsDir, a, d)
		}
		for _, u := range uploads[a] {
			if realDirName(u) {
				fmt.Fprintf(&b, "    <directories %s=\"yes\" check_all=\"yes\" check_sum=\"no\" tags=\"servernest-website,%s\">%s/%s/%s</directories>\n", mode, a, appsDir, a, u)
			}
		}
	}
	// Changes are seen live (realtime); the full re-read of every file runs once a day instead of twice.
	b.WriteString("    <frequency>86400</frequency>\n")
	b.WriteString("    <ignore type=\"sregex\">" + wazuhWebIgnore + "</ignore>\n  </syscheck>\n")
	for _, dir := range []string{nginxLogDir, apacheLogDir} {
		for _, kind := range []string{"access", "error"} {
			format := "apache"
			if kind == "error" {
				format = "syslog"
			}
			fmt.Fprintf(&b, "  <localfile>\n    <log_format>%s</log_format>\n    <location>%s/servernest-*.%s.log</location>\n", format, dir, kind)
			for _, a := range all {
				if !slices.Contains(apps, a) || (dir == apacheLogDir && kind == "access" && viaNginx[a]) {
					fmt.Fprintf(&b, "    <exclude>%s/servernest-%s.%s.log</exclude>\n", dir, a, kind)
				}
			}
			b.WriteString("  </localfile>\n")
		}
	}
	b.WriteString("  <localfile>\n    <log_format>syslog</log_format>\n    <location>" + wazuhWebLog + "</location>\n  </localfile>\n")
	b.WriteString("</ossec_config>\n" + wazuhWebEnd + "\n")
	return b.String()
}

// withoutWebBlock removes ServerNest's section, and nothing else.
func withoutWebBlock(conf []byte) []byte {
	i := bytes.Index(conf, []byte(wazuhWebBegin))
	if i < 0 {
		return conf
	}
	j := bytes.Index(conf[i:], []byte(wazuhWebEnd))
	if j < 0 {
		return conf
	}
	end := i + j + len(wazuhWebEnd)
	if end < len(conf) && conf[end] == '\n' {
		end++
	}
	return append(append([]byte{}, conf[:i]...), conf[end:]...)
}

// wazuhConfMode is ossec.conf's mode as Wazuh 4.x installs it (root:wazuh 0660).
const wazuhConfMode os.FileMode = 0o660

// wazuhWebSync writes the agent's website section and restarts the agent when it changed.
// The new settings are checked with Wazuh's own test first; on failure the old file stays.
func (e *AppEnv) wazuhWebSync(ctx context.Context) error {
	if !e.wazuhInstalled() || e.wazuhIsServer() {
		return nil
	}
	// ossec.conf sits in a folder the wazuh group can write: read it without following a link and
	// write it with the symlink-safe writer, fixed owner and mode (servernest.io#517).
	old, err := readRegularNoFollow(e.path(wazuhConf), wazuhConfMax)
	if err != nil {
		return errors.New("the Wazuh agent settings file is missing")
	}
	s := e.wazuhWebSaved()
	all := []string{}
	for _, a := range e.allApps() {
		all = append(all, a.Name)
	}
	apps := e.watchedApps(s)
	viaNginx := map[string]bool{}
	for _, a := range all {
		if _, err := os.Stat(e.path(filepath.Join(nginxLogDir, "servernest-"+a+".access.log"))); err == nil {
			viaNginx[a] = true
		}
	}
	base := withoutWebBlock(old)
	next := base
	uploads := map[string][]string{}
	for _, a := range apps {
		uploads[a] = e.uploadDirs(a)
	}
	if block := wazuhWebBlock(apps, all, viaNginx, uploads, s.Who); block != "" {
		if len(next) > 0 && next[len(next)-1] != '\n' {
			next = append(next, '\n')
		}
		next = append(append([]byte{}, next...), block...)
	}
	if bytes.Equal(next, old) {
		return nil
	}
	if len(apps) > 0 {
		_ = os.MkdirAll(e.path(filepath.Dir(wazuhWebLog)), 0o750)
		if f, err := os.OpenFile(e.path(wazuhWebLog), os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o640); err == nil {
			_ = f.Close()
		}
		e.raiseInotify(apps)
	}
	if err := e.wazuhWriteRootWazuh(wazuhConf, string(next), wazuhConfMode); err != nil {
		return err
	}
	for _, bin := range wazuhAgentTests {
		if _, err := os.Stat(e.path(bin)); err != nil {
			continue
		}
		if out, err := e.Run(ctx, bin, "-t"); err != nil {
			_ = e.wazuhWriteRootWazuh(wazuhConf, string(old), wazuhConfMode)
			return fmt.Errorf("Wazuh did not accept the website settings, so nothing changed: %s", lastLine(out, err))
		}
	}
	if out, err := e.Run(ctx, "systemctl", "restart", "wazuh-agent"); err != nil {
		return fmt.Errorf("could not restart the Wazuh agent: %s", lastLine(out, err))
	}
	return nil
}

// raiseInotify makes room for real-time watching: one watch per folder.
func (e *AppEnv) raiseInotify(apps []string) {
	b, err := os.ReadFile(e.path(inotifyFile))
	if err != nil {
		return
	}
	cur, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || cur >= inotifyWantWatch {
		return
	}
	dirs := 0
	for _, a := range apps {
		dirs += countDirs(e.path(filepath.Join(appsDir, a)))
	}
	if dirs*2 < cur {
		return
	}
	if writeAtomic(e.path(inotifySysctl), fmt.Sprintf("# Managed by ServerNest: room for Wazuh to watch website folders.\nfs.inotify.max_user_watches = %d\n", inotifyWantWatch), 0o644) == nil {
		_ = os.WriteFile(e.path(inotifyFile), []byte(strconv.Itoa(inotifyWantWatch)), 0o644)
	}
}

func countDirs(root string) int {
	n := 0
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			n++
		}
		if n > clamMaxWalkFiles {
			return filepath.SkipAll
		}
		return nil
	})
	return n
}

// webScanUnit runs the scan with the same limits as the nightly ClamAV scan, read-only.
func webScanUnit(self, stateDir string, memMB int) string {
	return fmt.Sprintf(`# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest website check: changed files, with ClamAV (report only)

[Service]
Type=oneshot
ExecStart=%s %s -state-dir %s
Nice=19
IOSchedulingClass=idle
CPUQuota=50%%
MemoryMax=%dM
TimeoutStartSec=1h
ProtectSystem=strict
ReadWritePaths=-/var/lib/clamav -/var/log/servernest %s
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
`, self, WebScanArg, stateDir, memMB, filepath.Join(stateDir, "clamav"))
}

const webScanTimerUnit = `# Managed by ServerNest. Changes here are overwritten.
[Unit]
Description=ServerNest website check every 5 minutes

[Timer]
OnBootSec=5min
OnUnitInactiveSec=5min
Unit=` + webScanSvc + `

[Install]
WantedBy=timers.target
`

// webScanApps are the apps whose changed files ClamAV checks: watched by Wazuh or by website file alerts (#204).
func (e *AppEnv) webScanApps() []string {
	apps := e.fileWatchedApps()
	if e.wazuhInstalled() && !e.wazuhIsServer() {
		for _, a := range e.watchedApps(e.wazuhWebSaved()) {
			if !slices.Contains(apps, a) {
				apps = append(apps, a)
			}
		}
	}
	slices.Sort(apps)
	return apps
}

// webScanSync turns the 5-minute check on when ClamAV is on and some website is watched (by Wazuh
// or by website file alerts), and off otherwise.
func (e *AppEnv) webScanSync(ctx context.Context) error {
	want := !e.wazuhIsServer() && e.clamInstalled() && e.clamSaved().Enabled && len(e.webScanApps()) > 0
	unit, timer := e.path(filepath.Join(unitDir, webScanSvc)), e.path(filepath.Join(unitDir, webScanTimer))
	if !want {
		if _, err := os.Stat(timer); err == nil {
			_, _ = e.Run(ctx, "systemctl", "disable", "--now", webScanTimer)
		}
		return nil
	}
	self := e.self()
	if !safeSelfPath(self) {
		return errors.New("the agent is installed in an unexpected place, so the website check was not set up")
	}
	u := webScanUnit(self, e.StateDir, clamMemoryLimit(e.clamMemoryMB()))
	cu, _ := os.ReadFile(unit)
	ct, _ := os.ReadFile(timer)
	if string(cu) == u && string(ct) == webScanTimerUnit {
		if out, _ := e.Run(ctx, "systemctl", "is-enabled", webScanTimer); strings.TrimSpace(out) == "enabled" {
			return nil
		}
	}
	if err := writeAtomic(unit, u, 0o644); err != nil {
		return err
	}
	if err := writeAtomic(timer, webScanTimerUnit, 0o644); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("could not set up the website check: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", webScanTimer); err != nil {
		return fmt.Errorf("could not turn on the website check: %s", lastLine(out, err))
	}
	return nil
}

func fileChanged(info fs.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		c := time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
		if m := info.ModTime(); m.After(c) {
			return m
		}
		return c
	}
	return info.ModTime()
}

// changedWebFiles lists regular files in the watched apps changed after since, real paths (no root prefix).
func (e *AppEnv) changedWebFiles(apps []string, since time.Time) (files []string, truncated bool) {
	for _, a := range apps {
		root := e.path(filepath.Join(appsDir, a))
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != root && slices.Contains(webSkipDirs, d.Name()) {
					return filepath.SkipDir
				}
				rel := strings.TrimPrefix(p, root)
				for _, skip := range webSkipPaths {
					if strings.HasSuffix(rel, skip) {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil // never follow a link
			}
			if webInertExt[strings.ToLower(filepath.Ext(d.Name()))] {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > webScanMaxBytes || !fileChanged(info).After(since) {
				return nil
			}
			real := strings.TrimPrefix(p, strings.TrimSuffix(e.Root, "/"))
			if strings.ContainsAny(real, "\n\r") {
				return nil // clamscan's file list is one name per line
			}
			if len(files) >= webScanMaxFiles {
				truncated = true
				return filepath.SkipAll
			}
			files = append(files, real)
			return nil
		})
		if truncated {
			break
		}
	}
	return files, truncated
}

// WebScanRun is one check: the website files changed since the last check, scanned in one batch.
func (e *AppEnv) WebScanRun(ctx context.Context) error {
	start := time.Now()
	finish := func(r webScanResult) error {
		r.At = start.UTC().Format(time.RFC3339)
		if r.Infected == nil {
			r.Infected = []clamInfected{}
		}
		b, _ := json.Marshal(r)
		_ = os.MkdirAll(e.clamDir(), 0o700)
		return writeAtomic(e.webScanResultFile(), string(b), 0o600)
	}
	if !e.clamInstalled() || !e.clamHasSignatures() {
		return finish(webScanResult{OK: false, Error: "ClamAV is not ready"})
	}
	apps := e.webScanApps()
	if err := os.MkdirAll(e.clamDir(), 0o700); err != nil {
		return err
	}
	saveSince := func() error {
		return writeAtomic(e.webScanSinceFile(), strconv.FormatInt(start.Unix(), 10), 0o600)
	}
	b, err := os.ReadFile(e.webScanSinceFile())
	sec, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || perr != nil {
		// First run: the nightly scan covers what is already there (its first run and the weekly one read every file).
		if err := saveSince(); err != nil {
			return err
		}
		return finish(webScanResult{OK: true})
	}
	files, truncated := e.changedWebFiles(apps, time.Unix(sec, 0))
	if len(files) == 0 {
		if err := saveSince(); err != nil {
			return err
		}
		return finish(webScanResult{OK: true})
	}
	// Light on the server: ClamAV starts at most once per webScanGap. Until then the changes wait,
	// "since" is not moved, and the last result stays as it is.
	if rb, err := os.ReadFile(e.webScanRanFile()); err == nil {
		if last, err := strconv.ParseInt(strings.TrimSpace(string(rb)), 10, 64); err == nil && start.Sub(time.Unix(last, 0)) < webScanGap {
			return nil
		}
	}
	if err := writeAtomic(e.webScanRanFile(), strconv.FormatInt(start.Unix(), 10), 0o600); err != nil {
		return err
	}
	if err := writeAtomic(e.webScanListFile(), strings.Join(files, "\n")+"\n", 0o600); err != nil {
		return err
	}
	_ = os.Remove(e.webScanLogFile())
	out, runErr := e.Run(ctx, "clamscan", "--infected", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
		"--file-list="+e.webScanListFile(), "--log="+e.webScanLogFile())
	var ee *exec.ExitError
	if runErr != nil && !(errors.As(runErr, &ee) && ee.ExitCode() == 1) {
		return finish(webScanResult{OK: false, Error: "the check did not finish: " + lastLine(out, runErr), Files: len(files)})
	}
	dirs := map[string]string{}
	for _, a := range apps {
		dirs[filepath.Join(appsDir, a)] = a
	}
	f, err := os.Open(e.webScanLogFile())
	if err != nil {
		return finish(webScanResult{OK: false, Error: "the check did not produce a report", Files: len(files)})
	}
	parsed := e.clamParseLog(io.LimitReader(f, clamMaxLogBytes), dirs)
	_ = f.Close()
	if err := e.webScanReport(parsed.Infected, start); err != nil {
		return finish(webScanResult{OK: false, Error: "could not write the report for Wazuh", Files: len(files)})
	}
	if err := saveSince(); err != nil {
		return err
	}
	return finish(webScanResult{OK: parsed.Summary, Files: len(files), Truncated: truncated, Infected: parsed.Infected})
}

// webScanReport writes one clamd-style syslog line per finding, which Wazuh's rule 52502 alerts on.
// Paths are already escaped, so a file name can't add a line of its own.
func (e *AppEnv) webScanReport(found []clamInfected, at time.Time) error {
	if len(found) == 0 {
		return nil
	}
	p := e.path(wazuhWebLog)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	if st, err := os.Stat(p); err == nil && st.Size() > wazuhWebLogMax {
		_ = os.Rename(p, p+".1")
	}
	host, _ := os.Hostname()
	if !wazuhHostRe.MatchString(host) {
		host = "localhost"
	}
	var b strings.Builder
	for _, x := range found {
		fmt.Fprintf(&b, "%s %s clamd[%d]: %s: %s FOUND\n", at.Format(time.Stamp), host, os.Getpid(), clamEscape(x.Path), x.Signature)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}

func (e *AppEnv) webScanLast() *webScanResult {
	st, err := os.Stat(e.webScanResultFile())
	if err != nil || st.Size() > clamMaxResultSize {
		return nil
	}
	b, err := os.ReadFile(e.webScanResultFile())
	if err != nil {
		return nil
	}
	var r webScanResult
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}

// wazuhWebStatus is the website part of the Wazuh status on an agent server.
func (e *AppEnv) wazuhWebStatus(ctx context.Context) map[string]any {
	s := e.wazuhWebSaved()
	names := []string{}
	for _, a := range e.allApps() {
		names = append(names, a.Name)
	}
	conf, _ := os.ReadFile(e.path(wazuhConf))
	res := map[string]any{"enabled": s.Enabled, "off": s.Off, "apps": names,
		"watching": bytes.Contains(conf, []byte(wazuhWebBegin)),
		"clamav":   e.clamInstalled() && e.clamSaved().Enabled, "checking_files": false, "last_check": nil,
		// servernest.io#428: who-data on, and this agent can do it (the API only sends "who" when it can).
		"who": s.Who, "can_who_data": true}
	if out, _ := e.Run(ctx, "systemctl", "is-enabled", webScanTimer); strings.TrimSpace(out) == "enabled" {
		res["checking_files"] = true
	}
	if r := e.webScanLast(); r != nil {
		res["last_check"] = r
	}
	return res
}

func (e *AppEnv) wazuhWebSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p wazuhWebSettings
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if len(p.Off) > 500 {
		return nil, errors.New("too many apps")
	}
	off := []string{}
	for _, n := range p.Off {
		if !appNameRe.MatchString(n) {
			return nil, errors.New("unknown app name")
		}
		if !slices.Contains(off, n) {
			off = append(off, n)
		}
	}
	if !e.wazuhInstalled() || e.wazuhIsServer() {
		return nil, errors.New("install the Wazuh agent on this server first")
	}
	previous := e.wazuhWebSaved()
	s := wazuhWebSettings{Enabled: p.Enabled, Off: off, Who: p.Who && p.Enabled}
	if s.Who {
		if err := e.auditdReady(ctx); err != nil {
			return nil, err
		}
	}
	b, _ := json.Marshal(s)
	if err := writeAtomic(e.wazuhWebStateFile(), string(b), 0o600); err != nil {
		return nil, err
	}
	if err := e.wazuhWebSync(ctx); err != nil {
		pb, _ := json.Marshal(previous)
		_ = writeAtomic(e.wazuhWebStateFile(), string(pb), 0o600)
		return nil, err
	}
	if err := e.webScanSync(ctx); err != nil {
		return nil, err
	}
	return e.wazuhStatus(ctx), nil
}

// afterAppChange keeps website watching in step with the app list. It never fails the app change.
func (e *AppEnv) afterAppChange(h ops.Handler) ops.Handler {
	return func(ctx context.Context, op *ops.Operation) (any, error) {
		res, err := h(ctx, op)
		if err != nil {
			return res, err
		}
		e.fileAlertPrune()
		if !e.wazuhInstalled() {
			_ = e.webScanSync(ctx) // website file alerts (#204) start or stop the ClamAV check too
			return res, err
		}
		// A removed app leaves the "off" list, so a new app with its name starts watched.
		if b, rerr := os.ReadFile(e.wazuhWebStateFile()); rerr == nil {
			var s wazuhWebSettings
			if json.Unmarshal(b, &s) == nil {
				names := map[string]bool{}
				for _, a := range e.allApps() {
					names[a.Name] = true
				}
				off := []string{}
				for _, n := range s.Off {
					if names[n] {
						off = append(off, n)
					}
				}
				if len(off) != len(s.Off) {
					s.Off = off
					nb, _ := json.Marshal(s)
					_ = writeAtomic(e.wazuhWebStateFile(), string(nb), 0o600)
				}
			}
		}
		_ = e.wazuhWebSync(ctx)
		_ = e.webScanSync(ctx)
		return res, err
	}
}

// wazuhRules is ServerNest's rules file for a Wazuh server it installed.
// Website file changes are routine (deploys, updates), so they drop to level 3;
// the signs of a hacked site rise above the page's level 7 line.
const wazuhRules = `<!-- Managed by ServerNest. Changes here are overwritten. -->
<group name="servernest,website,">
  <rule id="100900" level="3">
    <if_sid>550,553,554</if_sid>
    <field name="file" type="pcre2">^/srv/apps/</field>
    <description>Website file changed: $(file)</description>
  </rule>
  <rule id="100901" level="10">
    <if_sid>100900</if_sid>
    <!-- Only real upload folders (WordPress, Laravel, Drupal, Joomla, plain uploads/), never caches, vendor or node_modules. -->
    <field name="file" type="pcre2">^/srv/apps/[^/]+/(?!(?:.*/)?(?:vendor|node_modules)/)(?:.*/)?(?:wp-content/uploads|uploads|sites/[^/]+/files|storage/app/public|public/storage)/.*\.(?i:php[0-9]?|phtml|phar)$|^/srv/apps/[^/]+/(?:public/|public_html/|web/)?images/.*\.(?i:php[0-9]?|phtml|phar)$</field>
    <description>PHP file in a website upload folder, a common sign of a hacked site: $(file)</description>
  </rule>
  <rule id="100902" level="8">
    <if_sid>100900</if_sid>
    <field name="file" type="pcre2">(?i)/(wp-config\.php|\.htaccess|\.user\.ini)$</field>
    <description>Important website settings file changed: $(file)</description>
  </rule>
  <rule id="100903" level="12">
    <if_sid>52502</if_sid>
    <match>/srv/apps/</match>
    <description>ClamAV found malware in a website file</description>
  </rule>
</group>
`

var wazuhRulesRe = regexp.MustCompile(`^<!-- Managed by ServerNest\.`)

// WazuhRulesSync keeps ServerNest's rules on a Wazuh server it installed, checked by Wazuh before a restart.
func WazuhRulesSync(ctx context.Context, e *AppEnv) error {
	if !e.wazuhIsServer() {
		return nil
	}
	p := e.path(wazuhRulesFile)
	old, err := os.ReadFile(p)
	if err == nil && string(old) == wazuhRules {
		return nil
	}
	if err == nil && !wazuhRulesRe.Match(old) {
		return errors.New("a rules file not made by ServerNest is in the way, so it was left alone")
	}
	if err := writeAtomic(p, wazuhRules, 0o660); err != nil {
		return err
	}
	_ = e.wazuhOwn(wazuhRulesFile)
	if out, err := e.Run(ctx, wazuhAnalysisd, "-t"); err != nil {
		if old != nil {
			_ = writeAtomic(p, string(old), 0o660)
		} else {
			_ = os.Remove(p)
		}
		return fmt.Errorf("Wazuh did not accept the website rules: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", "wazuh-manager"); err != nil {
		return fmt.Errorf("could not restart the Wazuh server: %s", lastLine(out, err))
	}
	return nil
}

// WazuhWebStartup brings an agent's website watching and rules up to date after an upgrade.
func WazuhWebStartup(ctx context.Context, e *AppEnv) error {
	if err := WazuhRulesSync(ctx, e); err != nil {
		return err
	}
	if err := e.wazuhWebSync(ctx); err != nil {
		return err
	}
	return e.webScanSync(ctx)
}

// auditdReady installs and starts the audit service that Wazuh who-data needs (servernest.io#428), from the
// system's own signed packages. Containers and some VPS kernels don't allow it: then this says so plainly and
// nothing changes. Wazuh adds its own audit rules for the watched folders only.
func (e *AppEnv) auditdReady(ctx context.Context) error {
	const notStarted = "Couldn't turn on \"who changed it\": the audit service didn't start on this server. Website watching goes on as before"
	if _, err := os.Stat(e.path(auditctlBin)); err != nil {
		if err := aptInstall(ctx, e.Run, "auditd"); err != nil {
			return fmt.Errorf("Couldn't turn on \"who changed it\": %w", err)
		}
		if _, err := os.Stat(e.path(auditctlBin)); err != nil {
			return errors.New(notStarted)
		}
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "--now", "auditd"); err != nil {
		return fmt.Errorf("%s (%s)", notStarted, lastLine(out, err))
	}
	// The kernel must accept audit requests from here; in a container it refuses.
	if out, err := e.Run(ctx, auditctlBin, "-s"); err != nil || !strings.Contains(out, "enabled") {
		return errors.New(notStarted)
	}
	return nil
}

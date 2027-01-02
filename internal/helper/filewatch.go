// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Website file alerts (servernest.io#204): the signs of a hacked website, found by ServerNest's own
// helper, on every server, with no Wazuh server and no open ports.
//
// Every few minutes the helper walks each app folder for files whose change time (ctime, which a
// hacked site can't fake) is newer than the last walk, and looks for:
//   - upload_code:    a PHP or other script file in an upload folder (urgent),
//   - config_changed: wp-config.php, .htaccess, .user.ini or php.ini changed (warning),
//   - code_changed:   other PHP files changed (warning, one summary per app),
//   - malware:        ClamAV found malware (urgent), from its nightly scan and its check of
//     changed files (wazuh_web.go), when ClamAV is on.
//
// Changes made while ServerNest's own change ran (a deploy, restore, install, ...) are expected and
// not reported: the helper remembers when those ran (ChangeWindows). Only names, paths relative to
// the app folder (escaped, short) and times leave the server; never file contents. Like the Git
// checks, results go to a small file that only the agent's group can read, and the agent sends
// them with its normal metrics. Nothing here is reachable through the socket.

// FileAlertsFile is where the helper writes the recent alerts (inside the socket folder; root:agent 0640).
const FileAlertsFile = "/run/servernest-helper/file-alerts.json"

const (
	fileWatchStartGap = 2 * time.Minute
	fileWatchTick     = 5 * time.Minute
	fileWatchMaxFiles = 300_000 // files looked at per walk; a hostile tree can't keep the helper busy
	fileAlertsKeep    = 24 * time.Hour
	fileAlertsMax     = 100
	fileAlertPathMax  = 200
	fileWatchQuietPad = time.Minute // a change's own writes can land a little after it reports back
)

// File alert rules. The API knows the same four names.
const (
	FileRuleUploadCode    = "upload_code"
	FileRuleConfigChanged = "config_changed"
	FileRuleCodeChanged   = "code_changed"
	FileRuleMalware       = "malware"
)

// PHP and other script files. In an upload folder these are the classic web shell.
var fileCodeExt = map[string]bool{".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true,
	".php8": true, ".pht": true, ".phar": true, ".phps": true}

var fileScriptExt = map[string]bool{".cgi": true, ".pl": true, ".py": true, ".sh": true, ".asp": true, ".aspx": true, ".jsp": true}

var fileConfigNames = map[string]bool{"wp-config.php": true, ".htaccess": true, ".user.ini": true, "php.ini": true}

// Folder names that hold visitors' uploads in common apps (WordPress, Laravel, Drupal, Magento, ...).
var fileUploadDirs = map[string]bool{"uploads": true, "upload": true, "media": true}

var fileUploadPaths = []string{"/sites/default/files/", "/storage/app/public/", "/public/storage/"}

// FileAlert is one finding. Sent to ServerNest as is.
type FileAlert struct {
	ID        string `json:"id"`              // the same finding always has the same ID
	Found     string `json:"found"`           // when the helper found it (RFC 3339, UTC)
	At        string `json:"at"`              // when the file changed (malware: when the scan ran)
	App       string `json:"app"`             // the app's name
	Rule      string `json:"rule"`            // one of the FileRule names
	Path      string `json:"path"`            // relative to the app folder, escaped; code_changed: one example
	Count     int    `json:"count,omitempty"` // code_changed: how many files
	Signature string `json:"signature,omitempty"`
}

// fileAlertSettings: on by default for every app; an owner can turn it off, or off for some apps.
type fileAlertSettings struct {
	Enabled bool     `json:"enabled"`
	Off     []string `json:"off"`
}

func (e *AppEnv) fileAlertStateFile() string { return filepath.Join(e.StateDir, "file-alerts.json") }
func (e *AppEnv) fileWatchSinceFile() string { return filepath.Join(e.StateDir, "file-watch-since") }
func (e *AppEnv) fileAlertsSavedFile() string {
	return filepath.Join(e.StateDir, "file-alerts-recent.json")
}

func (e *AppEnv) fileAlertSaved() fileAlertSettings {
	s := fileAlertSettings{Enabled: true, Off: []string{}}
	if b, err := os.ReadFile(e.fileAlertStateFile()); err == nil {
		var v fileAlertSettings
		if json.Unmarshal(b, &v) == nil {
			s.Enabled = v.Enabled
			for _, n := range v.Off {
				if appNameRe.MatchString(n) && !slices.Contains(s.Off, n) {
					s.Off = append(s.Off, n)
				}
			}
		}
	}
	return s
}

// fileAlertPrune drops removed apps from the "off" list, so a new app with the same name is watched.
func (e *AppEnv) fileAlertPrune() {
	b, err := os.ReadFile(e.fileAlertStateFile())
	if err != nil {
		return
	}
	s := e.fileAlertSaved()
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
	if len(off) == len(s.Off) {
		return
	}
	s.Off = off
	nb, _ := json.Marshal(s)
	if string(nb) != string(b) {
		_ = writeAtomic(e.fileAlertStateFile(), string(nb), 0o600)
	}
}

// fileWatchedApps are the apps whose files are watched now.
func (e *AppEnv) fileWatchedApps() []string {
	s := e.fileAlertSaved()
	if !s.Enabled {
		return nil
	}
	var out []string
	for _, a := range e.allApps() {
		if !slices.Contains(s.Off, a.Name) {
			out = append(out, a.Name)
		}
	}
	return out
}

// ChangeWindows remembers when ServerNest's own changes ran, for the last day.
type ChangeWindows struct {
	mu sync.Mutex
	w  [][2]time.Time
}

// Add records one change that ran from start to end.
func (c *ChangeWindows) Add(start, end time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cut := end.Add(-fileAlertsKeep)
	keep := c.w[:0]
	for _, x := range c.w {
		if x[1].After(cut) {
			keep = append(keep, x)
		}
	}
	c.w = append(keep, [2]time.Time{start, end})
}

// Quiet reports whether t falls inside one of ServerNest's own changes (with a little room after it).
func (c *ChangeWindows) Quiet(t time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.w {
		if !t.Before(x[0].Add(-2*time.Second)) && !t.After(x[1].Add(fileWatchQuietPad)) {
			return true
		}
	}
	return false
}

// FileWatcher looks for the signs of a hacked website every few minutes.
type FileWatcher struct {
	Env     *AppEnv
	Out     string
	GID     int
	Log     *slog.Logger
	Now     func() time.Time
	Changes *ChangeWindows
	alerts  []FileAlert
	loaded  bool
}

// Run checks until ctx ends.
func (w *FileWatcher) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(fileWatchStartGap):
	}
	t := time.NewTicker(fileWatchTick)
	defer t.Stop()
	for {
		if err := w.Tick(); err != nil && w.Log != nil {
			w.Log.Warn("file alerts", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func fileAlertID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}

// fileRel is the path inside the app folder, escaped and short, for showing.
func fileRel(rel string) string {
	return clamEscape(truncate(strings.TrimPrefix(rel, "/"), fileAlertPathMax))
}

// isUploadPath: is this file inside a folder that holds visitors' uploads?
func isUploadPath(rel string) bool {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	for _, p := range parts[:len(parts)-1] {
		if fileUploadDirs[strings.ToLower(p)] {
			return true
		}
	}
	for _, p := range fileUploadPaths {
		if strings.Contains("/"+rel, p) {
			return true
		}
	}
	return false
}

// harmlessIndex: many plugins put a tiny "Silence is golden" index.php in each upload folder.
func harmlessIndex(path string, info fs.FileInfo) bool {
	if info.Name() != "index.php" || info.Size() > 200 {
		return false
	}
	// The app's user can swap the file after the walk saw it: never follow a link, never wait on a
	// pipe, and check what was opened is still a small regular file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- inside an app folder, read at most 200 bytes
	if err != nil {
		return false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 200 {
		return false
	}
	b, _ := io.ReadAll(io.LimitReader(f, 201))
	// Only PHP tags and comments, no code at all.
	return strings.TrimSpace(phpNoCodeRe.ReplaceAllString(string(b), "")) == ""
}

var phpNoCodeRe = regexp.MustCompile(`(?s)<\?php|\?>|/\*.*?\*/|(//|#)[^\n]*`)

// walkApp looks at one app's files changed after since, outside ServerNest's own changes.
func (w *FileWatcher) walkApp(app string, since, now time.Time, budget *int) []FileAlert {
	root := w.Env.path(filepath.Join(appsDir, app))
	found := now.UTC().Format(time.RFC3339)
	var out []FileAlert
	var code []string
	var newest time.Time
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if *budget <= 0 {
			return filepath.SkipAll
		}
		*budget--
		rel := strings.TrimPrefix(p, root)
		if d.IsDir() {
			if p != root && slices.Contains(webSkipDirs, d.Name()) {
				return filepath.SkipDir
			}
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
		name := d.Name()
		ext := strings.ToLower(filepath.Ext(name))
		isCode, isScript := fileCodeExt[ext], fileScriptExt[ext]
		if !isCode && !isScript && !fileConfigNames[strings.ToLower(name)] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		at := fileChanged(info)
		if !at.After(since) || w.Changes.Quiet(at) {
			return nil
		}
		atS := at.UTC().Format(time.RFC3339)
		upload := (isCode || isScript) && isUploadPath(rel)
		if upload && harmlessIndex(p, info) {
			return nil // a plugin's empty index.php that stops folder listings
		}
		switch {
		case upload:
			out = append(out, FileAlert{ID: fileAlertID(app, FileRuleUploadCode, rel, atS), Found: found, At: atS, App: app,
				Rule: FileRuleUploadCode, Path: fileRel(rel)})
		case fileConfigNames[strings.ToLower(name)]:
			out = append(out, FileAlert{ID: fileAlertID(app, FileRuleConfigChanged, rel, atS), Found: found, At: atS, App: app,
				Rule: FileRuleConfigChanged, Path: fileRel(rel)})
		case isCode:
			code = append(code, rel)
			if at.After(newest) {
				newest = at
			}
		}
		return nil
	})
	if len(code) > 0 {
		atS := newest.UTC().Format(time.RFC3339)
		out = append(out, FileAlert{ID: fileAlertID(app, FileRuleCodeChanged, atS, code[0]), Found: found, At: atS, App: app,
			Rule: FileRuleCodeChanged, Path: fileRel(code[0]), Count: len(code)})
	}
	return out
}

// malwareAlerts turns ClamAV's latest findings (nightly scan and changed-file check) into alerts.
// Each finding keeps the time of the scan that found it: giving an old nightly finding the time of a
// newer, clean changed-file check made a 9-day-old result look new (seen on a Rocky Linux test server, 2026-11-17).
// A file that is no longer there is not reported: the scan result is older than its removal.
func (w *FileWatcher) malwareAlerts(apps []string, now time.Time) []FileAlert {
	type finding struct {
		clamInfected
		at string
	}
	var found []finding
	if r := w.Env.clamLastScan(); r != nil {
		for _, a := range r.Apps {
			for _, f := range a.Infected {
				found = append(found, finding{f, r.At})
			}
		}
	}
	if r := w.Env.webScanLast(); r != nil {
		for _, f := range r.Infected {
			found = append(found, finding{f, r.At})
		}
	}
	var out []FileAlert
	for _, f := range found {
		if _, err := os.Lstat(w.Env.path(f.Path)); err != nil {
			continue
		}
		for _, app := range apps {
			prefix := filepath.Join(appsDir, app) + "/"
			if !strings.HasPrefix(f.Path, prefix) {
				continue
			}
			rel := strings.TrimPrefix(f.Path, prefix)
			out = append(out, FileAlert{ID: fileAlertID(app, FileRuleMalware, rel, f.Signature), Found: now.UTC().Format(time.RFC3339),
				At: f.at, App: app, Rule: FileRuleMalware, Path: fileRel(rel), Signature: truncate(f.Signature, 120)})
		}
	}
	return out
}

func (w *FileWatcher) load() {
	if w.loaded {
		return
	}
	w.loaded = true
	if b, err := os.ReadFile(w.Env.fileAlertsSavedFile()); err == nil {
		_ = json.Unmarshal(b, &w.alerts)
	}
}

// Tick is one walk. The first one only notes the time: what is already there is not news.
func (w *FileWatcher) Tick() error {
	now := w.Now()
	w.load()
	apps := w.Env.fileWatchedApps()
	b, err := os.ReadFile(w.Env.fileWatchSinceFile())
	since, perr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if err == nil && perr == nil && len(apps) > 0 {
		budget := fileWatchMaxFiles
		var fresh []FileAlert
		for _, a := range apps {
			fresh = append(fresh, w.walkApp(a, since, now, &budget)...)
		}
		fresh = append(fresh, w.malwareAlerts(apps, now)...)
		known := map[string]bool{}
		for _, a := range w.alerts {
			known[a.ID] = true
		}
		for _, a := range fresh {
			if !known[a.ID] {
				known[a.ID] = true
				w.alerts = append(w.alerts, a)
			}
		}
	}
	// Keep a day of alerts, at most fileAlertsMax, newest last.
	cut := now.Add(-fileAlertsKeep).UTC().Format(time.RFC3339)
	keep := w.alerts[:0]
	for _, a := range w.alerts {
		if a.Found >= cut {
			keep = append(keep, a)
		}
	}
	if len(keep) > fileAlertsMax {
		keep = keep[len(keep)-fileAlertsMax:]
	}
	w.alerts = keep
	if err := writeAtomic(w.Env.fileWatchSinceFile(), now.UTC().Format(time.RFC3339Nano), 0o600); err != nil {
		return err
	}
	return w.write()
}

func (w *FileWatcher) write() error {
	list := w.alerts
	if list == nil {
		list = []FileAlert{}
	}
	b, _ := json.Marshal(list)
	if err := writeAtomic(w.Env.fileAlertsSavedFile(), string(b), 0o600); err != nil {
		return err
	}
	if w.Out == "" {
		return nil
	}
	// Like the Git checks: root:agent 0640.
	return writeForAgent(w.Out, w.GID, b)
}

// ReadFileAlerts is the agent's side: alerts found in the last few minutes; nothing if the file is
// missing or damaged. ServerNest ignores ones it has seen.
func ReadFileAlerts(path string, now time.Time, within time.Duration) []FileAlert {
	st, err := os.Stat(path)
	if err != nil || st.Size() > 1<<20 {
		return nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- fixed path from the agent's own flags
	if err != nil {
		return nil
	}
	var all []FileAlert
	if json.Unmarshal(b, &all) != nil {
		return nil
	}
	cut := now.Add(-within).UTC().Format(time.RFC3339)
	var out []FileAlert
	for _, a := range all {
		if a.Found >= cut {
			out = append(out, a)
		}
	}
	return out
}

// --- settings ---------------------------------------------------------------

func (e *AppEnv) fileAlertStatus(_ context.Context) map[string]any {
	s := e.fileAlertSaved()
	apps := []string{}
	for _, a := range e.allApps() {
		apps = append(apps, a.Name)
	}
	return map[string]any{"enabled": s.Enabled, "off": s.Off, "apps": apps}
}

// fileAlertSet turns website file alerts on or off, for the server or some apps.
func (e *AppEnv) fileAlertSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p fileAlertSettings
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, a := range e.allApps() {
		names[a.Name] = true
	}
	off := []string{}
	for _, n := range p.Off {
		if !appNameRe.MatchString(n) {
			return nil, errors.New("invalid options for this action")
		}
		if names[n] && !slices.Contains(off, n) {
			off = append(off, n)
		}
	}
	prev := e.fileAlertSaved()
	b, _ := json.Marshal(fileAlertSettings{Enabled: p.Enabled, Off: off})
	if err := writeAtomic(e.fileAlertStateFile(), string(b), 0o600); err != nil {
		return nil, err
	}
	// The check of changed files with ClamAV follows these settings too.
	_ = e.webScanSync(ctx)
	res := e.fileAlertStatus(ctx)
	res["changed"] = prev.Enabled != p.Enabled || !slices.Equal(prev.Off, off)
	res["previous"] = prev
	return res, nil
}

// FileAlertActions returns the handlers for website file alerts.
func FileAlertActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"filealerts.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.fileAlertStatus(ctx), nil
		},
		"filealerts.set": e.fileAlertSet,
	}
}

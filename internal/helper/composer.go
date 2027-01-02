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
	"sort"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Composer for PHP apps. Only fixed commands (install, update, audit) with
// fixed flags; nothing typed by the customer reaches a command line.
//
// Each run is a short-lived systemd unit as the app's own user, in the same
// sandbox as cron jobs (it can only write the app's folder). The unit stays
// listed after it ends, so the dashboard can show the result and the log of
// that run. Composer comes from the OS packages, so it gets security updates
// with the rest of the system.

const (
	composerBin     = "/usr/bin/composer"
	composerTimeout = "1200" // seconds; a run is stopped after 20 minutes
	auditTimeout    = "120"
	maxAuditBytes   = 1 << 20
	maxAdvisories   = 100
)

var invocationRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func composerUnit(app string) string      { return "servernest-app-" + app + "-composer" }
func composerAuditUnit(app string) string { return "servernest-app-" + app + "-composer-audit" }

// ComposerActions returns the Composer handlers.
func ComposerActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.composer.run":    e.composerRun,
		"app.composer.status": e.composerStatus,
		"app.composer.audit":  e.composerAudit,
	}
}

// composerApp loads a PHP app by name.
func (e *AppEnv) composerApp(name string) (appRecord, error) {
	if !appNameRe.MatchString(name) {
		return appRecord{}, errors.New("unknown app")
	}
	rec, err := e.readApp(name)
	if err != nil {
		return appRecord{}, err
	}
	if rec.Runtime != "php" || !phpVerRe.MatchString(rec.PHPVersion) {
		return appRecord{}, errors.New("this app does not use PHP")
	}
	return rec, nil
}

// regularFile is true for a plain file (not a link) inside the app folder.
func (e *AppEnv) regularFile(app, name string) bool {
	fi, err := os.Lstat(e.path(filepath.Join(appsDir, app, name)))
	return err == nil && fi.Mode().IsRegular()
}

// composerProps are the systemd-run options shared by all runs.
func composerProps(app string) []string {
	home := filepath.Join(appsDir, app)
	var args []string
	for _, l := range strings.Split(strings.TrimSpace(sandbox(app)), "\n") {
		args = append(args, "-p", l)
	}
	return append(args, "-p", "SyslogIdentifier=app-"+app+"-composer",
		"-E", "HOME="+home, "-E", "COMPOSER_HOME="+home+"/.composer", "-E", "COMPOSER_NO_INTERACTION=1")
}

func (e *AppEnv) ensureComposer(ctx context.Context, rec appRecord) error {
	if _, err := os.Stat(e.path(phpBinPath(rec.PHPVersion))); err != nil {
		return fmt.Errorf("PHP %s command line is not installed on this server", rec.PHPVersion)
	}
	if _, err := os.Stat(e.path(composerBin)); err == nil {
		return nil
	}
	return aptInstall(ctx, e.Run, "composer")
}

func (e *AppEnv) unitProps(ctx context.Context, unit string, props ...string) map[string]string {
	m := map[string]string{}
	out, err := e.Run(ctx, "systemctl", "show", unit+".service", "-p", strings.Join(props, ","))
	if err != nil {
		return m
	}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = v
		}
	}
	return m
}

func composerRunning(p map[string]string) bool {
	return p["ActiveState"] == "activating" || p["ActiveState"] == "deactivating" ||
		(p["ActiveState"] == "active" && p["SubState"] == "running")
}

func (e *AppEnv) composerRun(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	action := p.Action
	rec, err := e.composerApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Git != nil {
		return nil, errors.New("this app deploys from Git. Put composer install in its build commands instead")
	}
	var args []string
	switch action {
	case "install":
		args = []string{"install", "--no-dev", "--optimize-autoloader"}
	case "update":
		args = []string{"update", "--no-dev", "--optimize-autoloader"}
	default:
		return nil, errors.New("action must be install or update")
	}
	if !e.regularFile(rec.Name, "composer.json") {
		return nil, errors.New("this app has no composer.json in its folder")
	}
	unit := composerUnit(rec.Name)
	if composerRunning(e.unitProps(ctx, unit, "ActiveState", "SubState")) {
		return nil, errors.New("Composer is already running for this app")
	}
	if err := e.ensureComposer(ctx, rec); err != nil {
		return nil, err
	}
	// An update gets a restore point first; the dashboard asks for the check (app.update.check) when it has finished.
	var point *pointInfo
	if action == "update" {
		su, err := e.beginSafeUpdate(ctx, rec, "composer", "update")
		if err != nil {
			return nil, err
		}
		point = &su.point
	}
	// Clear the previous run (kept for its result) before starting a new one.
	_, _ = e.Run(ctx, "systemctl", "stop", unit+".service")
	_, _ = e.Run(ctx, "systemctl", "reset-failed", unit+".service")

	cmd := append([]string{"--unit=" + unit, "--description=ServerNest composer " + action + " for app " + rec.Name,
		"--quiet", "-p", "RemainAfterExit=yes"}, composerProps(rec.Name)...)
	cmd = append(cmd, "/usr/bin/timeout", "--kill-after=30", composerTimeout,
		phpBinPath(rec.PHPVersion), composerBin)
	cmd = append(cmd, args...)
	cmd = append(cmd, "--no-interaction", "--no-progress", "--no-ansi")
	if out, err := e.Run(ctx, "systemd-run", cmd...); err != nil {
		return nil, fmt.Errorf("could not start Composer: %s", lastLine(out, err))
	}
	out := map[string]any{"name": rec.Name, "action": action, "php_version": rec.PHPVersion, "started": true}
	if point != nil {
		out["restore_point"] = point
	}
	return out, nil
}

// composerStatus reports the last run: state, exit code, times and its log.
func (e *AppEnv) composerStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.composerApp(p.Name)
	if err != nil {
		return nil, err
	}
	u := e.unitProps(ctx, composerUnit(rec.Name), "LoadState", "ActiveState", "SubState", "Result", "ExecMainStatus",
		"ExecMainStartTimestamp", "ExecMainExitTimestamp", "InvocationID", "Description")
	out := map[string]any{"name": rec.Name, "state": "none", "has_composer_json": e.regularFile(rec.Name, "composer.json"),
		"has_lock": e.regularFile(rec.Name, "composer.lock"), "log": []string{}}
	if u["LoadState"] != "loaded" {
		return out, nil
	}
	state := "failed"
	switch {
	case composerRunning(u):
		state = "running"
	case u["ExecMainStatus"] == "124" || u["ExecMainStatus"] == "137":
		state = "timed_out"
	case u["Result"] == "success" && u["ExecMainStatus"] == "0":
		state = "succeeded"
	}
	action := ""
	if strings.Contains(u["Description"], "composer update") {
		action = "update"
	} else if strings.Contains(u["Description"], "composer install") {
		action = "install"
	}
	log := []string{}
	if id := u["InvocationID"]; invocationRe.MatchString(id) {
		if l, err := e.Run(ctx, "journalctl", "_SYSTEMD_INVOCATION_ID="+id, "-n", "200", "--no-pager", "-o", "cat", "-q"); err == nil {
			for _, line := range strings.Split(strings.TrimRight(l, "\n"), "\n") {
				if line != "" {
					log = append(log, clip(line, 300))
				}
			}
		}
	}
	out["state"], out["action"], out["exit_code"] = state, action, clip(u["ExecMainStatus"], 8)
	out["started_at"], out["finished_at"], out["log"] = clip(u["ExecMainStartTimestamp"], 100), clip(u["ExecMainExitTimestamp"], 100), log
	return out, nil
}

type advisory struct {
	Package  string `json:"package"`
	Title    string `json:"title"`
	CVE      string `json:"cve"`
	Link     string `json:"link"`
	Affected string `json:"affected_versions"`
	Severity string `json:"severity"`
}

// parseAudit reads `composer audit --format=json`. Text is clipped; links must be https.
func parseAudit(b []byte) ([]advisory, map[string]string, error) {
	var raw struct {
		Advisories json.RawMessage `json:"advisories"`
		Abandoned  json.RawMessage `json:"abandoned"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, nil, errors.New("Composer audit gave no readable result")
	}
	type item struct {
		PackageName      string `json:"packageName"`
		Title            string `json:"title"`
		CVE              string `json:"cve"`
		Link             string `json:"link"`
		AffectedVersions string `json:"affectedVersions"`
		Severity         string `json:"severity"`
	}
	byPkg := map[string][]item{}
	if len(raw.Advisories) > 0 && raw.Advisories[0] == '{' {
		if err := json.Unmarshal(raw.Advisories, &byPkg); err != nil {
			return nil, nil, errors.New("Composer audit gave no readable result")
		}
	}
	pkgs := make([]string, 0, len(byPkg))
	for k := range byPkg {
		pkgs = append(pkgs, k)
	}
	sort.Strings(pkgs)
	advs := []advisory{}
	for _, k := range pkgs {
		for _, it := range byPkg[k] {
			if len(advs) >= maxAdvisories {
				break
			}
			link := it.Link
			if !strings.HasPrefix(link, "https://") {
				link = ""
			}
			pkg := it.PackageName
			if pkg == "" {
				pkg = k
			}
			advs = append(advs, advisory{Package: clip(pkg, 100), Title: clip(it.Title, 300), CVE: clip(it.CVE, 30),
				Link: clip(link, 300), Affected: clip(it.AffectedVersions, 200), Severity: clip(it.Severity, 20)})
		}
	}
	abandoned := map[string]string{}
	if len(raw.Abandoned) > 0 && raw.Abandoned[0] == '{' {
		var ab map[string]*string
		if json.Unmarshal(raw.Abandoned, &ab) == nil {
			for k, v := range ab {
				if len(abandoned) >= maxAdvisories {
					break
				}
				r := ""
				if v != nil {
					r = clip(*v, 100)
				}
				abandoned[clip(k, 100)] = r
			}
		}
	}
	return advs, abandoned, nil
}

// composerAudit checks composer.lock against the public list of known vulnerable packages.
func (e *AppEnv) composerAudit(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.composerApp(p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Git != nil {
		return nil, errors.New("this app deploys from Git, so its packages live inside each release")
	}
	if !e.regularFile(rec.Name, "composer.lock") {
		return nil, errors.New("this app has no composer.lock yet. Run Composer install first")
	}
	if err := e.ensureComposer(ctx, rec); err != nil {
		return nil, err
	}
	// systemd (root) opens the result file, so the app user can't point it elsewhere.
	dir := filepath.Join(e.StateDir, "composer")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	resFile := filepath.Join(dir, rec.Name+"-audit.json")
	_ = os.Remove(resFile)
	defer os.Remove(resFile)
	unit := composerAuditUnit(rec.Name)
	_, _ = e.Run(ctx, "systemctl", "reset-failed", unit+".service")
	cmd := append([]string{"--unit=" + unit, "--description=ServerNest composer audit for app " + rec.Name,
		"--quiet", "--wait", "--collect", "-p", "StandardOutput=file:" + resFile, "-p", "StandardError=journal"}, composerProps(rec.Name)...)
	cmd = append(cmd, "/usr/bin/timeout", "--kill-after=10", auditTimeout, phpBinPath(rec.PHPVersion), composerBin,
		"audit", "--locked", "--format=json", "--no-interaction", "--no-ansi")
	out, runErr := e.Run(ctx, "systemd-run", cmd...) // exits non-zero when it finds problems
	f, err := os.Open(resFile)
	if err != nil {
		return nil, fmt.Errorf("Composer audit did not run: %s", lastLine(out, runErr))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAuditBytes+1))
	if err != nil || len(b) > maxAuditBytes {
		return nil, errors.New("the audit result could not be read or is too large")
	}
	advs, abandoned, err := parseAudit(b)
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, lastLine(out, runErr))
	}
	return map[string]any{"name": rec.Name, "advisories": advs, "abandoned": abandoned}, nil
}

// removeComposer stops and clears an app's Composer units (used when the app is deleted).
func (e *AppEnv) removeComposer(ctx context.Context, app string) {
	for _, u := range []string{composerUnit(app), composerAuditUnit(app)} {
		_, _ = e.Run(ctx, "systemctl", "stop", u+".service")
		_, _ = e.Run(ctx, "systemctl", "reset-failed", u+".service")
	}
}

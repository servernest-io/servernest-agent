// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Cron jobs and background workers per app, run by systemd as the app's user.
//
// The command never goes into a unit file: it is written to a root-owned
// script that the unit runs with /bin/sh, so unit-file quoting can't be
// abused. Every unit runs in a sandbox that can only write the app's folder.
// A cron job never runs twice at once (systemd skips a start while it runs).

const (
	unitDir      = "/etc/systemd/system"
	jobScriptDir = "/etc/servernest-apps"
	maxCronJobs  = 20
	maxWorkers   = 5
	maxProcesses = 4
	maxCommand   = 1000
)

var jobIDRe = regexp.MustCompile(`^[a-z0-9]{4,16}$`)

type cronJob struct {
	ID       string `json:"id"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
}

type worker struct {
	ID        string `json:"id"`
	Command   string `json:"command"`
	Processes int    `json:"processes"`
}

type appJobs struct {
	Cron    []cronJob `json:"cron"`
	Workers []worker  `json:"workers"`
}

func cronUnit(app, id string) string   { return "servernest-app-" + app + "-cron-" + id }
func workerUnit(app, id string) string { return "servernest-app-" + app + "-worker-" + id }
func jobScript(app, kind, id string) string {
	return filepath.Join(jobScriptDir, app, kind+"-"+id+".sh")
}

func validCommand(c string) error {
	if strings.TrimSpace(c) == "" {
		return errors.New("a command is empty")
	}
	if len(c) > maxCommand {
		return fmt.Errorf("commands can be at most %d characters", maxCommand)
	}
	if strings.ContainsAny(c, "\n\r\x00") {
		return errors.New("a command must be one line")
	}
	return nil
}

// ---- cron syntax -> systemd OnCalendar ----

var dayNames = []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// cronToCalendar converts a 5-field cron schedule (or @hourly and friends)
// into a systemd calendar expression. Only plain numbers, *, */N, lists and
// ranges are accepted.
func cronToCalendar(expr string) (string, error) {
	switch strings.TrimSpace(expr) {
	case "@hourly":
		return "hourly", nil
	case "@daily", "@midnight":
		return "daily", nil
	case "@weekly":
		return "weekly", nil
	case "@monthly":
		return "monthly", nil
	}
	f := strings.Fields(expr)
	if len(f) != 5 {
		return "", errors.New("a schedule has 5 parts: minute hour day month weekday (for example */5 * * * *)")
	}
	min, err := cronField(f[0], 0, 59, "minute")
	if err != nil {
		return "", err
	}
	hour, err := cronField(f[1], 0, 23, "hour")
	if err != nil {
		return "", err
	}
	dom, err := cronField(f[2], 1, 31, "day of the month")
	if err != nil {
		return "", err
	}
	mon, err := cronField(f[3], 1, 12, "month")
	if err != nil {
		return "", err
	}
	dow, err := cronWeekday(f[4])
	if err != nil {
		return "", err
	}
	if dom != "*" && dow != "" {
		return "", errors.New("use either days of the month or days of the week in a schedule, not both")
	}
	cal := "*-" + mon + "-" + dom + " " + hour + ":" + min + ":00"
	if dow != "" {
		cal = dow + " " + cal
	}
	return cal, nil
}

func cronNum(s string, lo, hi int, name string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi || len(s) > 2 {
		return 0, fmt.Errorf("the %s must be a number from %d to %d", name, lo, hi)
	}
	return n, nil
}

func cronField(s string, lo, hi int, name string) (string, error) {
	if s == "*" {
		return "*", nil
	}
	if step, ok := strings.CutPrefix(s, "*/"); ok {
		n, err := cronNum(step, 1, hi, name+" step")
		if err != nil {
			return "", err
		}
		return strconv.Itoa(lo) + "/" + strconv.Itoa(n), nil
	}
	var parts []string
	for _, item := range strings.Split(s, ",") {
		if a, b, ok := strings.Cut(item, "-"); ok {
			x, err := cronNum(a, lo, hi, name)
			if err != nil {
				return "", err
			}
			y, err := cronNum(b, lo, hi, name)
			if err != nil {
				return "", err
			}
			if x > y {
				return "", fmt.Errorf("the %s range %s goes backwards", name, item)
			}
			parts = append(parts, strconv.Itoa(x)+".."+strconv.Itoa(y))
			continue
		}
		x, err := cronNum(item, lo, hi, name)
		if err != nil {
			return "", err
		}
		parts = append(parts, strconv.Itoa(x))
	}
	if len(parts) == 0 || len(parts) > 31 {
		return "", fmt.Errorf("the %s is not valid", name)
	}
	return strings.Join(parts, ","), nil
}

// cronWeekday returns "" for every day, else a list of day names.
func cronWeekday(s string) (string, error) {
	if s == "*" {
		return "", nil
	}
	day := func(t string) (int, error) {
		for i, n := range dayNames {
			if strings.EqualFold(t, n) {
				return i, nil
			}
		}
		n, err := cronNum(t, 0, 7, "weekday")
		return n % 7, err
	}
	seen := map[int]bool{}
	for _, item := range strings.Split(s, ",") {
		if a, b, ok := strings.Cut(item, "-"); ok {
			x, err := day(a)
			if err != nil {
				return "", err
			}
			y, err := day(b)
			if err != nil {
				return "", err
			}
			if b == "7" {
				y = 7
			}
			if x > y {
				return "", fmt.Errorf("the weekday range %s goes backwards", item)
			}
			for d := x; d <= y; d++ {
				seen[d%7] = true
			}
			continue
		}
		d, err := day(item)
		if err != nil {
			return "", err
		}
		seen[d] = true
	}
	var out []string
	for i, n := range dayNames {
		if seen[i] {
			out = append(out, n)
		}
	}
	return strings.Join(out, ","), nil
}

// ---- unit files ----

func sandbox(app string) string {
	home := filepath.Join(appsDir, app)
	return "User=" + appUser(app) + "\nGroup=" + appUser(app) + "\nWorkingDirectory=" + home + "\n" +
		"NoNewPrivileges=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectSystem=strict\nProtectHome=yes\n" +
		"ReadWritePaths=" + home + "\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n" +
		"RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryMax=1G\nTasksMax=64\nNice=10\n"
}

func cronService(app string, j cronJob) string {
	return "# Managed by ServerNest. Changes here are overwritten.\n[Unit]\nDescription=ServerNest cron job " + j.ID + " for app " + app + "\n\n" +
		"[Service]\nType=oneshot\nExecStart=/bin/sh " + jobScript(app, "cron", j.ID) + "\nTimeoutStartSec=3600\n" +
		"SyslogIdentifier=app-" + app + "-cron\n" + sandbox(app)
}

func cronTimer(app string, j cronJob, cal string) string {
	return "# Managed by ServerNest. Changes here are overwritten.\n# Schedule: " + j.Schedule + "\n[Unit]\nDescription=ServerNest cron job " + j.ID + " for app " + app + "\n\n" +
		"[Timer]\nOnCalendar=" + cal + "\nAccuracySec=1s\nPersistent=false\n\n[Install]\nWantedBy=timers.target\n"
}

func workerService(app string, w worker) string {
	return "# Managed by ServerNest. Changes here are overwritten.\n[Unit]\nDescription=ServerNest worker " + w.ID + " (%i) for app " + app + "\nAfter=network.target\n\n" +
		"[Service]\nType=simple\nExecStart=/bin/sh " + jobScript(app, "worker", w.ID) + "\nRestart=always\nRestartSec=5\n" +
		"KillMode=mixed\nTimeoutStopSec=30\nSyslogIdentifier=app-" + app + "-worker\n" + sandbox(app) +
		"\n[Install]\nWantedBy=multi-user.target\n"
}

func jobScriptBody(app, command string) string {
	// The command line is the customer's own; it runs as the app user in the sandbox above.
	return "#!/bin/sh\n# Managed by ServerNest. Changes here are overwritten.\ncd " + filepath.Join(appsDir, app) + " || exit 1\n" + command + "\n"
}

// JobActions returns the cron job and worker handlers.
func JobActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.jobs.set":    e.appJobsSet,
		"app.jobs.status": e.appJobsStatus,
	}
}

// ---- handlers ----

func (e *AppEnv) appJobsSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name    string    `json:"name"`
		Cron    []cronJob `json:"cron"`
		Workers []worker  `json:"workers"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	if len(p.Cron) > maxCronJobs || len(p.Workers) > maxWorkers {
		return nil, fmt.Errorf("an app can have up to %d cron jobs and %d workers", maxCronJobs, maxWorkers)
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	_, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return nil, errors.New("the app's Linux user is missing")
	}

	// 1. Check everything before touching anything.
	ids := map[string]bool{}
	cals := map[string]string{}
	for _, j := range p.Cron {
		if !jobIDRe.MatchString(j.ID) || ids[j.ID] {
			return nil, errors.New("invalid job id")
		}
		ids[j.ID] = true
		if err := validCommand(j.Command); err != nil {
			return nil, err
		}
		cal, err := cronToCalendar(j.Schedule)
		if err != nil {
			return nil, fmt.Errorf("schedule %q: %v", j.Schedule, err)
		}
		if out, err := e.Run(ctx, "systemd-analyze", "calendar", cal); err != nil {
			return nil, fmt.Errorf("schedule %q is not valid: %s", j.Schedule, lastLine(out, err))
		}
		cals[j.ID] = cal
	}
	for _, w := range p.Workers {
		if !jobIDRe.MatchString(w.ID) || ids[w.ID] {
			return nil, errors.New("invalid worker id")
		}
		ids[w.ID] = true
		if err := validCommand(w.Command); err != nil {
			return nil, err
		}
		if w.Processes < 1 || w.Processes > maxProcesses {
			return nil, fmt.Errorf("a worker runs 1 to %d processes", maxProcesses)
		}
	}

	// 2. Remove jobs that are gone.
	old := appJobs{}
	if rec.Jobs != nil {
		old = *rec.Jobs
	}
	var errs []string
	for _, j := range old.Cron {
		if !ids[j.ID] {
			errs = append(errs, e.removeCron(ctx, rec.Name, j.ID)...)
		}
	}
	for _, w := range old.Workers {
		if !ids[w.ID] {
			errs = append(errs, e.removeWorker(ctx, rec.Name, w.ID)...)
		}
	}

	// 3. Write the new set.
	dir := e.path(filepath.Join(jobScriptDir, rec.Name))
	if err := os.MkdirAll(e.path(jobScriptDir), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if err := os.Chown(dir, 0, gid); err != nil && e.Root == "" {
		return nil, err
	}
	_ = os.Chmod(dir, 0o750)
	script := func(kind, id, cmd string) error {
		f := e.path(jobScript(rec.Name, kind, id))
		if err := writeAtomic(f, jobScriptBody(rec.Name, cmd), 0o640); err != nil {
			return err
		}
		if err := os.Chown(f, 0, gid); err != nil && e.Root == "" {
			return err
		}
		return nil
	}
	for _, j := range p.Cron {
		if err := script("cron", j.ID, j.Command); err != nil {
			return nil, err
		}
		if err := writeAtomic(e.path(filepath.Join(unitDir, cronUnit(rec.Name, j.ID)+".service")), cronService(rec.Name, j), 0o644); err != nil {
			return nil, err
		}
		if err := writeAtomic(e.path(filepath.Join(unitDir, cronUnit(rec.Name, j.ID)+".timer")), cronTimer(rec.Name, j, cals[j.ID]), 0o644); err != nil {
			return nil, err
		}
	}
	for _, w := range p.Workers {
		if err := script("worker", w.ID, w.Command); err != nil {
			return nil, err
		}
		if err := writeAtomic(e.path(filepath.Join(unitDir, workerUnit(rec.Name, w.ID)+"@.service")), workerService(rec.Name, w), 0o644); err != nil {
			return nil, err
		}
	}
	if out, err := e.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("systemd could not reload: %s", lastLine(out, err))
	}

	// 4. Start them.
	for _, j := range p.Cron {
		if out, err := e.Run(ctx, "systemctl", "enable", "--now", cronUnit(rec.Name, j.ID)+".timer"); err != nil {
			errs = append(errs, "cron "+j.ID+": "+lastLine(out, err))
		}
		_, _ = e.Run(ctx, "systemctl", "restart", cronUnit(rec.Name, j.ID)+".timer") // pick up a new schedule
	}
	for _, w := range p.Workers {
		for i := 1; i <= maxProcesses; i++ {
			u := workerUnit(rec.Name, w.ID) + "@" + strconv.Itoa(i) + ".service"
			if i <= w.Processes {
				if out, err := e.Run(ctx, "systemctl", "enable", u); err != nil {
					errs = append(errs, "worker "+w.ID+": "+lastLine(out, err))
				}
				// Restart so a changed command takes effect (workers should stop cleanly on SIGTERM).
				if out, err := e.Run(ctx, "systemctl", "restart", u); err != nil {
					errs = append(errs, "worker "+w.ID+": "+lastLine(out, err))
				}
			} else {
				_, _ = e.Run(ctx, "systemctl", "disable", "--now", u)
			}
		}
	}

	next := rec
	next.Jobs = &appJobs{Cron: p.Cron, Workers: p.Workers}
	if len(p.Cron) == 0 && len(p.Workers) == 0 {
		next.Jobs = nil
		_ = os.Remove(dir)
	}
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return nil, errors.New("saved, but some jobs did not start: " + strings.Join(errs, "; "))
	}
	return map[string]any{"name": rec.Name, "cron": len(p.Cron), "workers": len(p.Workers)}, nil
}

func (e *AppEnv) removeCron(ctx context.Context, app, id string) []string {
	var errs []string
	u := cronUnit(app, id)
	_, _ = e.Run(ctx, "systemctl", "disable", "--now", u+".timer")
	_, _ = e.Run(ctx, "systemctl", "stop", u+".service")
	for _, f := range []string{filepath.Join(unitDir, u+".timer"), filepath.Join(unitDir, u+".service"), jobScript(app, "cron", id)} {
		if err := os.Remove(e.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

func (e *AppEnv) removeWorker(ctx context.Context, app, id string) []string {
	var errs []string
	u := workerUnit(app, id)
	for i := 1; i <= maxProcesses; i++ {
		_, _ = e.Run(ctx, "systemctl", "disable", "--now", u+"@"+strconv.Itoa(i)+".service")
	}
	for _, f := range []string{filepath.Join(unitDir, u+"@.service"), jobScript(app, "worker", id)} {
		if err := os.Remove(e.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

// removeJobs stops and deletes every job of an app (used when the app is removed).
func (e *AppEnv) removeJobs(ctx context.Context, rec appRecord) []string {
	if rec.Jobs == nil {
		return nil
	}
	var errs []string
	for _, j := range rec.Jobs.Cron {
		errs = append(errs, e.removeCron(ctx, rec.Name, j.ID)...)
	}
	for _, w := range rec.Jobs.Workers {
		errs = append(errs, e.removeWorker(ctx, rec.Name, w.ID)...)
	}
	_ = os.Remove(e.path(filepath.Join(jobScriptDir, rec.Name)))
	_, _ = e.Run(ctx, "systemctl", "daemon-reload")
	return errs
}

// appJobsStatus reports last runs, worker state and recent log lines.
func (e *AppEnv) appJobsStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	jobs := appJobs{}
	if rec.Jobs != nil {
		jobs = *rec.Jobs
	}
	show := func(unit string, props ...string) map[string]string {
		out, err := e.Run(ctx, "systemctl", "show", unit, "-p", strings.Join(props, ","))
		m := map[string]string{}
		if err != nil {
			return m
		}
		for _, l := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
				m[k] = clip(v, 100)
			}
		}
		return m
	}
	logs := func(unit string) []string {
		out, err := e.Run(ctx, "journalctl", "-u", unit, "-n", "20", "--no-pager", "-o", "short-iso", "-q")
		if err != nil {
			return []string{}
		}
		lines := []string{}
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if l != "" {
				lines = append(lines, clip(l, 300))
			}
		}
		return lines
	}
	cron := []map[string]any{}
	for _, j := range jobs.Cron {
		u := cronUnit(rec.Name, j.ID)
		s := show(u+".service", "ActiveState", "Result", "ExecMainStatus", "ExecMainStartTimestamp", "ExecMainExitTimestamp")
		t := show(u+".timer", "ActiveState", "NextElapseUSecRealtime", "LastTriggerUSec")
		cron = append(cron, map[string]any{"id": j.ID, "running": s["ActiveState"] == "activating" || s["ActiveState"] == "active",
			"enabled": t["ActiveState"] == "active", "result": s["Result"], "exit_code": s["ExecMainStatus"],
			"last_start": s["ExecMainStartTimestamp"], "last_exit": s["ExecMainExitTimestamp"], "next_run": t["NextElapseUSecRealtime"],
			"log": logs(u + ".service")})
	}
	workers := []map[string]any{}
	for _, w := range jobs.Workers {
		var procs []map[string]any
		for i := 1; i <= w.Processes; i++ {
			s := show(workerUnit(rec.Name, w.ID)+"@"+strconv.Itoa(i)+".service", "ActiveState", "SubState", "NRestarts", "ActiveEnterTimestamp")
			procs = append(procs, map[string]any{"n": i, "state": s["ActiveState"], "sub": s["SubState"], "restarts": s["NRestarts"], "since": s["ActiveEnterTimestamp"]})
		}
		workers = append(workers, map[string]any{"id": w.ID, "processes": procs, "log": logs(workerUnit(rec.Name, w.ID) + "@*.service")})
	}
	return map[string]any{"name": rec.Name, "cron": cron, "workers": workers}, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

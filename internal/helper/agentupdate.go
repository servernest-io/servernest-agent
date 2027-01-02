// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

// Agent updates from ServerNest's signed package repository (servernest.io#147 step 2,
// docs/agent-updates.md section 4).
//
//   - agent.update {"version": "0.39.0", "channel": "stable"}: checks the server can update now,
//     writes update.json, and starts a separate job (systemd-run, outside the helper's own cgroup,
//     because the job restarts the helper). Answers "started" at once.
//   - The job (servernest-agent update-run) refreshes only our repository, installs exactly that
//     version of only our package, then waits for the new agent to be healthy. If it isn't within
//     the time limit, it installs the version that ran before and restarts again.
//   - agent.update.status: what update.json says (the API asks after the agent reconnects).
//
// The payload never carries a URL, a package name or a command. Only newer versions are accepted;
// the one downgrade is the job's own rollback to the version recorded before the update.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
	"servernest.io/agent/internal/version"
)

// UpdateRunArg is the agent subcommand the update job runs.
const UpdateRunArg = "update-run"

const (
	updateFile       = "update.json"
	updateUnitPrefix = "servernest-agent-update-"
	updateMinFreeMB  = 100
	// How long the new agent has to come back healthy before the job rolls back.
	updateHealthWait = 3 * time.Minute
	// Upper limit for each package tool run, and for the whole job.
	updateToolLimit = 10 * time.Minute
	updateJobLimit  = 30 * time.Minute
	agentPackage    = "servernest-agent"
)

var (
	semverRe  = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)
	updOpIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Update states in update.json. "running" until the job ends with one of the others.
const (
	updRunning    = "running"
	updUpdated    = "updated"
	updRolledBack = "rolled_back"
	updFailed     = "failed"
)

type updateState struct {
	Operation string `json:"operation"`
	From      string `json:"from"`
	To        string `json:"to"`
	Channel   string `json:"channel"`
	Tool      string `json:"tool"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Started   string `json:"started"`
	Deadline  string `json:"deadline"`
	Finished  string `json:"finished,omitempty"`
}

// AgentUpdateActions returns the agent update handlers.
func AgentUpdateActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"agent.update":        e.agentUpdate,
		"agent.update.status": e.agentUpdateStatus,
	}
}

// compareVersions compares two x.y.z versions: -1, 0 or 1. Both must be valid.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func (e *AppEnv) updateFile() string { return filepath.Join(e.StateDir, updateFile) }

func (e *AppEnv) readUpdate() (*updateState, error) {
	b, err := os.ReadFile(e.updateFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s updateState
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("update.json is damaged: %w", err)
	}
	return &s, nil
}

func (e *AppEnv) writeUpdate(s *updateState) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := e.updateFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, e.updateFile())
}

// installedFromRepo says whether the agent package is installed (not the old direct download).
func (e *AppEnv) installedFromRepo(ctx context.Context, tool string) bool {
	if tool == "apt" {
		out, err := e.Run(ctx, "dpkg-query", "-W", "-f", "${Status}", agentPackage)
		return err == nil && strings.Contains(out, "install ok installed")
	}
	_, err := e.Run(ctx, "rpm", "-q", agentPackage)
	return err == nil
}

// repoConfigured says whether our repository file is in place for this package tool.
func (e *AppEnv) repoConfigured(tool string) bool {
	f := map[string]string{"apt": "/etc/apt/sources.list.d/servernest.sources", "dnf": "/etc/yum.repos.d/servernest.repo",
		"zypper": "/etc/zypp/repos.d/servernest.repo"}[tool]
	if f == "" {
		return false
	}
	_, err := os.Stat(e.path(f))
	return err == nil
}

// freeMB is the free space in MB for the file system holding dir.
func freeMB(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize) / (1 << 20), nil // #nosec G115 -- block size is positive
}

func (e *AppEnv) agentUpdate(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Version string `json:"version"`
		Channel string `json:"channel"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !semverRe.MatchString(p.Version) {
		return nil, errors.New("the version must look like 1.2.3")
	}
	if p.Channel != "stable" && p.Channel != "testing" {
		return nil, errors.New("the channel must be stable or testing")
	}
	if !updOpIDRe.MatchString(op.ID) {
		return nil, errors.New("the operation id is not valid")
	}
	cur := e.currentVersion()
	if !semverRe.MatchString(cur) {
		return nil, fmt.Errorf("this agent's version (%s) is not a release, so it can't be updated this way", cur)
	}
	if compareVersions(p.Version, cur) <= 0 {
		return nil, fmt.Errorf("version %s is not newer than the running version %s", p.Version, cur)
	}
	tool := e.patchTool()
	if tool == "" {
		return nil, errors.New("no supported package tool (apt, dnf or zypper) on this server")
	}
	if !e.installedFromRepo(ctx, tool) || !e.repoConfigured(tool) {
		return nil, errors.New("this agent was not installed from the ServerNest package repository. Run the installer again (install.sh --reinstall) to switch to it, then updates can be automatic")
	}
	if prev, err := e.readUpdate(); err != nil {
		return nil, err
	} else if prev != nil && prev.State == updRunning {
		if d, err := time.Parse(time.RFC3339, prev.Deadline); err == nil && e.now().Before(d) {
			return map[string]any{"status": "busy", "message": "an agent update is already running, try again later"}, nil
		}
	}
	if why := e.pkgBusy(ctx); why != "" {
		return map[string]any{"status": "busy", "message": why + ", try again later"}, nil
	}
	for _, d := range []string{"/var", "/usr"} {
		if mb, err := freeMB(e.path(d)); err == nil && mb < updateMinFreeMB {
			return map[string]any{"status": "busy", "message": fmt.Sprintf("only %d MB free in %s (at least %d MB needed), try again later", mb, d, updateMinFreeMB)}, nil
		}
	}

	now := e.now().UTC()
	st := &updateState{Operation: op.ID, From: cur, To: p.Version, Channel: p.Channel, Tool: tool, State: updRunning,
		Started: now.Format(time.RFC3339), Deadline: now.Add(updateJobLimit).Format(time.RFC3339)}
	if err := e.writeUpdate(st); err != nil {
		return nil, fmt.Errorf("could not record the update: %w", err)
	}
	unit := updateUnitPrefix + strings.ToLower(op.ID)
	_, _ = e.Run(ctx, "systemctl", "reset-failed", unit+".service")
	// Its own transient unit: outside the helper's cgroup, so restarting the helper doesn't stop it.
	if out, err := e.Run(ctx, "systemd-run", "--unit="+unit, "--collect", "--quiet",
		"--description=ServerNest: update the agent to "+p.Version,
		"--property=RuntimeMaxSec="+strconv.Itoa(int(updateJobLimit/time.Second)), "--property=KillMode=mixed", "--property=TimeoutStopSec=120",
		"-E", "DEBIAN_FRONTEND=noninteractive", "-E", "NEEDRESTART_SUSPEND=1", "-E", "LC_ALL=C",
		"--", e.self(), UpdateRunArg, "-state-dir", e.StateDir); err != nil {
		st.State, st.Reason, st.Finished = updFailed, "the update job could not start: "+lastLine(out, err), e.now().UTC().Format(time.RFC3339)
		_ = e.writeUpdate(st)
		return nil, fmt.Errorf("could not start the update: %s", lastLine(out, err))
	}
	return map[string]any{"status": "started", "from": cur, "to": p.Version}, nil
}

func (e *AppEnv) agentUpdateStatus(_ context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	s, err := e.readUpdate()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return map[string]any{"state": "none", "version": e.currentVersion()}, nil
	}
	return map[string]any{"state": s.State, "operation": s.Operation, "from": s.From, "to": s.To, "reason": s.Reason,
		"started": s.Started, "finished": s.Finished, "version": e.currentVersion()}, nil
}

// currentVersion is this binary's version (tests can set AgentVersion).
func (e *AppEnv) currentVersion() string {
	if e.AgentVersion != "" {
		return e.AgentVersion
	}
	return version.Version
}

func (e *AppEnv) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// --- the update job ---

// refreshCommand fetches only our repository's index; a bad signature must fail.
func refreshCommand(tool string) []string {
	switch tool {
	case "apt":
		return []string{"apt-get", "update", "-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/servernest.sources",
			"-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0"}
	case "dnf":
		return []string{"dnf", "-y", "--disablerepo=*", "--enablerepo=servernest", "--setopt=servernest.skip_if_unavailable=0", "makecache"}
	default:
		return []string{"zypper", "-n", "refresh", "servernest"}
	}
}

// installCommand installs exactly this version of only our package. downgrade is for the rollback.
func installCommand(tool, v string, downgrade bool) []string {
	switch tool {
	case "apt":
		c := []string{"apt-get", "install", "-y", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold"}
		if downgrade {
			c = append(c, "--allow-downgrades")
		} else {
			c = append(c, "--only-upgrade")
		}
		return append(c, agentPackage+"="+v)
	case "dnf":
		return []string{"dnf", "-y", "--disablerepo=*", "--enablerepo=servernest", "--setopt=servernest.skip_if_unavailable=0",
			"install", agentPackage + "-" + v}
	default:
		c := []string{"zypper", "-n", "--no-refresh", "install", "--repo", "servernest"}
		if downgrade {
			c = append(c, "--oldpackage")
		}
		return append(c, agentPackage+"="+v)
	}
}

// aptWarned: apt-get update exits 0 when a download or signature check fails; it only prints W:/E: lines.
func aptWarned(out string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "W:") || strings.HasPrefix(l, "E:") || strings.HasPrefix(l, "Err:") {
			return true
		}
	}
	return false
}

// jobRun runs one package tool command in the update job, with a time limit. The job is already its
// own systemd unit outside the helper, so the tool runs directly (no nested systemd-run).
func (e *AppEnv) jobRun(ctx context.Context, cmd ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, updateToolLimit)
	defer cancel()
	run := e.RunLarge
	if run == nil {
		run = e.Run
	}
	// NEEDRESTART_SUSPEND: Ubuntu's needrestart must not restart services on its own here.
	return run(ctx, "env", append([]string{"NEEDRESTART_SUSPEND=1", "DEBIAN_FRONTEND=noninteractive"}, cmd...)...)
}

// UpdateRun is the update job (servernest-agent update-run), run as root by systemd-run.
// It always ends with update.json in a final state.
func (e *AppEnv) UpdateRun(ctx context.Context, socket string) error {
	st, err := e.readUpdate()
	if err != nil {
		return err
	}
	if st == nil || st.State != updRunning {
		return errors.New("no agent update is waiting")
	}
	if !semverRe.MatchString(st.From) || !semverRe.MatchString(st.To) || compareVersions(st.To, st.From) <= 0 {
		return e.finishAgentUpdate(st, updFailed, "update.json has versions that are not allowed")
	}
	fail := func(what, out string, err error) error {
		return e.finishAgentUpdate(st, updFailed, what+": "+lastLine(out, err))
	}
	out, err := e.jobRun(ctx, refreshCommand(st.Tool)...)
	if err != nil || (st.Tool == "apt" && aptWarned(out)) {
		if err == nil {
			err = errors.New("signature or download problem")
		}
		return fail("the ServerNest repository could not be loaded, or its signature is not valid. Nothing was changed", out, err)
	}
	if out, err := e.jobRun(ctx, installCommand(st.Tool, st.To, false)...); err != nil {
		// Nothing installed, or the package tool undid it: make sure the old agent runs.
		e.restartAgent(ctx)
		return fail("could not install "+agentPackage+" "+st.To, out, err)
	}
	since := e.now()
	e.restartAgent(ctx)
	if why := e.waitHealthy(ctx, st.To, since, socket); why == "" {
		return e.finishAgentUpdate(st, updUpdated, "")
	} else {
		reason := "the new agent did not come back healthy (" + why + ")"
		if out, err := e.jobRun(ctx, installCommand(st.Tool, st.From, true)...); err != nil {
			return e.finishAgentUpdate(st, updFailed, reason+", and going back to "+st.From+" failed: "+lastLine(out, err))
		}
		since = e.now()
		e.restartAgent(ctx)
		if why2 := e.waitHealthy(ctx, st.From, since, socket); why2 != "" {
			return e.finishAgentUpdate(st, updFailed, reason+"; went back to "+st.From+" but it is not healthy either ("+why2+")")
		}
		return e.finishAgentUpdate(st, updRolledBack, reason+"; went back to "+st.From)
	}
}

func (e *AppEnv) finishAgentUpdate(st *updateState, state, reason string) error {
	st.State, st.Reason, st.Finished = state, reason, e.now().UTC().Format(time.RFC3339)
	if err := e.writeUpdate(st); err != nil {
		return err
	}
	if state == updFailed {
		return errors.New(reason)
	}
	return nil
}

// restartAgent restarts both units (the package's own scripts only try-restart them).
func (e *AppEnv) restartAgent(ctx context.Context) {
	_, _ = e.Run(ctx, "systemctl", "restart", "servernest-helper.service")
	_, _ = e.Run(ctx, "systemctl", "restart", "servernest-agent.service")
}

// waitHealthy waits until both units are active, the installed binary is version v, the helper
// answers and the agent has connected to the gateway since `since`. "" when healthy, else why not.
func (e *AppEnv) waitHealthy(ctx context.Context, v string, since time.Time, socket string) string {
	limit := e.UpdateWait
	if limit == 0 {
		limit = updateHealthWait
	}
	deadline := e.now().Add(limit)
	why := "no answer yet"
	for {
		why = e.healthy(ctx, v, since, socket)
		if why == "" || !e.now().Before(deadline) {
			return why
		}
		select {
		case <-ctx.Done():
			return "stopped: " + ctx.Err().Error()
		case <-time.After(e.pollEvery()):
		}
	}
}

func (e *AppEnv) pollEvery() time.Duration {
	if e.UpdateWait > 0 && e.UpdateWait < 10*time.Second {
		return time.Millisecond
	}
	return 3 * time.Second
}

func (e *AppEnv) healthy(ctx context.Context, v string, since time.Time, socket string) string {
	for _, u := range []string{"servernest-helper", "servernest-agent"} {
		if out, _ := e.Run(ctx, "systemctl", "is-active", u); strings.TrimSpace(out) != "active" {
			return u + " is not running"
		}
	}
	out, err := e.Run(ctx, "/usr/bin/servernest-agent", "version")
	if err != nil || !strings.Contains(out, " "+v+" ") {
		return "the installed agent is not version " + v
	}
	if e.PingHelper != nil {
		if err := e.PingHelper(ctx, socket); err != nil {
			return "the helper does not answer"
		}
	}
	out, _ = e.Run(ctx, "journalctl", "-u", "servernest-agent", "--since", since.Local().Format("2006-01-02 15:04:05"), "--no-pager", "-o", "cat")
	if !strings.Contains(out, `"connected to gateway"`) {
		return "the agent has not connected to ServerNest"
	}
	return ""
}

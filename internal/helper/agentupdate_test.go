// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"servernest.io/agent/internal/ops"
)

// fakeUpd pretends to be one server with the agent package, systemd and a package tool.
type fakeUpd struct {
	t         *testing.T
	tool      string
	installed string // agent package version on disk
	repoBad   bool   // our repository's index is not valid
	aptWarn   bool   // apt-get update exits 0 but prints a W: line
	badAfter  string // this version never comes back healthy
	noPackage bool   // agent from the old direct download
	calls     []string
	started   []string // the update job's command line (systemd-run without --wait)
	lastStart time.Time
}

func (f *fakeUpd) run(_ context.Context, name string, args ...string) (string, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	switch name {
	case "systemd-run":
		cmd := after(args, "--")
		if !strings.Contains(c, "--wait") {
			f.started = cmd
			return "", nil
		}
		return f.tool1(cmd)
	case "env":
		return f.tool1(args[2:])
	case "dpkg-query", "rpm":
		if f.noPackage {
			return "", errors.New("not installed")
		}
		return "install ok installed", nil
	case "systemctl":
		if len(args) > 0 && args[0] == "is-active" {
			if len(args) == 2 && strings.HasPrefix(args[1], "servernest-") {
				return "active\n", nil
			}
			return "inactive\n", nil
		}
		if len(args) > 0 && args[0] == "restart" {
			f.lastStart = time.Now()
		}
		return "", nil
	case "/usr/bin/servernest-agent":
		return "servernest-agent " + f.installed + " (commit x, protocol 1, linux/amd64, go)\n", nil
	case "journalctl":
		if f.installed == f.badAfter {
			return `{"msg":"gateway refused"}`, nil
		}
		return `{"msg":"connected to gateway"}`, nil
	}
	return "", nil
}

// tool1 is one package tool run inside systemd-run --wait.
func (f *fakeUpd) tool1(cmd []string) (string, error) {
	c := strings.Join(cmd, " ")
	switch {
	case strings.Contains(c, " update ") || strings.HasSuffix(c, "makecache") || strings.Contains(c, " refresh "):
		if f.repoBad {
			return "E: The repository is not signed.", errors.New("exit 100")
		}
		if f.aptWarn {
			return "W: GPG error: NO_PUBKEY", nil
		}
		return "", nil
	case strings.Contains(c, " install "):
		last := cmd[len(cmd)-1]
		v := last[strings.LastIndexAny(last, "=-")+1:]
		f.installed = v
		return "", nil
	}
	return "", nil
}

func newUpdEnv(t *testing.T, tool string) (*fakeUpd, *AppEnv) {
	t.Helper()
	root := t.TempDir()
	f := &fakeUpd{t: t, tool: tool, installed: "0.38.0"}
	bin := map[string]string{"apt": "/usr/bin/apt-get", "dnf": "/usr/bin/dnf", "zypper": "/usr/bin/zypper"}[tool]
	repo := map[string]string{"apt": "/etc/apt/sources.list.d/servernest.sources", "dnf": "/etc/yum.repos.d/servernest.repo",
		"zypper": "/etc/zypp/repos.d/servernest.repo"}[tool]
	for _, p := range []string{bin, repo} {
		mustWrite(t, filepath.Join(root, p), "x")
	}
	for _, d := range []string{"/var", "/usr", fwRunDir} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(root, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	env := &AppEnv{Run: f.run, Root: root, StateDir: state, AgentVersion: "0.38.0", UpdateWait: time.Millisecond, Self: "/usr/bin/servernest-agent"}
	return f, env
}

func updOp(t *testing.T, typ, payload string) *ops.Operation {
	t.Helper()
	return &ops.Operation{ID: "op_01abc", Type: typ, Payload: json.RawMessage(payload)}
}

func startUpdate(t *testing.T, env *AppEnv, payload string) (map[string]any, error) {
	t.Helper()
	res, err := env.agentUpdate(context.Background(), updOp(t, "agent.update", payload))
	if err != nil {
		return nil, err
	}
	m, _ := res.(map[string]any)
	return m, nil
}

func TestAgentUpdateStartsJobOutsideHelper(t *testing.T) {
	for _, tool := range []string{"apt", "dnf", "zypper"} {
		f, env := newUpdEnv(t, tool)
		m, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`)
		if err != nil || m["status"] != "started" {
			t.Fatalf("%s: %v %v", tool, m, err)
		}
		if strings.Join(f.started, " ") != "/usr/bin/servernest-agent update-run -state-dir "+env.StateDir {
			t.Errorf("%s: job command %q", tool, f.started)
		}
		st, _ := env.readUpdate()
		if st == nil || st.State != updRunning || st.From != "0.38.0" || st.To != "0.39.0" || st.Tool != tool {
			t.Errorf("%s: update.json %+v", tool, st)
		}
		fi, _ := os.Stat(env.updateFile())
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("update.json mode %v", fi.Mode())
		}
	}
}

func TestAgentUpdateRefuses(t *testing.T) {
	for _, tc := range []struct{ payload, want string }{
		{`{"version":"0.38.0","channel":"stable"}`, "not newer"},
		{`{"version":"0.37.9","channel":"stable"}`, "not newer"},
		{`{"version":"1.0","channel":"stable"}`, "1.2.3"},
		{`{"version":"0.39.0; rm -rf /","channel":"stable"}`, "1.2.3"},
		{`{"version":"0.39.0","channel":"nightly"}`, "channel"},
		{`{"version":"0.39.0","channel":"stable","url":"https://evil"}`, "invalid options"},
		{`{"version":"0.39.0"}`, "channel"},
	} {
		f, env := newUpdEnv(t, "apt")
		_, err := startUpdate(t, env, tc.payload)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.payload, err, tc.want)
		}
		if f.started != nil {
			t.Errorf("%s: a job started", tc.payload)
		}
	}
}

func TestAgentUpdateNeedsPackageInstall(t *testing.T) {
	f, env := newUpdEnv(t, "apt")
	f.noPackage = true
	if _, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`); err == nil || !strings.Contains(err.Error(), "--reinstall") {
		t.Fatalf("err %v", err)
	}
	_, env = newUpdEnv(t, "dnf")
	_ = os.Remove(filepath.Join(env.Root, "/etc/yum.repos.d/servernest.repo"))
	if _, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`); err == nil {
		t.Fatal("started without our repository file")
	}
}

func TestAgentUpdateDevBuildRefused(t *testing.T) {
	_, env := newUpdEnv(t, "apt")
	env.AgentVersion = "0.0.0-dev"
	if _, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`); err == nil {
		t.Fatal("a dev build started an update")
	}
}

func TestAgentUpdateBusyWhileOneRuns(t *testing.T) {
	f, env := newUpdEnv(t, "apt")
	if _, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`); err != nil {
		t.Fatal(err)
	}
	f.started = nil
	m, err := startUpdate(t, env, `{"version":"0.40.0","channel":"stable"}`)
	if err != nil || m["status"] != "busy" || f.started != nil {
		t.Fatalf("%v %v, started %v", m, err, f.started)
	}
	// A stale "running" (past its deadline) doesn't block forever.
	env.Now = func() time.Time { return time.Now().Add(2 * updateJobLimit) }
	if m, err := startUpdate(t, env, `{"version":"0.40.0","channel":"stable"}`); err != nil || m["status"] != "started" {
		t.Fatalf("after the deadline: %v %v", m, err)
	}
}

func TestAgentUpdateBusyWhenPackageToolLocked(t *testing.T) {
	f, env := newUpdEnv(t, "apt")
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 1 && args[0] == "is-active" && !strings.HasPrefix(args[1], "servernest-") {
			return "active\n", nil // unattended-upgrades runs
		}
		return f.run(ctx, name, args...)
	}
	m, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`)
	if err != nil || m["status"] != "busy" || f.started != nil {
		t.Fatalf("%v %v", m, err)
	}
}

func runJob(t *testing.T, f *fakeUpd, env *AppEnv) (*updateState, error) {
	t.Helper()
	if _, err := startUpdate(t, env, `{"version":"0.39.0","channel":"stable"}`); err != nil {
		t.Fatal(err)
	}
	err := env.UpdateRun(context.Background(), "")
	st, rerr := env.readUpdate()
	if rerr != nil {
		t.Fatal(rerr)
	}
	return st, err
}

func TestUpdateRunUpdates(t *testing.T) {
	for _, tool := range []string{"apt", "dnf", "zypper"} {
		f, env := newUpdEnv(t, tool)
		st, err := runJob(t, f, env)
		if err != nil || st.State != updUpdated || f.installed != "0.39.0" {
			t.Fatalf("%s: %v %+v installed %s\n%s", tool, err, st, f.installed, strings.Join(f.calls, "\n"))
		}
		// Only our repository and only our package, exactly that version.
		var install string
		for _, c := range f.calls {
			if strings.Contains(c, " install ") {
				install = c
			}
		}
		want := map[string]string{"apt": "--only-upgrade servernest-agent=0.39.0", "dnf": "--enablerepo=servernest --setopt=servernest.skip_if_unavailable=0 install servernest-agent-0.39.0",
			"zypper": "--repo servernest servernest-agent=0.39.0"}[tool]
		if !strings.HasSuffix(install, want) || strings.Contains(install, "allow-downgrades") || strings.Contains(install, "oldpackage") {
			t.Errorf("%s: install %q", tool, install)
		}
	}
}

func TestUpdateRunRollsBack(t *testing.T) {
	for _, tool := range []string{"apt", "dnf", "zypper"} {
		f, env := newUpdEnv(t, tool)
		f.badAfter = "0.39.0"
		st, err := runJob(t, f, env)
		if err != nil || st.State != updRolledBack || f.installed != "0.38.0" || !strings.Contains(st.Reason, "not connected") {
			t.Fatalf("%s: %v %+v installed %s", tool, err, st, f.installed)
		}
		var down string
		for _, c := range f.calls {
			if strings.Contains(c, "0.38.0") && strings.Contains(c, " install ") {
				down = c
			}
		}
		want := map[string]string{"apt": "--allow-downgrades servernest-agent=0.38.0", "dnf": "install servernest-agent-0.38.0", "zypper": "--oldpackage servernest-agent=0.38.0"}[tool]
		if !strings.HasSuffix(down, want) {
			t.Errorf("%s: rollback %q", tool, down)
		}
	}
}

func TestUpdateRunBadRepositoryChangesNothing(t *testing.T) {
	for _, warn := range []bool{false, true} {
		f, env := newUpdEnv(t, "apt")
		f.repoBad, f.aptWarn = !warn, warn
		st, err := runJob(t, f, env)
		if err == nil || st.State != updFailed || f.installed != "0.38.0" || !strings.Contains(st.Reason, "signature") {
			t.Fatalf("warn=%v: %v %+v", warn, err, st)
		}
		for _, c := range f.calls {
			if strings.Contains(c, " install ") {
				t.Errorf("installed after a bad index: %s", c)
			}
		}
	}
}

func TestUpdateRunBothVersionsUnhealthy(t *testing.T) {
	f, env := newUpdEnv(t, "apt")
	f.badAfter = "0.39.0"
	env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "journalctl" {
			return "", nil // never connects
		}
		return f.run(ctx, name, args...)
	}
	st, err := runJob(t, f, env)
	if err == nil || st.State != updFailed || !strings.Contains(st.Reason, "not healthy either") {
		t.Fatalf("%v %+v", err, st)
	}
}

func TestUpdateRunNeedsWaitingUpdate(t *testing.T) {
	_, env := newUpdEnv(t, "apt")
	if err := env.UpdateRun(context.Background(), ""); err == nil {
		t.Fatal("ran without update.json")
	}
	// A tampered update.json can't ask for a downgrade.
	_ = env.writeUpdate(&updateState{Operation: "op_1", From: "0.38.0", To: "0.30.0", Tool: "apt", State: updRunning})
	if err := env.UpdateRun(context.Background(), ""); err == nil {
		t.Fatal("downgrade accepted")
	}
}

func TestAgentUpdateStatus(t *testing.T) {
	f, env := newUpdEnv(t, "apt")
	res, err := env.agentUpdateStatus(context.Background(), updOp(t, "agent.update.status", `{}`))
	if err != nil || res.(map[string]any)["state"] != "none" {
		t.Fatalf("%v %v", res, err)
	}
	if _, err := runJob(t, f, env); err != nil {
		t.Fatal(err)
	}
	res, _ = env.agentUpdateStatus(context.Background(), updOp(t, "agent.update.status", `{}`))
	if m := res.(map[string]any); m["state"] != updUpdated || m["to"] != "0.39.0" || m["operation"] != "op_01abc" {
		t.Fatalf("%v", m)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{{"0.39.0", "0.38.9", 1}, {"0.38.10", "0.38.9", 1}, {"1.0.0", "0.99.99", 1}, {"0.38.0", "0.38.0", 0}, {"0.9.0", "0.10.0", -1}} {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("%s vs %s: %d", tc.a, tc.b, got)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"sort"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// "Check for new commits": a second way to deploy on push that needs no open ports.
//
// The helper (root, because only root can read the deploy key) asks the provider for the
// branch's newest commit with `git ls-remote`, using the same pinned host keys, fixed
// environment and argument list as the connection test. It never deploys by itself: it writes
// what it saw to a small file that only the agent's group can read, the agent sends that to
// ServerNest with its normal metrics, and ServerNest starts the usual signed deploy when the
// branch has a commit that was not deployed yet. So a push deploy and a poll deploy go through
// the same code, the same checks and the same one-at-a-time lock.
//
// Nothing here is reachable through the socket: the agent can't make root run anything new.

// GitPollFile is where the helper writes what it saw (inside the socket folder; root:agent 0640).
const GitPollFile = "/run/servernest-helper/git-poll.json"

const (
	gitPollTick     = 20 * time.Second
	gitPollMaxApps  = 50               // keeps the metrics message small
	gitPollBusyWait = time.Minute      // a change is running: look again soon
	gitPollMaxDelay = 6 * time.Hour    // longest wait after repeated errors
	gitPollFirstMin = 30 * time.Second // the first check after start-up or turning it on
	gitPollMaxError = 160              // characters of an error message
	gitPollTimeout  = 45 * time.Second // one ls-remote
	gitPollMinGap   = 5 * time.Minute  // never more often than this per app
	gitPollDefault  = 15 * time.Minute // a damaged setting falls back to this
	gitPollKeep     = 24 * time.Hour   // results this old are not sent again
	gitPollJitterOf = 5                // up to 1/5 of the interval is added at random
	gitPollStartGap = 10 * time.Second // let the socket folder be created first
)

// validPollMinutes are the choices offered in the dashboard. 0 turns checking off.
var validPollMinutes = map[int]bool{0: true, 5: true, 15: true, 60: true}

// gitSetPoll turns checking on (5, 15 or 60 minutes) or off (0) for a connected app.
func (e *AppEnv) gitSetPoll(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name    string `json:"name"`
		Minutes int    `json:"minutes"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !validPollMinutes[p.Minutes] {
		return nil, errors.New("check every 5, 15 or 60 minutes")
	}
	rec, err := e.gitApp(p.Name, true)
	if err != nil {
		return nil, err
	}
	if p.Minutes > 0 && rec.Git.Poll == 0 {
		n := 0
		for _, a := range e.allApps() {
			if a.Git != nil && a.Git.Poll > 0 {
				n++
			}
		}
		if n >= gitPollMaxApps {
			return nil, errors.New("at most 50 apps on one server can check for new commits")
		}
	}
	rec.Git.Poll = p.Minutes
	if err := e.saveApp(rec); err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "minutes": p.Minutes}, nil
}

// gitRemoteHead is the newest commit of the saved branch, or an error an owner can act on.
func (e *AppEnv) gitRemoteHead(ctx context.Context, rec appRecord) (string, error) {
	// Checked again here: the record is root-only, but nothing that reaches git is trusted blindly.
	if rec.Git == nil {
		return "", errors.New("this app is not connected to a repository")
	}
	if err := validGitRepo(rec.Git.Repo, rec.Git.Host); err != nil {
		return "", err
	}
	if err := validGitBranch(rec.Git.Branch); err != nil {
		return "", err
	}
	if err := e.gitEnsureHosts(); err != nil {
		return "", err
	}
	tctx, cancel := context.WithTimeout(ctx, gitPollTimeout)
	defer cancel()
	out, err := e.gitRunGit(tctx, rec, "ls-remote", "--heads", "--", rec.Git.Repo, "refs/heads/"+rec.Git.Branch)
	if err != nil {
		if tctx.Err() != nil {
			return "", errors.New("the provider did not answer in time")
		}
		return "", errors.New(gitFriendlyError(gitErrorLine(out, err)))
	}
	commit, ref, _ := strings.Cut(strings.TrimSpace(out), "\t")
	if !gitCommitRe.MatchString(commit) || strings.TrimSpace(ref) != "refs/heads/"+rec.Git.Branch {
		return "", errors.New("the branch " + rec.Git.Branch + " was not found in the repository")
	}
	return commit, nil
}

// GitPollResult is the latest check of one app. Sent to ServerNest as is.
type GitPollResult struct {
	Name      string    `json:"name"`
	CheckedAt time.Time `json:"checked_at"`
	OK        bool      `json:"ok"`
	Commit    string    `json:"commit,omitempty"`
	Changed   bool      `json:"changed"` // a newer commit than the one seen before
	Error     string    `json:"error,omitempty"`
	Failures  int       `json:"failures,omitempty"`
}

type gitPollApp struct {
	minutes  int
	next     time.Time
	seen     string // the commit seen last, or the newest deployed one
	failures int
	last     *GitPollResult
}

// GitPoller checks each app that asked for it, one at a time, spread out over time.
type GitPoller struct {
	Env  *AppEnv
	Out  string
	GID  int
	Log  *slog.Logger
	Now  func() time.Time
	Busy func() bool // the helper is running a change (for example a deploy)
	// Head and Rand are overridable in tests.
	Head func(ctx context.Context, rec appRecord) (string, error)
	Rand func(n int64) int64 // a number in [0, n)
	apps map[string]*gitPollApp
}

// Run checks until ctx ends.
func (p *GitPoller) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(gitPollStartGap):
	}
	t := time.NewTicker(gitPollTick)
	defer t.Stop()
	for {
		if changed := p.Tick(ctx); changed {
			if err := p.write(); err != nil && p.Log != nil {
				p.Log.Warn("git poll", "error", err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *GitPoller) rand(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if p.Rand != nil {
		return p.Rand(n)
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return n / 2
	}
	return v.Int64()
}

// pollInterval is how long to wait after a check: the chosen interval plus up to a fifth more at
// random, so apps don't all ask at once. After errors it doubles each time, up to six hours.
func (p *GitPoller) pollInterval(minutes, failures int) time.Duration {
	d := time.Duration(minutes) * time.Minute
	if !validPollMinutes[minutes] || d < gitPollMinGap {
		d = gitPollDefault
	}
	for i := 0; i < failures && d < gitPollMaxDelay; i++ {
		d *= 2
	}
	d = min(d, gitPollMaxDelay)
	return d + time.Duration(p.rand(int64(d/gitPollJitterOf)+1))
}

// newestDeployed is the commit of the newest release on the server: what "already deployed" means.
// A rollback keeps it, so a rolled-back app is not deployed again until there is a newer commit.
func newestDeployed(g *appGit) string {
	ids := make([]string, 0, len(g.Commits))
	for id := range g.Commits {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i := len(ids) - 1; i >= 0; i-- {
		if c := g.Commits[ids[i]]; gitCommitRe.MatchString(c) {
			return c
		}
	}
	return ""
}

// Tick runs the checks that are due. It reports whether there is something new to write.
func (p *GitPoller) Tick(ctx context.Context) bool {
	if p.apps == nil {
		p.apps = map[string]*gitPollApp{}
	}
	now := p.Now()
	changed := false
	want := map[string]appRecord{}
	for _, rec := range p.Env.allApps() {
		if rec.Git != nil && rec.Git.Poll > 0 && rec.WordPress == nil && rec.Framework == nil && len(want) < gitPollMaxApps {
			want[rec.Name] = rec
		}
	}
	for name := range p.apps {
		if _, ok := want[name]; !ok {
			delete(p.apps, name) // turned off, disconnected or deleted
			changed = true
		}
	}
	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rec := want[name]
		a := p.apps[name]
		if a == nil || a.minutes != rec.Git.Poll {
			// New or changed: the first check comes soon, at a random moment so apps spread out.
			first := gitPollFirstMin + time.Duration(p.rand(int64(gitPollFirstMin)))
			if a == nil {
				a = &gitPollApp{seen: newestDeployed(rec.Git)}
				p.apps[name] = a
			}
			a.minutes, a.next = rec.Git.Poll, now.Add(first)
		}
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return changed
		}
		a := p.apps[name]
		if now.Before(a.next) {
			continue
		}
		if p.Busy != nil && p.Busy() {
			// Never next to a running change. The deploy it may start waits for the same lock anyway.
			a.next = now.Add(gitPollBusyWait)
			continue
		}
		p.check(ctx, want[name], a)
		changed = true
		now = p.Now()
	}
	return changed
}

func (p *GitPoller) check(ctx context.Context, rec appRecord, a *gitPollApp) {
	head := p.Head
	if head == nil {
		head = p.Env.gitRemoteHead
	}
	commit, err := head(ctx, rec)
	now := p.Now()
	r := &GitPollResult{Name: rec.Name, CheckedAt: now.UTC().Truncate(time.Second)}
	if err != nil {
		a.failures++
		r.Error, r.Failures = clip(gitScrub(err.Error()), gitPollMaxError), a.failures
		if p.Log != nil {
			p.Log.Warn("git poll: check failed", "app", rec.Name, "failures", a.failures, "error", r.Error)
		}
	} else {
		a.failures = 0
		r.OK, r.Commit = true, commit
		r.Changed = a.seen != "" && commit != a.seen
		a.seen = commit
	}
	a.last = r
	a.next = now.Add(p.pollInterval(a.minutes, a.failures))
}

// Results are the latest checks, newest first.
func (p *GitPoller) Results() []GitPollResult {
	out := []GitPollResult{}
	for _, a := range p.apps {
		if a.last != nil && p.Now().Sub(a.last.CheckedAt) < gitPollKeep {
			out = append(out, *a.last)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CheckedAt.After(out[j].CheckedAt) })
	return out
}

func (p *GitPoller) write() error {
	b, err := json.Marshal(map[string]any{"at": p.Now().UTC().Format(time.RFC3339), "apps": p.Results()})
	if err != nil {
		return err
	}
	tmp := p.Out + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(tmp, 0, p.GID); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, p.Out)
}

// ReadGitPolls is the agent's side: the helper's latest checks, nothing if the file is missing or damaged.
func ReadGitPolls(path string) []GitPollResult {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var v struct {
		Apps []GitPollResult `json:"apps"`
	}
	if json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&v) != nil {
		return nil
	}
	if len(v.Apps) > gitPollMaxApps {
		v.Apps = v.Apps[:gitPollMaxApps]
	}
	return v.Apps
}

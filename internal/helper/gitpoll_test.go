// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type pollRig struct {
	p     *GitPoller
	env   *AppEnv
	now   time.Time
	head  string
	err   error
	calls int
	busy  bool
}

func newPollRig(t *testing.T, minutes int, deployed string) *pollRig {
	t.Helper()
	r := &pollRig{env: &AppEnv{StateDir: t.TempDir()}, now: time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC), head: commitA}
	g := &appGit{Repo: "git@github.com:you/shop.git", Branch: "main", Poll: minutes}
	if deployed != "" {
		g.Current, g.Commits = "20261110110000-0000abcd", map[string]string{"20261110110000-0000abcd": deployed}
	}
	if err := r.env.saveApp(appRecord{Name: "shop", SystemUser: appUser("shop"), Git: g}); err != nil {
		t.Fatal(err)
	}
	r.p = &GitPoller{Env: r.env, Out: filepath.Join(t.TempDir(), "git-poll.json"),
		Now:  func() time.Time { return r.now },
		Busy: func() bool { return r.busy },
		Rand: func(n int64) int64 { return n - 1 }, // the longest wait, so bounds are easy to check
		Head: func(context.Context, appRecord) (string, error) { r.calls++; return r.head, r.err }}
	return r
}

// advance moves the clock past the next check and runs one tick.
func (r *pollRig) advance(t *testing.T) *GitPollResult {
	t.Helper()
	a := r.p.apps["shop"]
	if a != nil {
		r.now = a.next
	}
	r.p.Tick(context.Background())
	if a = r.p.apps["shop"]; a == nil {
		return nil
	}
	return a.last
}

func TestPollChangedHeadIsReported(t *testing.T) {
	r := newPollRig(t, 5, commitA)
	r.p.Tick(context.Background()) // schedules the first check
	if r.calls != 0 {
		t.Fatal("the first check must wait a little, not run at start-up")
	}
	res := r.advance(t)
	if res == nil || !res.OK || res.Changed || res.Commit != commitA {
		t.Fatalf("same commit as deployed: %+v", res)
	}
	res = r.advance(t)
	if res.Changed {
		t.Fatalf("same head again must not ask for a deploy: %+v", res)
	}
	r.head = commitB
	res = r.advance(t)
	if !res.Changed || res.Commit != commitB {
		t.Fatalf("a new commit must ask for a deploy: %+v", res)
	}
	res = r.advance(t)
	if res.Changed {
		t.Fatalf("the same new commit must ask only once: %+v", res)
	}
	if err := r.p.write(); err != nil {
		t.Fatal(err)
	}
	got := ReadGitPolls(r.p.Out)
	if len(got) != 1 || got[0].Name != "shop" || got[0].Commit != commitB {
		t.Fatalf("results file: %+v", got)
	}
}

func TestPollNewHeadAgainstDeployedRelease(t *testing.T) {
	r := newPollRig(t, 15, commitA)
	r.head = commitB
	r.p.Tick(context.Background())
	if res := r.advance(t); !res.Changed {
		t.Fatalf("a commit newer than the deployed one is new: %+v", res)
	}
	// Without any deploy yet, the first check only learns where the branch is.
	r2 := newPollRig(t, 15, "")
	r2.p.Tick(context.Background())
	if res := r2.advance(t); res.Changed {
		t.Fatalf("first check without a deploy must not ask for one: %+v", res)
	}
}

func TestPollErrorsBackOff(t *testing.T) {
	r := newPollRig(t, 5, commitA)
	r.err = errors.New("could not read the repository: token ghp_abcdefghijklmnop1234")
	r.p.Tick(context.Background())
	var gaps []time.Duration
	for i := 0; i < 8; i++ {
		before := r.p.apps["shop"].next
		res := r.advance(t)
		if res.OK || res.Failures != i+1 {
			t.Fatalf("check %d: %+v", i, res)
		}
		if strings.Contains(res.Error, "ghp_") {
			t.Fatalf("secret in the error: %q", res.Error)
		}
		gaps = append(gaps, r.p.apps["shop"].next.Sub(before))
	}
	for i := 1; i < len(gaps); i++ {
		if gaps[i] < gaps[i-1] {
			t.Fatalf("waits must grow after errors: %v", gaps)
		}
	}
	if gaps[0] < 10*time.Minute || gaps[len(gaps)-1] > gitPollMaxDelay+gitPollMaxDelay/gitPollJitterOf {
		t.Fatalf("waits out of bounds: %v", gaps)
	}
	r.err = nil
	r.advance(t)
	if a := r.p.apps["shop"]; a.failures != 0 || a.next.Sub(r.now) > 6*time.Minute {
		t.Fatalf("a good check must reset the wait: %+v", a)
	}
}

func TestPollJitterBounds(t *testing.T) {
	for _, minutes := range []int{5, 15, 60, 1, 7} {
		d := time.Duration(minutes) * time.Minute
		if !validPollMinutes[minutes] {
			d = gitPollDefault
		}
		for _, pick := range []func(int64) int64{func(int64) int64 { return 0 }, func(n int64) int64 { return n - 1 }} {
			p := &GitPoller{Rand: pick}
			got := p.pollInterval(minutes, 0)
			if got < d || got > d+d/gitPollJitterOf || got < gitPollMinGap {
				t.Fatalf("%d minutes: wait %v out of [%v, %v]", minutes, got, d, d+d/gitPollJitterOf)
			}
		}
	}
	// The real random source stays in bounds too.
	p := &GitPoller{}
	for i := 0; i < 200; i++ {
		if got := p.pollInterval(5, 0); got < 5*time.Minute || got > 6*time.Minute {
			t.Fatalf("wait %v", got)
		}
	}
}

func TestPollNeverRunsNextToAChange(t *testing.T) {
	r := newPollRig(t, 5, commitA)
	r.p.Tick(context.Background())
	r.busy = true
	r.head = commitB
	for i := 0; i < 5; i++ {
		if res := r.advance(t); res != nil {
			t.Fatalf("checked while a change was running: %+v", res)
		}
	}
	if r.calls != 0 {
		t.Fatalf("ls-remote ran %d times during a change", r.calls)
	}
	if next := r.p.apps["shop"].next.Sub(r.now); next != gitPollBusyWait {
		t.Fatalf("a busy helper must look again in a minute, got %v", next)
	}
	r.busy = false
	if res := r.advance(t); res == nil || !res.Changed {
		t.Fatalf("after the change the new commit is found: %+v", res)
	}
}

func TestPollFollowsSettings(t *testing.T) {
	r := newPollRig(t, 5, commitA)
	r.p.Tick(context.Background())
	r.advance(t)
	rec, _ := r.env.readApp("shop")
	rec.Git.Poll = 0
	_ = r.env.saveApp(rec)
	if !r.p.Tick(context.Background()) || len(r.p.Results()) != 0 {
		t.Fatal("turning checking off must drop the app")
	}
	calls := r.calls
	r.now = r.now.Add(time.Hour)
	r.p.Tick(context.Background())
	if r.calls != calls {
		t.Fatal("checked an app that turned checking off")
	}
}

func TestSetPollOp(t *testing.T) {
	g := gitSysFor(t)
	g.makeRemote(t, map[string]string{"public/index.php": "<?php echo 1;"})
	if _, err := g.op(t, "app.git.poll", `{"name":"shop","minutes":5}`); err == nil {
		t.Fatal("an app that is not connected can't check for commits")
	}
	g.connect(t)
	for _, bad := range []string{`{"name":"shop","minutes":1}`, `{"name":"shop","minutes":-5}`, `{"name":"shop","minutes":5,"cmd":"x"}`, `{"name":"../x","minutes":5}`} {
		if _, err := g.op(t, "app.git.poll", bad); err == nil {
			t.Fatalf("%s should be refused", bad)
		}
	}
	if _, err := g.op(t, "app.git.poll", `{"name":"shop","minutes":15}`); err != nil {
		t.Fatal(err)
	}
	rec, _ := g.env.readApp("shop")
	if rec.Git.Poll != 15 {
		t.Fatalf("poll = %d", rec.Git.Poll)
	}
	// The real ls-remote, with the same fixed arguments as the connection test.
	head, err := g.env.gitRemoteHead(context.Background(), rec)
	if err != nil || head != g.git(t, g.repo, "rev-parse", "HEAD") {
		t.Fatalf("head %q, %v", head, err)
	}
	rec.Git.Branch = "missing"
	if _, err := g.env.gitRemoteHead(context.Background(), rec); err == nil {
		t.Fatal("a missing branch must be an error")
	}
	rec.Git.Branch = "--upload-pack=touch /tmp/x"
	if _, err := g.env.gitRemoteHead(context.Background(), rec); err == nil {
		t.Fatal("a hostile branch must never reach git")
	}
	if _, err := g.op(t, "app.git.poll", `{"name":"shop","minutes":0}`); err != nil {
		t.Fatal(err)
	}
}

func TestGitErrorLine(t *testing.T) {
	out := "kex_exchange_identification: Connection closed by remote host\nConnection closed by 140.82.121.4 port 22\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists."
	if got := gitFriendlyError(gitErrorLine(out, errors.New("exit status 128"))); !strings.Contains(got, "could not reach the provider") {
		t.Fatalf("got %q", got)
	}
	out = "ERROR: Repository not found.\nfatal: Could not read from remote repository.\n\nand the repository exists."
	if got := gitFriendlyError(gitErrorLine(out, nil)); !strings.Contains(got, "repository was not found") {
		t.Fatalf("got %q", got)
	}
	if got := gitErrorLine("just one line", nil); got != "just one line" {
		t.Fatalf("got %q", got)
	}
}

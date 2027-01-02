// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"servernest.io/agent/internal/ops"
)

// Deploy from a Git repository, by read-only SSH deploy key.
//
// Layout inside the app's folder (every entry owned by the app's user):
//
//	public -> current/web              the document root; never changes once made
//	current -> releases/<id>           the only link that moves on a deploy
//	releases/<id>/code                 one export of the repository
//	releases/<id>/web -> code/<dir>    the folder the web server serves
//	shared/                            kept across releases (.env, storage)
//
// The safety rules:
//   - The private key is root-only in the helper's state folder. The app's user
//     (PHP, build commands, SFTP) can never read it, so a hacked site can't use it.
//   - Root only talks to Git: it fetches into a root-owned bare repository
//     (no working tree, no hooks, nothing from the repository is ever followed)
//     and streams `git archive` out.
//   - Everything that touches the app's folder runs as the app's user, because
//     that folder and all files in it are controlled by the app and the repository.
//   - Build commands are the only shell text from outside. They run as the app's
//     user in the same sandbox as its cron jobs.
//
// A deploy holds the helper's one-at-a-time lock, so it can't race an app delete,
// restore or move. Everything before the final rename leaves the running site alone.

const (
	gitHostsFile    = "known_hosts"
	gitKeepReleases = 5
	gitBuildSeconds = 900
	gitAfterSeconds = 180 // commands after going live; the whole deploy must fit the operation's 25 minutes
	gitFetchTimeout = 5 * time.Minute
	gitTestTimeout  = 45 * time.Second
	gitMaxArchive   = 2 << 30 // the unpacked repository
	gitMaxFetchFile = 4 << 30 // one pack file while fetching
	gitMaxCommands  = 16 << 10
	gitMaxCmdLines  = 200
	gitMaxShared    = 20
	gitMaxLogLines  = 400
	gitMaxLogBytes  = 20 << 10
	gitMinFree      = 512 << 20
	gitFetchRef     = "refs/servernest/deploy"
)

//go:embed keys/git_known_hosts
var gitKnownHosts string

var (
	gitRepoRe     = regexp.MustCompile(`^git@(github\.com|bitbucket\.org):([A-Za-z0-9_][A-Za-z0-9._-]{0,99})/([A-Za-z0-9_][A-Za-z0-9._-]{0,99})$`)
	gitHealthRe   = regexp.MustCompile(`^/[A-Za-z0-9._~/!$&'()*+,;=:@%-]{0,199}(\?[A-Za-z0-9._~/!$&'()*+,;=:@%?-]{0,200})?$`)
	gitBranchRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/+#=@-]{0,199}$`)
	gitPathCompRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,120}$`)
	gitReleaseRe  = regexp.MustCompile(`^[0-9]{14}-[0-9a-f]{8}$`)
	gitCommitRe   = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// appGit is what the server remembers about an app's repository. The private key is a separate root-only file.
type appGit struct {
	Repo    string            `json:"repo"`
	Branch  string            `json:"branch"`
	Current string            `json:"current,omitempty"`
	Commits map[string]string `json:"commits,omitempty"` // release id -> commit
	// Poll is how often (minutes) the helper checks the branch for new commits; 0 is off. See gitpoll.go.
	Poll int `json:"poll,omitempty"`
	// Host is set for a self-managed GitLab server. Its SSH keys are stored next to the deploy key. See gitlab.go.
	Host string `json:"host,omitempty"`
}

// GitActions returns the deploy handlers.
func GitActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.git.connect":    e.gitConnect,
		"app.git.disconnect": e.gitDisconnect,
		"app.git.test":       e.gitTest,
		"app.git.deploy":     e.gitDeploy,
		"app.git.rollback":   e.gitRollback,
		"app.git.status":     e.gitStatus,
		"app.git.poll":       e.gitSetPoll,
	}
}

func (e *AppEnv) gitDir(app string) string { return filepath.Join(e.StateDir, "git", app) }
func (e *AppEnv) gitKeyPath(app string) string {
	return filepath.Join(e.gitDir(app), "id_ed25519")
}
func (e *AppEnv) gitRepoPath(app string) string { return filepath.Join(e.gitDir(app), "repo.git") }
func (e *AppEnv) gitHostsPath() string          { return filepath.Join(e.StateDir, "git", gitHostsFile) }
func gitDeployUnit(app string) string           { return "servernest-app-" + app + "-deploy" }

// validGitRepo allows only the SSH address form: GitHub, Bitbucket, gitlab.com (with
// subgroups), or a self-managed GitLab server when host is set.
func validGitRepo(repo, host string) error {
	bad := errors.New("use the repository's SSH address, like git@github.com:you/shop.git, git@bitbucket.org:you/shop.git or git@gitlab.com:you/shop.git")
	if len(repo) > 240 || strings.Contains(repo, "..") {
		return bad
	}
	if host != "" {
		if err := validGitHost(host); err != nil {
			return err
		}
		if !gitSelfManagedRepo(repo, host) {
			return fmt.Errorf("use the repository's SSH address on %s, like git@%s:team/shop.git", host, host)
		}
		return nil
	}
	if rest, ok := strings.CutPrefix(repo, "git@gitlab.com:"); ok && gitLabPathRe.MatchString(rest) {
		return nil
	}
	if !gitRepoRe.MatchString(repo) {
		return bad
	}
	return nil
}

// validGitCommands checks the owner's build or after-deploy commands.
func validGitCommands(s, what string) error {
	if len(s) > gitMaxCommands || strings.ContainsRune(s, 0) {
		return fmt.Errorf("the %s are too long or contain invalid characters", what)
	}
	if strings.Count(s, "\n") >= gitMaxCmdLines {
		return fmt.Errorf("the %s have more than %d lines", what, gitMaxCmdLines)
	}
	return nil
}

// validHealthPath is the page asked for before a new release stays live, like /up.
func validHealthPath(p string) error {
	if p == "" {
		return nil
	}
	if !gitHealthRe.MatchString(p) || strings.HasPrefix(p, "//") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") {
		return errors.New("the health check must be a path on the site, like /up")
	}
	return nil
}

// validGitBranch follows `git check-ref-format`.
func validGitBranch(b string) error {
	bad := errors.New("that is not a valid branch name")
	if !gitBranchRe.MatchString(b) || strings.Contains(b, "..") || strings.Contains(b, "//") || strings.Contains(b, "@{") || b == "@" {
		return bad
	}
	if strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") {
		return bad
	}
	for _, part := range strings.Split(b, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasPrefix(part, "-") || strings.HasSuffix(part, ".lock") {
			return bad
		}
	}
	return nil
}

// cleanGitPath accepts a relative path made of plain names, with no links up or out.
func cleanGitPath(p string) error {
	bad := fmt.Errorf("%q is not a valid path inside the repository", clip(p, 40))
	if p == "" || len(p) > 200 || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "-") || strings.Contains(p, "\\") {
		return bad
	}
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." || strings.HasPrefix(c, "-") || !gitPathCompRe.MatchString(c) || c == ".git" {
			return bad
		}
	}
	return nil
}

type gitShared struct {
	Rel    string // relative path inside the repository
	Dir    bool
	Target string // link target from code/<rel> to the shared copy
}

// parseSharedPaths reads `.env`-style entries. A trailing slash means a folder.
func parseSharedPaths(in []string) ([]gitShared, error) {
	if len(in) > gitMaxShared {
		return nil, fmt.Errorf("at most %d shared paths are allowed", gitMaxShared)
	}
	out := make([]gitShared, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		rel := strings.TrimSuffix(raw, "/")
		if err := cleanGitPath(rel); err != nil {
			return nil, err
		}
		if seen[rel] {
			return nil, fmt.Errorf("%q is listed twice", clip(rel, 40))
		}
		seen[rel] = true
		s := gitShared{Rel: rel, Dir: strings.HasSuffix(raw, "/")}
		// From releases/<id>/code/<rel> up to the app's folder, then into shared/.
		s.Target = strings.Repeat("../", 3+strings.Count(rel, "/")) + "shared/" + rel
		out = append(out, s)
	}
	for _, a := range out {
		for _, b := range out {
			if a.Rel != b.Rel && strings.HasPrefix(a.Rel, b.Rel+"/") {
				return nil, fmt.Errorf("%q is inside %q; list only the outer one", clip(a.Rel, 40), clip(b.Rel, 40))
			}
		}
	}
	return out, nil
}

// cleanWebDir is the folder (or "." for the repository's top) the web server serves.
func cleanWebDir(d string) (string, error) {
	if d == "." {
		return d, nil
	}
	if d == "" {
		return "public", nil
	}
	if err := cleanGitPath(d); err != nil {
		return "", errors.New("the web folder must be a plain folder inside the repository, for example public")
	}
	return d, nil
}

// gitScrubRes hides what looks like a secret in a build's output. Only a best effort, so builds should not print secrets.
var gitScrubRes = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[^\n]*`), "[private key hidden]"},
	{regexp.MustCompile(`(?i)\b([a-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_]*)\s*[=:]\s*\S+`), "$1=***"},
	{regexp.MustCompile(`\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{10,}\b`), "***"},
	{regexp.MustCompile(`\bATBB[A-Za-z0-9]{10,}\b`), "***"},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "***"},
	{regexp.MustCompile(`://[^/@\s:]+:[^/@\s]+@`), "://***@"},
}

func gitScrub(s string) string {
	for _, r := range gitScrubRes {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// gitCleanLog keeps the last lines, scrubbed and capped.
func gitCleanLog(s string) []string {
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if l = strings.TrimRight(l, " \r\t"); l != "" {
			lines = append(lines, clip(gitScrub(l), 300))
		}
	}
	return gitCapLog(lines)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// gitEnv is the fixed environment for root's git commands. IdentitiesOnly and the
// pinned (or, for a self-managed GitLab, stored) host keys mean this key talks only to the provider.
func (e *AppEnv) gitEnv(ctx context.Context, rec appRecord) ([]string, error) {
	hostOpts, err := e.gitHostKeyOpts(ctx, rec)
	if err != nil {
		return nil, err
	}
	ssh := "ssh -F /dev/null -i " + shellQuote(e.gitKeyPath(rec.Name)) +
		" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes" +
		hostOpts + " -o GlobalKnownHostsFile=/dev/null" +
		" -o UpdateHostKeys=no -o ProxyCommand=none -o ClearAllForwardings=yes -o PermitLocalCommand=no"
	return []string{"HOME=" + e.gitDir(rec.Name), "GIT_SSH_COMMAND=" + ssh, "GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ALLOW_PROTOCOL=ssh", "GIT_ASKPASS=/bin/true", "SSH_ASKPASS=/bin/true"}, nil
}

// gitLocalEnv is for git commands that never leave this server (init, rev-parse, archive).
func (e *AppEnv) gitLocalEnv(app string) []string {
	return []string{"HOME=" + e.gitDir(app), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ALLOW_PROTOCOL=ssh", "GIT_ASKPASS=/bin/true", "SSH_ASKPASS=/bin/true", "GIT_SSH_COMMAND=/bin/false"}
}

// gitGlobalArgs comes before every git command.
func gitGlobalArgs() []string {
	return []string{"-c", "protocol.allow=never", "-c", "protocol.ssh.allow=always", "-c", "core.hooksPath=/dev/null",
		"-c", "fetch.recurseSubmodules=false", "-c", "submodule.recurse=false"}
}

// gitApp loads an app record and refuses apps that can't use Git deploys.
func (e *AppEnv) gitApp(name string, connected bool) (appRecord, error) {
	if !appNameRe.MatchString(name) {
		return appRecord{}, errors.New("unknown app")
	}
	rec, err := e.readApp(name)
	if err != nil {
		return appRecord{}, err
	}
	if rec.SystemUser != appUser(name) {
		return appRecord{}, errors.New("the app record on the server is damaged")
	}
	if rec.WordPress != nil {
		return appRecord{}, errors.New("this app is managed by WordPress, so it can't deploy from Git")
	}
	if rec.Framework != nil {
		return appRecord{}, errors.New("this app was set up by a one-click install, so it can't deploy from Git")
	}
	if rec.Runtime == runtimeProxy {
		return appRecord{}, errors.New("this app sends visitors to a program on a port, so it has no files to deploy from Git")
	}
	if connected && rec.Git == nil {
		return appRecord{}, errors.New("this app is not connected to a repository on this server. Connect it again")
	}
	return rec, nil
}

// gitEnsureTools installs Git and the SSH client if the server doesn't have them yet.
func (e *AppEnv) gitEnsureTools(ctx context.Context) error {
	_, gitErr := os.Stat(e.path("/usr/bin/git"))
	_, sshErr := os.Stat(e.path("/usr/bin/ssh"))
	if gitErr == nil && sshErr == nil {
		return nil
	}
	if rhelLayout {
		return dnfInstall(ctx, e.Run, "git-core", "openssh-clients")
	}
	return aptInstall(ctx, e.Run, "git", "openssh-client")
}

func (e *AppEnv) gitEnsureHosts() error {
	return writeAtomic(e.gitHostsPath(), gitKnownHosts, 0o644)
}

// gitEnsureKey makes the app's ed25519 key if it doesn't exist yet (or newKey is set).
// The private key is written root-only; the public key is the only thing that leaves.
func (e *AppEnv) gitEnsureKey(app string, newKey bool) (pubKey, fingerprint string, err error) {
	if err = os.MkdirAll(e.gitDir(app), 0o700); err != nil {
		return "", "", err
	}
	_ = os.Chmod(e.gitDir(app), 0o700)
	keyPath := e.gitKeyPath(app)
	if !newKey {
		if pub, ferr := os.ReadFile(keyPath + ".pub"); ferr == nil {
			if _, statErr := os.Stat(keyPath); statErr == nil {
				pk, _, _, _, perr := ssh.ParseAuthorizedKey(pub)
				if perr == nil {
					return strings.TrimSpace(string(pub)), ssh.FingerprintSHA256(pk), nil
				}
			}
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "servernest deploy key for "+app)
	if err != nil {
		return "", "", err
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	if err = writeAtomic(keyPath, string(pem.EncodeToMemory(block)), 0o600); err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " servernest-deploy-" + app
	if err = writeAtomic(keyPath+".pub", line+"\n", 0o644); err != nil {
		return "", "", err
	}
	return line, ssh.FingerprintSHA256(pk), nil
}

func (e *AppEnv) gitConnect(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name   string `json:"name"`
		Repo   string `json:"repo"`
		Branch string `json:"branch"`
		NewKey bool   `json:"new_key"`
		Host   string `json:"host,omitempty"` // a self-managed GitLab server
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.gitApp(p.Name, false)
	if err != nil {
		return nil, err
	}
	if err := validGitRepo(p.Repo, p.Host); err != nil {
		return nil, err
	}
	if err := validGitBranch(p.Branch); err != nil {
		return nil, err
	}
	if composerRunning(e.unitProps(ctx, composerUnit(rec.Name), "ActiveState", "SubState")) {
		return nil, errors.New("Composer is running for this app. Wait until it has finished")
	}
	if err := e.gitEnsureTools(ctx); err != nil {
		return nil, err
	}
	pub, fp, err := e.gitEnsureKey(rec.Name, p.NewKey)
	if err != nil {
		return nil, fmt.Errorf("could not create the deploy key: %v", err)
	}
	var hostKeys []string
	if p.Host != "" {
		// Read once and kept: a later change of the server's keys must not be accepted silently.
		hostKeys = e.gitHostFingerprints(rec.Name, p.Host)
		if rec.Git == nil || rec.Git.Host != p.Host || len(hostKeys) == 0 {
			if hostKeys, err = e.gitScanHostKeys(ctx, rec.Name, p.Host); err != nil {
				return nil, err
			}
		}
	} else {
		_ = os.Remove(e.gitAppHostsPath(rec.Name))
	}
	if rec.Git == nil {
		rec.Git = &appGit{}
	}
	rec.Git.Repo, rec.Git.Branch, rec.Git.Host = p.Repo, p.Branch, p.Host
	if err := e.saveApp(rec); err != nil {
		return nil, err
	}
	out := map[string]any{"name": rec.Name, "public_key": pub, "fingerprint": fp, "repo": p.Repo, "branch": p.Branch}
	if p.Host != "" {
		out["host_keys"] = hostKeys
	}
	return out, nil
}

// gitDisconnect removes the key and the repository settings. The site keeps running as it is.
func (e *AppEnv) gitDisconnect(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.gitApp(p.Name, false)
	if err != nil {
		return nil, err
	}
	rec.Git = nil
	if err := e.saveApp(rec); err != nil {
		return nil, err
	}
	if err := os.RemoveAll(e.gitDir(rec.Name)); err != nil {
		return nil, fmt.Errorf("could not remove the deploy key: %v", err)
	}
	return map[string]any{"name": rec.Name, "connected": false}, nil
}

// removeGit is part of deleting an app.
func (e *AppEnv) removeGit(ctx context.Context, app string) {
	_, _ = e.Run(ctx, "systemctl", "stop", gitDeployUnit(app)+".service")
	_ = os.RemoveAll(e.gitDir(app))
}

// gitRunGit runs git that talks to the provider.
func (e *AppEnv) gitRunGit(ctx context.Context, rec appRecord, args ...string) (string, error) {
	if e.RunEnv == nil {
		return "", errors.New("git is not available in this setup")
	}
	env, err := e.gitEnv(ctx, rec)
	if err != nil {
		return "", err
	}
	return e.RunEnv(ctx, env, "git", append(gitGlobalArgs(), args...)...)
}

// gitRunLocal runs git that only reads or writes this server's copy.
func (e *AppEnv) gitRunLocal(ctx context.Context, app string, args ...string) (string, error) {
	if e.RunEnv == nil {
		return "", errors.New("git is not available in this setup")
	}
	return e.RunEnv(ctx, e.gitLocalEnv(app), "git", append(gitGlobalArgs(), args...)...)
}

// gitTest checks that the key can read the repository and that the branch exists.
func (e *AppEnv) gitTest(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.gitApp(p.Name, true)
	if err != nil {
		return nil, err
	}
	if err := e.gitEnsureHosts(); err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, gitTestTimeout)
	defer cancel()
	out, err := e.gitRunGit(tctx, rec, "ls-remote", "--heads", "--", rec.Git.Repo, "refs/heads/"+rec.Git.Branch)
	if err != nil {
		return nil, errors.New(gitFriendlyError(gitErrorLine(out, err)))
	}
	commit, _, _ := strings.Cut(strings.TrimSpace(out), "\t")
	if !gitCommitRe.MatchString(commit) {
		return map[string]any{"name": rec.Name, "reachable": true, "branch_found": false, "branch": rec.Git.Branch}, nil
	}
	return map[string]any{"name": rec.Name, "reachable": true, "branch_found": true, "branch": rec.Git.Branch, "commit": commit}, nil
}

// gitErrorLine picks the line of git's output that says what went wrong. Git often ends with a
// generic hint ("...and the repository exists."), so the first ERROR or fatal line wins.
func gitErrorLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ERROR:") || (strings.HasPrefix(l, "fatal:") && !strings.Contains(l, "Could not read from remote repository")) ||
			strings.Contains(l, "Permission denied") || strings.Contains(l, "Host key verification failed") || strings.Contains(l, "Could not resolve hostname") ||
			strings.Contains(l, "Connection timed out") || strings.Contains(l, "Connection closed") || strings.Contains(l, "Connection reset") {
			return clip(l, 200)
		}
	}
	return lastLine(out, err)
}

// gitFriendlyError turns git's error line into something an owner can act on.
func gitFriendlyError(line string) string {
	s := gitScrub(line)
	if strings.Contains(s, "Permission denied") || strings.Contains(s, "publickey") {
		return "the repository did not accept this server's deploy key. Add the key to the repository, with read access, and try again"
	}
	if strings.Contains(s, "Host key verification failed") || strings.Contains(s, "REMOTE HOST IDENTIFICATION") {
		return "the provider's identity could not be confirmed, so ServerNest did not connect (host key mismatch)"
	}
	if strings.Contains(s, "Repository not found") || strings.Contains(s, "does not appear to be a git repository") {
		return "the repository was not found. Check the address, and that the deploy key was added to it"
	}
	if strings.Contains(s, "Could not resolve hostname") || strings.Contains(s, "Connection timed out") || strings.Contains(s, "Connection closed") || strings.Contains(s, "Connection reset") {
		return "this server could not reach the provider. Check its internet access"
	}
	return "could not read the repository: " + clip(s, 200)
}

// gitResult is the outcome of a deploy that ran. Failing here means the site was left alone.
type gitResult struct {
	Name    string   `json:"name"`
	State   string   `json:"state"` // deployed | unchanged | failed | rolled_back
	Step    string   `json:"step,omitempty"`
	Message string   `json:"message,omitempty"`
	Release string   `json:"release,omitempty"`
	Commit  string   `json:"commit,omitempty"`
	Log     []string `json:"log"`
	Warning string   `json:"warning,omitempty"`
	// After the switch the home page is checked. A broken site goes back to the
	// release before (auto_undo, on unless turned off). Databases are not rolled back.
	Check        *siteCheck `json:"check,omitempty"`
	Before       *siteCheck `json:"before,omitempty"`
	RolledBackTo string     `json:"rolled_back_to,omitempty"`
	AfterFailed  bool       `json:"after_failed,omitempty"` // the after-deploy commands failed; the release stays live
}

// gitCapLog keeps the newest lines within the log limits.
func gitCapLog(lines []string) []string {
	if len(lines) > gitMaxLogLines {
		lines = lines[len(lines)-gitMaxLogLines:]
	}
	total := 0
	for i := len(lines) - 1; i >= 0; i-- {
		total += len(lines[i]) + 1
		if total > gitMaxLogBytes {
			return lines[i+1:]
		}
	}
	return lines
}

// gitHealth asks the new release for the owner's health check page, like /up, through this
// server's own web server. Any 2xx answer passes. One more try after a short pause, since
// PHP may still be reloading.
func (e *AppEnv) gitHealth(ctx context.Context, rec appRecord, p string) (bool, string) {
	if e.Health == nil {
		return true, ""
	}
	look := func() (bool, string) {
		if rec.Varnish != nil {
			_, _ = e.socketRequest(ctx, varnishPurgeSock(rec.Name), "PURGE")
		}
		status, err := e.Health(ctx, rec.Domain, p)
		if err != nil {
			return false, "the health check at " + p + " got no answer"
		}
		if status < 200 || status > 299 {
			return false, fmt.Sprintf("the health check at %s answered %d instead of 200", p, status)
		}
		return true, ""
	}
	ok, reason := look()
	if !ok && checkPause > 0 {
		select {
		case <-ctx.Done():
			return ok, reason
		case <-time.After(checkPause):
		}
		ok, reason = look()
	}
	return ok, reason
}

// newGitReleaseID sorts after every release the server knows, even if the clock moved back.
func newGitReleaseID(known map[string]string) string {
	t := time.Now().UTC().Truncate(time.Second)
	for id := range known {
		if prev, err := time.Parse("20060102150405", id[:14]); err == nil && !t.After(prev) {
			t = prev.Add(time.Second)
		}
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return t.Format("20060102150405") + "-" + hex.EncodeToString(b)
}

// gitFetch makes a fresh bare repository and fetches one commit of the saved branch.
func (e *AppEnv) gitFetch(ctx context.Context, rec appRecord) (string, error) {
	repo := e.gitRepoPath(rec.Name)
	if err := os.RemoveAll(repo); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(repo), 0o700); err != nil {
		return "", err
	}
	if err := e.gitEnsureHosts(); err != nil {
		return "", err
	}
	if out, err := e.gitRunLocal(ctx, rec.Name, "init", "--bare", "--quiet", repo); err != nil {
		return "", errors.New("could not start a download: " + lastLine(out, err))
	}
	fetch := append(gitGlobalArgs(), "--git-dir="+repo, "fetch", "--depth=1", "--no-tags", "--no-recurse-submodules", "--quiet",
		"--", rec.Git.Repo, "+refs/heads/"+rec.Git.Branch+":"+gitFetchRef)
	tctx, cancel := context.WithTimeout(ctx, gitFetchTimeout)
	defer cancel()
	// A hostile repository can't fill the disk with one giant pack.
	args := append([]string{"--fsize=" + strconv.FormatInt(gitMaxFetchFile, 10), "git"}, fetch...)
	env, err := e.gitEnv(tctx, rec)
	if err != nil {
		return "", err
	}
	out, err := e.RunEnv(tctx, env, "prlimit", args...)
	if err != nil {
		return "", errors.New(gitFriendlyError(gitErrorLine(out, err)))
	}
	commitOut, err := e.gitRunLocal(ctx, rec.Name, "--git-dir="+repo, "rev-parse", "--verify", "--quiet", gitFetchRef+"^{commit}")
	commit := strings.TrimSpace(commitOut)
	if err != nil || !gitCommitRe.MatchString(commit) {
		return "", errors.New("could not find the latest commit of this branch")
	}
	return commit, nil
}

// asApp runs the fixed script as the app's user. Never as root.
func (e *AppEnv) asApp(ctx context.Context, rec appRecord, sub string, args ...string) (string, error) {
	uid, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return "", fmt.Errorf("the app's Linux user is missing: %v", err)
	}
	home := e.path(filepath.Join(appsDir, rec.Name))
	name, full := setpriv(uid, gid, "/bin/bash", append([]string{"-c", gitAppScript, "servernest-git", sub, home}, args...)...)
	return e.RunEnv(ctx, []string{"HOME=" + home, "PATH=/usr/bin:/bin"}, name, full...)
}

// gitAppScript does each change to the app's folder, always as the app's user.
// Nothing here runs as root, so hostile links can only reach what the app itself can reach.
const gitAppScript = `set -euo pipefail
umask 027
cmd="$1"; home="$2"; shift 2
cd -- "$home"
refuse() { echo "$1" >&2; exit 1; }
nolinks() { # dir, relative path: no link on the way down
  local cur="$1" part
  local IFS=/
  for part in $2; do
    cur="$cur/$part"
    [ -L "$cur" ] && refuse "$3"
    [ -e "$cur" ] || break
  done
  return 0
}
case "$cmd" in
inspect)
  if [ -L public ]; then
    if [ "$(readlink public)" = current/web ]; then echo deployed; else echo foreign; fi
  elif [ ! -e public ]; then echo empty
  elif [ ! -d public ]; then echo foreign
  else
    n=$(find public -mindepth 1 -maxdepth 1 -printf x | wc -c)
    if [ "$n" -eq 0 ]; then echo empty
    elif [ "$n" -eq 1 ] && [ -f public/index.html ] && [ ! -L public/index.html ] && grep -q "created with ServerNest" public/index.html; then echo empty
    else echo files; fi
  fi
  ;;
prepare)
  rel="$1"
  for d in releases shared; do
    if [ -L "$d" ]; then refuse "$d is a link, not a folder"; fi
    mkdir -p "$d"; chmod 750 "$d"
  done
  mkdir "releases/$rel" "releases/$rel/code"
  chmod 750 "releases/$rel" "releases/$rel/code"
  ;;
link)
  rel="$1"; p="$2"; kind="$3"; target="$4"
  code="releases/$rel/code"
  nolinks "$code" "$p" "the shared path $p goes through a link in the repository; refused"
  nolinks shared "$p" "the shared path $p goes through a link in the shared folder; refused"
  mkdir -p "$(dirname -- "shared/$p")"
  if [ -L "shared/$p" ]; then refuse "the shared copy of $p is a link; refused"; fi
  if [ ! -e "shared/$p" ]; then
    if [ -e "$code/$p" ] && [ ! -L "$code/$p" ] && { { [ "$kind" = dir ] && [ -d "$code/$p" ]; } || { [ "$kind" = file ] && [ -f "$code/$p" ]; }; }; then
      mv -- "$code/$p" "shared/$p"
    elif [ "$kind" = dir ]; then mkdir -p "shared/$p"
    else : > "shared/$p"; chmod 640 "shared/$p"; fi
  fi
  if [ "$kind" = dir ]; then [ -d "shared/$p" ] || refuse "the shared copy of $p is not a folder"
  else [ -f "shared/$p" ] || refuse "the shared copy of $p is not a file"; fi
  mkdir -p "$(dirname -- "$code/$p")"
  rm -rf -- "$code/$p"
  ln -s -- "$target" "$code/$p"
  ;;
web)
  rel="$1"; dir="$2"
  code="releases/$rel/code"
  if [ "$dir" = . ]; then
    ln -s code "releases/$rel/web"
  else
    nolinks "$code" "$dir" "the web folder $dir is a link in the repository; refused"
    [ -d "$code/$dir" ] || refuse "the web folder $dir is not in this repository"
    ln -s "code/$dir" "releases/$rel/web"
  fi
  ;;
switch)
  rel="$1"
  [ -d "releases/$rel" ] && [ ! -L "releases/$rel" ] || refuse "this release is not on the server any more"
  [ -d "releases/$rel/web/" ] || refuse "this release has no web folder"
  tmp=".current.tmp.$$"
  ln -s "releases/$rel" "$tmp"
  mv -T -- "$tmp" current
  if [ -L public ]; then
    [ "$(readlink public)" = current/web ] || refuse "the public folder has been changed by hand"
  elif [ -d public ]; then
    # First deploy: what was there is kept, not removed. The web server sees one rename.
    new=".public.tmp.$$"
    ln -s current/web "$new"
    mv -T -- public "public.before-git-$rel"
    mv -T -- "$new" public
  else
    new=".public.tmp.$$"
    ln -s current/web "$new"
    mv -T -- "$new" public
  fi
  ;;
remove)
  rm -rf -- "releases/$1"
  ;;
unswitch)
  # A first deploy that failed its health check: put back what was there before.
  rel="$1"
  [ "$(readlink current 2>/dev/null)" = "releases/$rel" ] || refuse "this release is not live"
  [ -L public ] && [ "$(readlink public)" = current/web ] || refuse "the public folder has been changed by hand"
  if [ -d "public.before-git-$rel" ] && [ ! -L "public.before-git-$rel" ]; then
    rm -f -- public
    mv -T -- "public.before-git-$rel" public
  else
    rm -f -- public
  fi
  rm -f -- current
  ;;
prune)
  keep="$1"; cur=$(readlink current 2>/dev/null || true); cur="${cur#releases/}"
  n=0
  for r in $(find releases -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | grep -E '^[0-9]{14}-[0-9a-f]{8}$' | sort -r); do
    if [ "$r" = "$cur" ]; then continue; fi
    n=$((n+1))
    if [ "$n" -ge "$keep" ]; then rm -rf -- "releases/$r"; fi
  done
  ;;
list)
  readlink current 2>/dev/null | sed 's/^/current /' || true
  find releases -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | grep -E '^[0-9]{14}-[0-9a-f]{8}$' | sort -r | sed 's/^/release /' || true
  ;;
*) exit 2 ;;
esac
`

// gitHook is one of the owner's command lists: before the new release goes live ("build"), or after.
type gitHook struct {
	phase   string // build | after
	seconds int
	what    string // for messages
}

var (
	gitHookBuild = gitHook{"build", gitBuildSeconds, "build commands"}
	gitHookAfter = gitHook{"after", gitAfterSeconds, "after-deploy commands"}
)

// gitRunBuild runs the owner's commands in the app's sandbox, as the app's user, in the new release.
func (e *AppEnv) gitRunBuild(ctx context.Context, rec appRecord, release, commands string, h gitHook) ([]string, error) {
	script := filepath.Join(e.gitDir(rec.Name), h.phase+".sh")
	if err := writeAtomic(script, commands, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(script)
	unit := gitDeployUnit(rec.Name)
	id := "app-" + rec.Name + "-deploy-" + release
	if h.phase != "build" {
		id += "-" + h.phase
	}
	home := filepath.Join(appsDir, rec.Name)
	workdir := filepath.Join(home, "releases", release, "code")
	_, _ = e.Run(ctx, "systemctl", "reset-failed", unit+".service")
	args := []string{"--unit=" + unit, "--description=ServerNest deploy for app " + rec.Name, "--quiet", "--wait", "--collect"}
	for _, l := range strings.Split(strings.TrimSpace(sandbox(rec.Name)), "\n") {
		args = append(args, "-p", l)
	}
	args = append(args, "-p", "WorkingDirectory="+workdir,
		"-p", "StandardInput=file:"+script, // systemd opens it as root; the app's user can't read this path
		"-p", "StandardOutput=journal", "-p", "StandardError=journal",
		"-p", "SyslogIdentifier="+id,
		"-E", "HOME="+home, "-E", "PATH=/usr/local/bin:/usr/bin:/bin", "-E", "LC_ALL=C.UTF-8", "-E", "COMPOSER_NO_INTERACTION=1",
		"-E", "COMPOSER_HOME="+home+"/.composer", "-E", "npm_config_cache="+home+"/.npm", "-E", "CI=1", "-E", "SERVERNEST_RELEASE="+release,
		"-E", "SERVERNEST_STEP="+h.phase,
		"/usr/bin/timeout", "--kill-after=30", strconv.Itoa(h.seconds), "/bin/bash", "-c", gitBuildRunner)
	bctx, cancel := context.WithTimeout(ctx, time.Duration(h.seconds+90)*time.Second)
	defer cancel()
	out, runErr := e.Run(bctx, "systemd-run", args...)
	if runErr != nil {
		// Whatever was started in this unit ends with it, so a failed or timed-out build leaves nothing behind.
		cctx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		_, _ = e.Run(cctx, "systemctl", "stop", unit+".service")
		stop()
	}
	logOut, _ := e.runLarge(context.WithoutCancel(ctx), "journalctl", "-t", id, "--no-pager", "-o", "cat", "-q", "-n", strconv.Itoa(gitMaxLogLines))
	log := gitCleanLog(logOut)
	if runErr != nil {
		msg := "the " + h.what + " failed"
		if strings.Contains(out, "code=exited, status=124") || bctx.Err() != nil {
			msg = fmt.Sprintf("the %s took longer than %d minutes and were stopped", h.what, h.seconds/60)
		}
		return log, errors.New(msg)
	}
	return log, nil
}

// gitBuildRunner reads the owner's commands from stdin, frees stdin, and stops at the first failing command.
const gitBuildRunner = `set -eo pipefail
script=$(cat)
exec </dev/null
eval "$script"`

func (e *AppEnv) gitAfterSwitch(ctx context.Context, rec appRecord) string {
	var warnings []string
	if rec.Runtime == "php" && phpVerRe.MatchString(rec.PHPVersion) {
		// PHP remembers resolved paths and compiled files; a reload starts it fresh on the new release.
		if out, err := e.Run(ctx, "systemctl", "reload-or-restart", phpFpmService(rec.PHPVersion)); err != nil {
			warnings = append(warnings, "PHP-FPM could not be reloaded: "+lastLine(out, err))
		}
	}
	_, _ = e.Run(ctx, "systemctl", "try-restart", "servernest-app-"+rec.Name+"-worker-*@*.service")
	if rec.Varnish != nil {
		if status, err := e.socketRequest(ctx, varnishPurgeSock(rec.Name), "PURGE"); err != nil || status != 200 {
			warnings = append(warnings, "the page cache could not be emptied")
		}
	}
	return strings.Join(warnings, "; ")
}

func (e *AppEnv) gitDeploy(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name            string   `json:"name"`
		Commands        string   `json:"commands"`
		AfterCommands   string   `json:"after_commands,omitempty"`
		HealthPath      string   `json:"health_path,omitempty"`
		Shared          []string `json:"shared"`
		WebDir          string   `json:"web_dir"`
		ConfirmExisting bool     `json:"confirm_existing"`
		Force           bool     `json:"force"`
		AutoUndo        *bool    `json:"auto_undo"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.gitApp(p.Name, true)
	if err != nil {
		return nil, err
	}
	if err := validGitCommands(p.Commands, "build commands"); err != nil {
		return nil, err
	}
	if err := validGitCommands(p.AfterCommands, "after-deploy commands"); err != nil {
		return nil, err
	}
	if err := validHealthPath(p.HealthPath); err != nil {
		return nil, err
	}
	shared, err := parseSharedPaths(p.Shared)
	if err != nil {
		return nil, err
	}
	webDir, err := cleanWebDir(p.WebDir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(e.gitKeyPath(rec.Name)); err != nil {
		return nil, errors.New("the deploy key is missing on this server. Connect the repository again")
	}
	state, err := e.asApp(ctx, rec, "inspect")
	if err != nil {
		return nil, fmt.Errorf("could not check the app's files: %s", lastLine(state, err))
	}
	switch strings.TrimSpace(state) {
	case "foreign":
		return nil, errors.New("the app's public folder was changed by hand, so ServerNest won't touch it. Fix it first")
	case "files":
		if !p.ConfirmExisting {
			return nil, errors.New("this app already has files in its public folder. Confirm that they may be moved aside to deploy")
		}
	}
	if err := checkFree(e.path(appsDir), gitMinFree); err != nil {
		return nil, err
	}

	res := gitResult{Name: rec.Name, Log: []string{}}
	fail := func(step, msg string) (any, error) {
		res.State, res.Step, res.Message = "failed", step, gitScrub(msg)
		return res, nil
	}

	defer func() { _ = os.RemoveAll(e.gitRepoPath(rec.Name)) }()
	commit, err := e.gitFetch(ctx, rec)
	if err != nil {
		return fail("fetch", err.Error())
	}
	res.Commit = commit
	if !p.Force && rec.Git.Current != "" && rec.Git.Commits[rec.Git.Current] == commit {
		// A repeated webhook or an extra push notice: nothing new to build.
		res.State, res.Release = "unchanged", rec.Git.Current
		return res, nil
	}

	release := newGitReleaseID(rec.Git.Commits)
	res.Release = release
	prev := rec.Git.Current
	var before siteCheck
	if prev != "" {
		before = e.checkSite(ctx, rec)
		res.Before = &before
	}
	if out, err := e.asApp(ctx, rec, "prepare", release); err != nil {
		return fail("prepare", lastLine(out, err))
	}
	cleanup := func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		_, _ = e.asApp(cctx, rec, "remove", release)
	}

	if err := e.gitExtract(ctx, rec, release, commit); err != nil {
		cleanup()
		return fail("download", err.Error())
	}
	for _, s := range shared {
		kind := "file"
		if s.Dir {
			kind = "dir"
		}
		if out, err := e.asApp(ctx, rec, "link", release, s.Rel, kind, s.Target); err != nil {
			cleanup()
			return fail("shared", lastLine(out, err))
		}
	}
	if out, err := e.asApp(ctx, rec, "web", release, webDir); err != nil {
		cleanup()
		return fail("web", lastLine(out, err))
	}
	if strings.TrimSpace(p.Commands) != "" {
		log, err := e.gitRunBuild(ctx, rec, release, p.Commands, gitHookBuild)
		res.Log = log
		if err != nil {
			cleanup()
			return fail("build", err.Error())
		}
	}
	if out, err := e.asApp(ctx, rec, "switch", release); err != nil {
		cleanup()
		return fail("switch", lastLine(out, err))
	}
	afterSwitch := e.gitAfterSwitch(ctx, rec)
	if p.HealthPath != "" {
		// Not final until the new release answers: a failed check puts the old one (or the old folder) back.
		if ok, reason := e.gitHealth(ctx, rec, p.HealthPath); !ok {
			back, arg, kept := "unswitch", release, ". The site was put back as it was"
			if prev != "" {
				back, arg, kept = "switch", prev, ". The release before stays live"
			}
			out, err := e.asApp(ctx, rec, back, arg)
			if err == nil {
				_ = e.gitAfterSwitch(ctx, rec)
				cleanup()
				return fail("health", reason+kept)
			}
			afterSwitch = strings.TrimPrefix(afterSwitch+"; "+reason+", and the old release could not be put back: "+gitScrub(lastLine(out, err)), "; ")
		}
	}
	res.State = "deployed"
	// The site now runs the new release; what follows must not read as a failed deploy.
	if rec.Git.Commits == nil {
		rec.Git.Commits = map[string]string{}
	}
	rec.Git.Commits[release], rec.Git.Current = commit, release
	res.Warning = afterSwitch
	if prev != "" {
		after := compareCheck(before, e.checkSite(ctx, rec))
		res.Check = &after
		if !after.OK && before.OK && (p.AutoUndo == nil || *p.AutoUndo) {
			if out, err := e.asApp(ctx, rec, "switch", prev); err != nil {
				res.Warning = strings.TrimPrefix(res.Warning+"; the site broke and could not be rolled back: "+gitScrub(lastLine(out, err)), "; ")
			} else {
				rec.Git.Current, res.State, res.RolledBackTo = prev, "rolled_back", prev
				if w := e.gitAfterSwitch(ctx, rec); w != "" {
					res.Warning = strings.TrimPrefix(res.Warning+"; "+w, "; ")
				}
			}
		}
	}
	if res.State == "deployed" && strings.TrimSpace(p.AfterCommands) != "" {
		// Live now and staying live: a failure here is reported, not undone.
		log, err := e.gitRunBuild(ctx, rec, release, p.AfterCommands, gitHookAfter)
		if len(res.Log) > 0 && len(log) > 0 {
			res.Log = append(res.Log, "--- after the new release went live ---")
		}
		res.Log = gitCapLog(append(res.Log, log...))
		if err != nil {
			res.AfterFailed = true
			res.Warning = strings.TrimPrefix(res.Warning+"; "+err.Error()+". The new release is live; see the log", "; ")
		}
	}
	if _, err := e.asApp(ctx, rec, "prune", strconv.Itoa(gitKeepReleases)); err != nil {
		res.Warning = strings.TrimPrefix(res.Warning+"; old releases could not be removed", "; ")
	}
	e.gitForgetOld(ctx, &rec)
	if err := e.saveApp(rec); err != nil {
		res.Warning = strings.TrimPrefix(res.Warning+"; the release could not be recorded", "; ")
	}
	return res, nil
}

// gitExtract streams `git archive` (root, read-only) into tar running as the app's user.
func (e *AppEnv) gitExtract(ctx context.Context, rec appRecord, release, commit string) error {
	if e.Stream == nil {
		return errors.New("file transfer is not available in this setup")
	}
	uid, gid, err := e.Lookup(rec.SystemUser)
	if err != nil {
		return err
	}
	dest := e.path(filepath.Join(appsDir, rec.Name, "releases", release, "code"))
	name, args := setpriv(uid, gid, "/bin/sh", "-c", "umask 027 && exec tar -x --no-same-owner --no-same-permissions -f - -C \"$0\"", dest)
	ectx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := e.Stream(ectx, &limitedPipe{r: pr, left: gitMaxArchive}, io.Discard, nil, name, args...)
		cancel()
		pr.CloseWithError(errors.Join(err, io.EOF))
		done <- result{out, err}
	}()
	repo := e.gitRepoPath(rec.Name)
	_, archErr := e.Stream(ectx, nil, pw, e.gitLocalEnv(rec.Name), "git", append(gitGlobalArgs(), "--git-dir="+repo, "archive", "--format=tar", commit)...)
	pw.CloseWithError(archErr)
	ex := <-done
	if archErr != nil && !errors.Is(archErr, context.Canceled) {
		return errors.New("could not read the repository's files: " + archErr.Error())
	}
	if ex.err != nil {
		if errors.Is(ex.err, errGitArchiveTooBig) {
			return fmt.Errorf("the repository is larger than the %d GB limit", gitMaxArchive>>30)
		}
		return errors.New("could not unpack the repository: " + lastLine(ex.out, ex.err))
	}
	return nil
}

var errGitArchiveTooBig = errors.New("archive too large")

// limitedPipe fails once more than left bytes have been read.
type limitedPipe struct {
	r    io.Reader
	left int64
}

func (l *limitedPipe) Read(b []byte) (int, error) {
	if l.left <= 0 {
		return 0, errGitArchiveTooBig
	}
	if int64(len(b)) > l.left {
		b = b[:l.left]
	}
	n, err := l.r.Read(b)
	l.left -= int64(n)
	return n, err
}

// gitForgetOld keeps the release list in the record in step with what's on disk.
func (e *AppEnv) gitForgetOld(ctx context.Context, rec *appRecord) {
	onDisk, _ := e.gitReleases(ctx, *rec)
	keep := map[string]bool{}
	for _, r := range onDisk {
		keep[r] = true
	}
	for id := range rec.Git.Commits {
		if !keep[id] {
			delete(rec.Git.Commits, id)
		}
	}
}

// gitReleases lists releases and the current one, as the app's user.
func (e *AppEnv) gitReleases(ctx context.Context, rec appRecord) ([]string, string) {
	out, err := e.asApp(ctx, rec, "list")
	if err != nil {
		return nil, ""
	}
	var list []string
	cur := ""
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "release "); ok && gitReleaseRe.MatchString(v) {
			list = append(list, v)
		} else if v, ok := strings.CutPrefix(l, "current "); ok {
			if v = path.Base(strings.TrimPrefix(v, "releases/")); gitReleaseRe.MatchString(v) {
				cur = v
			}
		}
	}
	return list, cur
}

// gitRollback moves the live site back to an older release.
func (e *AppEnv) gitRollback(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name    string `json:"name"`
		Release string `json:"release"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.gitApp(p.Name, true)
	if err != nil {
		return nil, err
	}
	if !gitReleaseRe.MatchString(p.Release) {
		return nil, errors.New("that is not a valid release")
	}
	if out, err := e.asApp(ctx, rec, "switch", p.Release); err != nil {
		return nil, fmt.Errorf("could not roll back: %s", gitScrub(lastLine(out, err)))
	}
	rec.Git.Current = p.Release
	warning := e.gitAfterSwitch(ctx, rec)
	if err := e.saveApp(rec); err != nil {
		warning = strings.TrimPrefix(warning+"; the release could not be recorded", "; ")
	}
	return map[string]any{"name": rec.Name, "release": p.Release, "commit": rec.Git.Commits[p.Release], "warning": warning}, nil
}

// gitStatus reports what's on the server: connection, current release and the kept ones.
func (e *AppEnv) gitStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.gitApp(p.Name, false)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"name": rec.Name, "connected": rec.Git != nil, "releases": []map[string]string{}}
	if rec.Git == nil {
		return out, nil
	}
	pub, ferr := os.ReadFile(e.gitKeyPath(rec.Name) + ".pub")
	if ferr == nil {
		out["public_key"] = strings.TrimSpace(string(pub))
	}
	list, cur := e.gitReleases(ctx, rec)
	rows := make([]map[string]string, 0, len(list))
	for _, r := range list {
		rows = append(rows, map[string]string{"id": r, "commit": rec.Git.Commits[r]})
	}
	out["releases"], out["current"], out["repo"], out["branch"] = rows, cur, rec.Git.Repo, rec.Git.Branch
	return out, nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// GitLab, on gitlab.com or on a company's own GitLab server ("self-managed").
//
// gitlab.com works like GitHub and Bitbucket: its published host keys are pinned
// in keys/git_known_hosts. A self-managed server has no published keys, so they are
// read once when the repository is connected, stored root-only next to the deploy
// key, and shown to the owner to compare. Every later connection must match them.
//
// The address of a self-managed server comes from outside, so before every
// connection its name is looked up and refused when it points to this server, a
// private network, a link-local or metadata address. The SSH client then connects
// to exactly the address that was checked (HostName), so a DNS answer that changes
// in between can't send the key somewhere else.

const gitHostScanTimeout = 15 * time.Second

var (
	gitSegRe     = `[A-Za-z0-9_][A-Za-z0-9._-]{0,99}`
	gitLabPathRe = regexp.MustCompile(`^` + gitSegRe + `(/` + gitSegRe + `){1,9}$`)
	gitHostRe    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	gitKnownHost = map[string]bool{"github.com": true, "bitbucket.org": true, "gitlab.com": true}
)

// validGitHost is the name of a self-managed GitLab server: a plain DNS name, never an IP address.
func validGitHost(h string) error {
	if len(h) > 253 || !gitHostRe.MatchString(h) || gitKnownHost[h] || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".localhost") {
		return errors.New("use the GitLab server's public name, like gitlab.example.com")
	}
	return nil
}

// gitBlockedIP is an address a deploy key must never be sent to: anything but a public address
// (the shared egress check, private networks not allowed).
func gitBlockedIP(a netip.Addr) bool {
	return egressCheck(a, false) != nil
}

// gitHostAddr looks the server up and returns the one address to connect to.
// Any address that is not public refuses the whole name. Fails closed when e.Resolve is nil
// (servernest.io#663 F6).
func (e *AppEnv) gitHostAddr(ctx context.Context, host string) (string, error) {
	if err := validGitHost(host); err != nil {
		return "", err
	}
	a, err := e.egressResolve(ctx, host, false)
	switch {
	case errors.Is(err, errEgressLookup):
		return "", fmt.Errorf("%s was not found in DNS", host)
	case err != nil:
		return "", fmt.Errorf("%s points to a private or local address, so ServerNest won't connect to it", host)
	}
	return a.String(), nil
}

func (e *AppEnv) gitAppHostsPath(app string) string {
	return filepath.Join(e.gitDir(app), "known_hosts")
}

// gitScanHostKeys reads a self-managed server's SSH host keys, once, at connect.
// It returns the fingerprints for the owner to compare.
func (e *AppEnv) gitScanHostKeys(ctx context.Context, app, host string) ([]string, error) {
	addr, err := e.gitHostAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithTimeout(ctx, gitHostScanTimeout)
	defer cancel()
	out, err := e.Run(sctx, "ssh-keyscan", "-T", "10", "-t", "ed25519,ecdsa,rsa", "--", addr)
	lines, fps := gitParseKeyscan(out, host)
	if len(lines) == 0 {
		if err != nil {
			return nil, fmt.Errorf("could not read the SSH keys of %s: %s", host, clip(gitScrub(lastLine(out, err)), 160))
		}
		return nil, fmt.Errorf("%s did not answer on the SSH port (22)", host)
	}
	if err := writeAtomic(e.gitAppHostsPath(app), "# Read from "+host+" when the repository was connected.\n"+strings.Join(lines, "\n")+"\n", 0o600); err != nil {
		return nil, err
	}
	return fps, nil
}

// gitParseKeyscan keeps well-formed keys of the allowed types and files them under the host's name.
func gitParseKeyscan(out, host string) (lines, fingerprints []string) {
	seen := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch f[1] {
		case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa":
		default:
			continue
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f[1] + " " + f[2]))
		if err != nil || pk.Type() != f[1] || seen[f[2]] {
			continue
		}
		seen[f[2]] = true
		lines = append(lines, host+" "+f[1]+" "+f[2])
		fingerprints = append(fingerprints, f[1]+" "+ssh.FingerprintSHA256(pk))
	}
	return lines, fingerprints
}

// gitHostFingerprints reads back the stored keys of a self-managed server.
func (e *AppEnv) gitHostFingerprints(app, host string) []string {
	b, err := os.ReadFile(e.gitAppHostsPath(app))
	if err != nil {
		return nil
	}
	_, fps := gitParseKeyscan(string(b), host)
	return fps
}

// gitSelfManagedRepo checks a repository address on a self-managed GitLab server.
func gitSelfManagedRepo(repo, host string) bool {
	rest, ok := strings.CutPrefix(repo, "git@"+host+":")
	return ok && gitLabPathRe.MatchString(rest)
}

// gitHostKeyOpts are the SSH options for one app: the pinned keys of the big
// providers, or the stored keys and the checked address of a self-managed server.
func (e *AppEnv) gitHostKeyOpts(ctx context.Context, rec appRecord) (string, error) {
	if rec.Git == nil || rec.Git.Host == "" {
		return " -o UserKnownHostsFile=" + shellQuote(e.gitHostsPath()), nil
	}
	if _, err := os.Stat(e.gitAppHostsPath(rec.Name)); err != nil {
		return "", errors.New("the GitLab server's SSH keys are missing on this server. Connect the repository again")
	}
	addr, err := e.gitHostAddr(ctx, rec.Git.Host)
	if err != nil {
		return "", err
	}
	if net.ParseIP(addr) == nil && e.Resolve != nil {
		return "", errors.New("could not look up the GitLab server")
	}
	return " -o UserKnownHostsFile=" + shellQuote(e.gitAppHostsPath(rec.Name)) +
		" -o HostKeyAlias=" + shellQuote(rec.Git.Host) + " -o HostName=" + shellQuote(addr) + " -o Port=22", nil
}

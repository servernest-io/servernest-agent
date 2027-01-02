// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// SSH key alerts (servernest.io#220): a new SSH key is a common sign that someone got into a server.
//
// Every few minutes the helper lists the keys in the authorized_keys files of root and the login
// accounts (UID 1000 and up), and compares them with the last list. A key that appeared or went away
// becomes a change, which the agent sends with its metrics; ServerNest turns it into an alert.
//
// Only the account name, the key's SHA256 fingerprint, its type and its comment (cleaned and short)
// leave the server; never the key itself. The first check only remembers what is there. An account
// whose key file can't be read keeps its last list, so a read error never looks like "key removed".
//
// ServerNest's own SSH key actions (app SFTP keys, sftp.go) write a separate, root-owned key file for
// app accounts. Those accounts are system accounts and are not watched, so ServerNest's own changes
// never alert. ServerNest has no action that changes root's or a login account's keys.
//
// The helper's sandbox (ProtectHome) can't see home folders, so the list is made in a short root unit
// (like the SSH account check for SSH hardening), with home folders read-only.

// SSHKeysArg is the agent subcommand the scan unit runs.
const SSHKeysArg = "ssh-keys"

// SSHKeyChangesFile is where the helper writes the recent changes (inside the socket folder; root:agent 0640).
const SSHKeyChangesFile = "/run/servernest-helper/ssh-key-changes.json"

const (
	sshKeyWatchStartGap  = 2 * time.Minute
	sshKeyWatchTick      = 5 * time.Minute
	sshKeyMaxAccounts    = 200
	sshKeyMaxPerAccount  = 100
	sshKeyCommentMax     = 64
	sshKeyChangesKeep    = 24 * time.Hour
	sshKeyChangesMax     = 100
	sshKeyChangesPerTick = 50
)

// SSH key change actions. The API knows the same two names.
const (
	SSHKeyAdded   = "added"
	SSHKeyRemoved = "removed"
)

// sshKeyInfo is one key, without the key itself.
type sshKeyInfo struct {
	Fingerprint string `json:"fingerprint"` // SHA256:...
	Type        string `json:"type"`
	Comment     string `json:"comment,omitempty"`
}

type sshKeyAccount struct {
	User       string       `json:"user"`
	Keys       []sshKeyInfo `json:"keys"`
	Changed    string       `json:"changed,omitempty"`    // newest change time of the key files (RFC 3339)
	Unreadable bool         `json:"unreadable,omitempty"` // a key file is there but couldn't be read
}

type sshKeyScan struct {
	Accounts []sshKeyAccount `json:"accounts"`
	Complete bool            `json:"complete"` // every account was looked at (no limit reached)
}

// SSHKeyChange is one key that appeared or went away. Sent to ServerNest as is.
type SSHKeyChange struct {
	ID          string `json:"id"`     // the same change always has the same ID
	Found       string `json:"found"`  // when the helper found it (RFC 3339, UTC)
	At          string `json:"at"`     // when the key file changed, as near as known
	User        string `json:"user"`   // the account
	Action      string `json:"action"` // SSHKeyAdded or SSHKeyRemoved
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Comment     string `json:"comment,omitempty"`
}

// sshKeyWatched: root and login accounts. System accounts (below 1000, nobody) and ServerNest's own app
// accounts (app-..., keys managed by ServerNest in /etc/servernest-sftp/keys) are skipped.
func sshKeyWatched(name string, uid int) bool {
	if !sshNameRe.MatchString(name) || strings.HasPrefix(name, "app-") {
		return false
	}
	return uid == 0 || (uid >= 1000 && uid < 65534)
}

// sshKeyComment keeps a comment short and printable. ServerNest cleans it again and writes its own text around it.
func sshKeyComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	return truncate(strings.TrimSpace(s), sshKeyCommentMax)
}

// sshReadKeyFile lists the keys in one authorized_keys file. A missing file is no keys and no error.
func (e *AppEnv) sshReadKeyFile(p string) (keys []sshKeyInfo, changed time.Time, err error) {
	// A user can put anything at this path. Never wait on a pipe, read only a regular file, and only a
	// limited size; only lines that are SSH keys are used, and only their fingerprint, type and comment.
	f, err := os.OpenFile(e.path(p), os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- an authorized_keys path from sshd's own settings
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !st.Mode().IsRegular() {
		return nil, time.Time{}, errors.New("not a regular file")
	}
	if st.Size() > sshMaxKeyFile {
		return nil, time.Time{}, errors.New("too large")
	}
	sc := bufio.NewScanner(&sizeLimit{r: f, left: sshMaxKeyFile + 1})
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		// Keys with options (from=, command=) still let someone in, so they count too.
		pk, comment, _, _, perr := ssh.ParseAuthorizedKey([]byte(l))
		if perr != nil {
			continue
		}
		keys = append(keys, sshKeyInfo{Fingerprint: ssh.FingerprintSHA256(pk), Type: pk.Type(), Comment: sshKeyComment(comment)})
	}
	if err := sc.Err(); err != nil {
		return nil, time.Time{}, err
	}
	return keys, fileChanged(st), nil
}

// ScanSSHKeys lists the keys of root and the login accounts. It runs in a separate root unit.
func (e *AppEnv) ScanSSHKeys(ctx context.Context) (sshKeyScan, error) {
	res := sshKeyScan{Accounts: []sshKeyAccount{}, Complete: true}
	keyFiles := []string{".ssh/authorized_keys .ssh/authorized_keys2"} // sshd's default
	if out, err := e.runLarge(ctx, "sshd", "-T"); err == nil {
		if v := sshParseT(out)["authorizedkeysfile"]; len(v) > 0 {
			keyFiles = v
		}
	}
	b, err := os.ReadFile(e.path("/etc/passwd"))
	if err != nil {
		return res, errors.New("could not read the accounts on this server")
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || !filepath.IsAbs(f[5]) || !sshKeyWatched(f[0], uid) {
			continue
		}
		if len(res.Accounts) >= sshKeyMaxAccounts {
			res.Complete = false
			break
		}
		a := sshKeyAccount{User: f[0], Keys: []sshKeyInfo{}}
		var newest time.Time
		seen := map[string]bool{}
		for _, tok := range keyFiles {
			for _, t := range strings.Fields(tok) {
				p := sshExpandKeyPath(t, f[0], f[5], uid)
				if p == "" {
					continue
				}
				keys, changed, err := e.sshReadKeyFile(p)
				if err != nil {
					a.Unreadable = true
					continue
				}
				if changed.After(newest) {
					newest = changed
				}
				for _, k := range keys {
					if !seen[k.Fingerprint] && len(a.Keys) < sshKeyMaxPerAccount {
						seen[k.Fingerprint] = true
						a.Keys = append(a.Keys, k)
					}
				}
			}
		}
		if !newest.IsZero() {
			a.Changed = newest.UTC().Format(time.RFC3339)
		}
		res.Accounts = append(res.Accounts, a)
	}
	return res, nil
}

// sshKeysScan runs ScanSSHKeys outside the helper's sandbox, with home folders read-only.
func (e *AppEnv) sshKeysScan(ctx context.Context) (sshKeyScan, error) {
	var r sshKeyScan
	err := e.rootScan(ctx, "ServerNest: check SSH keys for changes", SSHKeysArg, "/run/servernest-helper/ssh-keys.out",
		[]string{"ProtectHome=read-only", "NoNewPrivileges=yes"}, &r)
	return r, err
}

// SSHKeyWatcher looks for SSH keys that appeared or went away, every few minutes.
type SSHKeyWatcher struct {
	Env  *AppEnv
	Out  string
	GID  int
	Log  *slog.Logger
	Now  func() time.Time
	Scan func(context.Context) (sshKeyScan, error) // nil: the root unit

	changes []SSHKeyChange
	loaded  bool
}

func (e *AppEnv) sshKeysKnownFile() string { return filepath.Join(e.StateDir, "ssh-keys-known.json") }
func (e *AppEnv) sshKeyChangesSaved() string {
	return filepath.Join(e.StateDir, "ssh-key-changes-recent.json")
}

// sshKnown is the last list: account → keys, and when it was made.
type sshKnown struct {
	At       string                  `json:"at"`
	Accounts map[string][]sshKeyInfo `json:"accounts"`
}

// Run checks until ctx ends.
func (w *SSHKeyWatcher) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(sshKeyWatchStartGap):
	}
	t := time.NewTicker(sshKeyWatchTick)
	defer t.Stop()
	for {
		if err := w.Tick(ctx); err != nil && w.Log != nil {
			w.Log.Warn("ssh key alerts", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick is one check. The first one only remembers the keys: what is already there is not news.
func (w *SSHKeyWatcher) Tick(ctx context.Context) error {
	now := w.Now()
	if !w.loaded {
		w.loaded = true
		if b, err := os.ReadFile(w.Env.sshKeyChangesSaved()); err == nil {
			_ = json.Unmarshal(b, &w.changes)
		}
	}
	scan := w.Scan
	if scan == nil {
		scan = w.Env.sshKeysScan
	}
	r, err := scan(ctx)
	if err != nil {
		return err
	}
	var known sshKnown
	first := true
	if b, err := os.ReadFile(w.Env.sshKeysKnownFile()); err == nil && json.Unmarshal(b, &known) == nil && known.Accounts != nil {
		first = false
	}
	prevAt, _ := time.Parse(time.RFC3339, known.At)
	next := sshKnown{At: now.UTC().Format(time.RFC3339), Accounts: map[string][]sshKeyInfo{}}
	found := now.UTC().Format(time.RFC3339)
	var fresh []SSHKeyChange
	add := func(user, action, at string, k sshKeyInfo) {
		fresh = append(fresh, SSHKeyChange{ID: fileAlertID(user, action, k.Fingerprint, at), Found: found, At: at, User: user,
			Action: action, Fingerprint: k.Fingerprint, Type: k.Type, Comment: k.Comment})
	}
	// When it changed: the key file's change time when it fits between the two checks, else now.
	when := func(changed string) string {
		t, err := time.Parse(time.RFC3339, changed)
		if err != nil || t.After(now) || (!prevAt.IsZero() && t.Before(prevAt.Add(-time.Minute))) {
			return found
		}
		return t.UTC().Format(time.RFC3339)
	}
	scanned := map[string]bool{}
	for _, a := range r.Accounts {
		if !sshNameRe.MatchString(a.User) || strings.HasPrefix(a.User, "app-") {
			continue
		}
		scanned[a.User] = true
		old, had := known.Accounts[a.User]
		if a.Unreadable {
			// Keep the last list: a read error must not look like a removed key.
			if had {
				next.Accounts[a.User] = old
			}
			continue
		}
		next.Accounts[a.User] = a.Keys
		if first {
			continue
		}
		at := when(a.Changed)
		for _, k := range a.Keys {
			if !slices.ContainsFunc(old, func(o sshKeyInfo) bool { return o.Fingerprint == k.Fingerprint }) {
				add(a.User, SSHKeyAdded, at, k)
			}
		}
		for _, o := range old {
			if !slices.ContainsFunc(a.Keys, func(k sshKeyInfo) bool { return k.Fingerprint == o.Fingerprint }) {
				add(a.User, SSHKeyRemoved, at, o)
			}
		}
	}
	// An account that is gone (deleted, or no longer a login account) took its keys with it. When the
	// list stopped early, the rest is unknown: keep it.
	for user, keys := range known.Accounts {
		if scanned[user] {
			continue
		}
		if !r.Complete {
			next.Accounts[user] = keys
			continue
		}
		for _, k := range keys {
			add(user, SSHKeyRemoved, found, k)
		}
	}
	if len(fresh) > sshKeyChangesPerTick {
		fresh = fresh[:sshKeyChangesPerTick]
	}
	seen := map[string]bool{}
	for _, c := range w.changes {
		seen[c.ID] = true
	}
	for _, c := range fresh {
		if !seen[c.ID] {
			seen[c.ID] = true
			w.changes = append(w.changes, c)
		}
	}
	// Keep a day of changes, at most sshKeyChangesMax, newest last.
	cut := now.Add(-sshKeyChangesKeep).UTC().Format(time.RFC3339)
	keep := w.changes[:0]
	for _, c := range w.changes {
		if c.Found >= cut {
			keep = append(keep, c)
		}
	}
	if len(keep) > sshKeyChangesMax {
		keep = keep[len(keep)-sshKeyChangesMax:]
	}
	w.changes = keep
	kb, _ := json.Marshal(next)
	if err := writeAtomic(w.Env.sshKeysKnownFile(), string(kb), 0o600); err != nil {
		return err
	}
	list := w.changes
	if list == nil {
		list = []SSHKeyChange{}
	}
	b, _ := json.Marshal(list)
	if err := writeAtomic(w.Env.sshKeyChangesSaved(), string(b), 0o600); err != nil {
		return err
	}
	if w.Out == "" {
		return nil
	}
	return writeForAgent(w.Out, w.GID, b)
}

// ReadSSHKeyChanges is the agent's side: changes found in the last few minutes; nothing if the file is
// missing or damaged. ServerNest ignores ones it has seen.
func ReadSSHKeyChanges(path string, now time.Time, within time.Duration) []SSHKeyChange {
	st, err := os.Stat(path)
	if err != nil || st.Size() > 1<<20 {
		return nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- fixed path from the agent's own flags
	if err != nil {
		return nil
	}
	var all []SSHKeyChange
	if json.Unmarshal(b, &all) != nil {
		return nil
	}
	cut := now.Add(-within).UTC().Format(time.RFC3339)
	var out []SSHKeyChange
	for _, c := range all {
		if c.Found >= cut {
			out = append(out, c)
		}
	}
	return out
}

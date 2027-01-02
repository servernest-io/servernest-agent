// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"servernest.io/agent/internal/ops"
)

// SFTP access per app: developers log in as the app's Linux user with an SSH key.
//
// Every ServerNest app user is limited by one sshd drop-in, whether SFTP is used
// or not: SFTP only (no shell, no forwarding), locked inside /srv/apps, keys only,
// and keys read from a root-owned file, so code running as the app (PHP) can never
// add a key for itself. An owner or admin can turn on a real shell per app (shell.go);
// the rest of these limits stay.

const (
	sshdDropIn   = "/etc/ssh/sshd_config.d/60-servernest-apps.conf"
	sftpKeysDir  = "/etc/servernest-sftp/keys"
	sftpMaxKeys  = 20
	sftpMaxLogin = 50
)

type sftpKey struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Type        string `json:"type"`
	Bits        int    `json:"bits,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"` // "type base64", no options or comment
	AddedBy     string `json:"added_by,omitempty"`
	AddedAt     string `json:"added_at"`
}

type appSFTP struct {
	Keys []sftpKey `json:"keys"`
}

var (
	sftpKeyIDRe = regexp.MustCompile(`^[a-z0-9]{10,40}$`)
	sftpLoginRe = regexp.MustCompile(`^(Accepted publickey|Failed publickey|Connection closed by authenticating user|Disconnected from authenticating user|Invalid user)(?: for)? (app-[a-z0-9-]+) (?:from )?([0-9a-fA-F:.]+) port \d+(?: ssh2: \S+ (SHA256:[A-Za-z0-9+/]+))?`)
)

func sftpKeyFile(user string) string { return filepath.Join(sftpKeysDir, user) }

// SFTPActions returns the SFTP handlers.
func SFTPActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.sftp.key.add":    e.sftpKeyAdd,
		"app.sftp.key.remove": e.sftpKeyRemove,
		"app.sftp.status":     e.sftpStatus,
		"app.shell.enable":    e.shellEnable,
		"app.shell.disable":   e.shellDisable,
	}
}

func (e *AppEnv) hasSSHD() bool {
	_, err := os.Stat(e.path("/usr/sbin/sshd"))
	return err == nil
}

// parseSSHKey checks one public key in authorized_keys format and returns it without options or comment.
func parseSSHKey(s string) (sftpKey, error) {
	var k sftpKey
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 16384 || strings.ContainsAny(s, "\r\n") {
		return k, errors.New("paste one public key on a single line (it starts with ssh-ed25519, ecdsa-sha2 or ssh-rsa)")
	}
	if strings.Contains(s, "PRIVATE KEY") {
		return k, errors.New("that is a private key. Never share it: paste the public key (the .pub file) instead")
	}
	pk, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(rest) > 0 {
		return k, errors.New("that does not look like an SSH public key (it starts with ssh-ed25519, ecdsa-sha2 or ssh-rsa)")
	}
	if len(opts) > 0 {
		return k, errors.New("remove the options in front of the key; ServerNest sets the safe ones itself")
	}
	switch pk.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256:
	case ssh.KeyAlgoRSA:
		ck, ok := pk.(ssh.CryptoPublicKey)
		if !ok {
			return k, errors.New("unreadable RSA key")
		}
		rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		if !ok {
			return k, errors.New("unreadable RSA key")
		}
		k.Bits = rk.N.BitLen()
		if k.Bits < 2048 {
			return k, fmt.Errorf("this RSA key has only %d bits; use at least 2048, or better an ed25519 key (ssh-keygen -t ed25519)", k.Bits)
		}
	default:
		return k, errors.New("this key type is not allowed; use an ed25519 key (ssh-keygen -t ed25519), ECDSA or RSA")
	}
	k.Type = pk.Type()
	k.Fingerprint = ssh.FingerprintSHA256(pk)
	k.Key = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	return k, nil
}

func cleanLabel(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len([]rune(s)) > 60 {
		return "", errors.New("give the key a name of 1 to 60 characters (for example \"Anna's laptop\")")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", errors.New("the key name has invalid characters")
		}
	}
	return s, nil
}

func (e *AppEnv) sftpKeyAdd(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name    string `json:"name"`
		ID      string `json:"id"`
		Label   string `json:"label"`
		Key     string `json:"key"`
		AddedBy string `json:"added_by"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) || !sftpKeyIDRe.MatchString(p.ID) {
		return nil, errors.New("unknown app or key")
	}
	label, err := cleanLabel(p.Label)
	if err != nil {
		return nil, err
	}
	k, err := parseSSHKey(p.Key)
	if err != nil {
		return nil, err
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	if !e.hasSSHD() {
		return nil, errors.New("this server has no SSH server (openssh-server). Install it first")
	}
	next := rec
	next.SFTP = &appSFTP{}
	if rec.SFTP != nil {
		next.SFTP.Keys = append(next.SFTP.Keys, rec.SFTP.Keys...)
	}
	for _, old := range next.SFTP.Keys {
		if old.Fingerprint == k.Fingerprint {
			return nil, fmt.Errorf("this key is already added as %q", old.Label)
		}
		if old.ID == p.ID {
			return nil, errors.New("a key with this id already exists")
		}
	}
	if len(next.SFTP.Keys) >= sftpMaxKeys {
		return nil, fmt.Errorf("an app can have at most %d keys; remove one first", sftpMaxKeys)
	}
	k.ID, k.Label, k.AddedBy, k.AddedAt = p.ID, label, clip(strings.TrimSpace(p.AddedBy), 120), time.Now().UTC().Format(time.RFC3339)
	next.SFTP.Keys = append(next.SFTP.Keys, k)
	if err := e.writeSFTPKeys(next); err != nil {
		return nil, err
	}
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	if err := e.writeSSHConfig(ctx); err != nil {
		_ = e.writeSFTPKeys(rec) // back to the old keys
		_ = e.saveApp(rec)
		return nil, err
	}
	return e.sftpInfo(ctx, next, false), nil
}

func (e *AppEnv) sftpKeyRemove(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) || !sftpKeyIDRe.MatchString(p.ID) {
		return nil, errors.New("unknown app or key")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	next := rec
	next.SFTP = &appSFTP{Keys: []sftpKey{}}
	if rec.SFTP != nil {
		for _, k := range rec.SFTP.Keys {
			if k.ID != p.ID {
				next.SFTP.Keys = append(next.SFTP.Keys, k)
			}
		}
	}
	if len(next.SFTP.Keys) == 0 {
		next.SFTP = nil
	}
	// The key file goes first: from this moment the key no longer logs in.
	if err := e.writeSFTPKeys(next); err != nil {
		return nil, err
	}
	if err := e.saveApp(next); err != nil {
		return nil, err
	}
	e.endSFTPSessions(ctx, rec.SystemUser)
	if rec.Shell {
		e.endShell(ctx, rec.SystemUser) // whoever held the key may have left programs running
	}
	if e.hasSSHD() {
		if err := e.writeSSHConfig(ctx); err != nil {
			return nil, err
		}
	}
	return e.sftpInfo(ctx, next, false), nil
}

func (e *AppEnv) sftpStatus(ctx context.Context, op *ops.Operation) (any, error) {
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
	if e.hasSSHD() {
		// Also puts the limits in place for apps made before this feature.
		if err := e.writeSSHConfig(ctx); err != nil {
			return nil, err
		}
	}
	return e.sftpInfo(ctx, rec, true), nil
}

// endSFTPSessions disconnects the app user's open SSH sessions (after a key is removed).
func (e *AppEnv) endSFTPSessions(ctx context.Context, user string) {
	if !strings.HasPrefix(user, "app-") {
		return
	}
	_, _ = e.Run(ctx, "loginctl", "terminate-user", user) // ends the whole login, on servers that have logind
	names := []string{"sshd-session", "sshd"}             // OpenSSH 9.8+ and older
	parents := e.sessionProcesses(ctx, user, names)
	if len(parents) > 0 { // a running command would otherwise outlive its connection
		_, _ = e.Run(ctx, "pkill", "-KILL", "-P", strings.Join(parents, ","))
	}
	for _, name := range names {
		_, _ = e.Run(ctx, "pkill", "-KILL", "-u", user, "-x", name)
	}
}

// sessionProcesses lists the user's SSH processes and everything started from
// them. PHP-FPM and jobs are not started from SSH, so they are never included.
func (e *AppEnv) sessionProcesses(ctx context.Context, user string, names []string) []string {
	var found []string
	for _, name := range names {
		out, _ := e.Run(ctx, "pgrep", "-u", user, "-x", name)
		found = append(found, strings.Fields(out)...)
	}
	seen := map[string]bool{}
	for i := 0; i < len(found) && len(found) < 500; i++ {
		if seen[found[i]] {
			continue
		}
		seen[found[i]] = true
		out, _ := e.Run(ctx, "pgrep", "-P", found[i])
		found = append(found, strings.Fields(out)...)
	}
	all := make([]string, 0, len(seen))
	for p := range seen {
		all = append(all, p)
	}
	sort.Strings(all)
	return all
}

// writeSFTPKeys writes the app's root-owned key file, or removes it when there are no keys.
func (e *AppEnv) writeSFTPKeys(rec appRecord) error {
	f := e.path(sftpKeyFile(rec.SystemUser))
	if rec.SFTP == nil || len(rec.SFTP.Keys) == 0 {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	for _, d := range []string{filepath.Dir(sftpKeysDir), sftpKeysDir} {
		if err := os.MkdirAll(e.path(d), 0o755); err != nil {
			return err
		}
		if err := os.Chmod(e.path(d), 0o755); err != nil {
			return err
		}
	}
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Changes here are overwritten.\n")
	// "restrict" turns off forwarding, terminals and rc files for this key, on top of the sshd limits.
	// With shell access on, "pty" gives back the terminal and nothing else.
	opts := "restrict"
	if rec.Shell {
		opts = "restrict,pty"
	}
	for _, k := range rec.SFTP.Keys {
		fmt.Fprintf(&b, "%s %s sn:%s\n", opts, k.Key, k.ID)
	}
	return writeAtomic(f, b.String(), 0o644)
}

// allApps lists the apps ServerNest made on this server.
func (e *AppEnv) allApps() []appRecord {
	files, _ := filepath.Glob(filepath.Join(e.StateDir, "apps", "*.json"))
	var out []appRecord
	for _, f := range files {
		var r appRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil && appNameRe.MatchString(r.Name) && r.SystemUser == appUser(r.Name) && proxyRecordOK(r) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sshConfig(apps []appRecord) string {
	if len(apps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Changes here are overwritten.\n")
	b.WriteString("# ServerNest app users may only use SFTP, inside /srv/apps, with keys that ServerNest manages,\n")
	b.WriteString("# unless shell access was turned on for that app.\n")
	users := make([]string, 0, len(apps))
	for _, a := range apps {
		users = append(users, a.SystemUser)
		// sshd uses the first value it finds, so the per-app values come before the shared block.
		// A shell app overrides only these three; keys, passwords and forwarding stay as the shared block sets them.
		if a.Shell {
			fmt.Fprintf(&b, "Match User %s\n\tForceCommand none\n\tChrootDirectory none\n\tPermitTTY yes\n", a.SystemUser)
		} else if a.SFTP != nil && len(a.SFTP.Keys) > 0 {
			fmt.Fprintf(&b, "Match User %s\n\tForceCommand internal-sftp -u 0027 -d /%s\n", a.SystemUser, a.Name)
		}
	}
	fmt.Fprintf(&b, "Match User %s\n", strings.Join(users, ","))
	for _, l := range []string{
		"AuthorizedKeysFile " + sftpKeysDir + "/%u",
		"AuthorizedKeysCommand none",
		"AuthorizedPrincipalsFile none",
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"HostbasedAuthentication no",
		"ChrootDirectory " + appsDir,
		"ForceCommand internal-sftp -u 0027",
		"AllowTcpForwarding no",
		"AllowStreamLocalForwarding no",
		"AllowAgentForwarding no",
		"X11Forwarding no",
		"PermitTunnel no",
		"PermitTTY no",
		"PermitUserRC no",
		"GatewayPorts no",
		"MaxAuthTries 3",
		"MaxSessions 4",
	} {
		b.WriteString("\t" + l + "\n")
	}
	return b.String()
}

// writeSSHConfig rewrites the sshd drop-in for all apps, checks it with sshd -t and reloads sshd.
// If sshd rejects it, the old file is put back, so SSH logins for everyone keep working.
// ensureHostKeys makes the SSH server's own keys when there are none yet. sshd
// makes them on its first start, so a server where OpenSSH was installed but
// never started has none, and every sshd check fails until they exist.
func (e *AppEnv) ensureHostKeys(ctx context.Context) error {
	if keys, _ := filepath.Glob(e.path("/etc/ssh/ssh_host_*_key")); len(keys) > 0 {
		return nil
	}
	if out, err := e.Run(ctx, "ssh-keygen", "-A"); err != nil {
		return fmt.Errorf("could not create the SSH server's keys: %s", lastLine(out, err))
	}
	// New files get the folder's SELinux label; sshd may only read its key label.
	if rhelLayout && e.selinuxOn(ctx) {
		if out, err := e.Run(ctx, "restorecon", "-R", "/etc/ssh"); err != nil {
			return fmt.Errorf("could not set the SELinux label: %s", lastLine(out, err))
		}
	}
	return nil
}

func (e *AppEnv) writeSSHConfig(ctx context.Context) error {
	if !e.hasSSHD() {
		return nil
	}
	// The chroot folder must be root-owned and not writable by others; 0711 also hides the list of apps.
	if err := os.MkdirAll(e.path(appsDir), 0o711); err != nil {
		return err
	}
	if err := os.Chmod(e.path(appsDir), 0o711); err != nil {
		return err
	}
	conf := sshConfig(e.allApps())
	path := e.path(sshdDropIn)
	old, readErr := os.ReadFile(path)
	if readErr == nil && string(old) == conf {
		return nil
	}
	if conf == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := writeAtomic(path, conf, 0o644); err != nil {
			return err
		}
	}
	if err := e.ensureHostKeys(ctx); err != nil {
		return err
	}
	if out, err := e.Run(ctx, "sshd", "-t"); err != nil {
		if readErr == nil {
			_ = writeAtomic(path, string(old), 0o644)
		} else {
			_ = os.Remove(path)
		}
		return fmt.Errorf("the SSH server rejected the new settings, nothing was changed: %s", lastLine(out, err))
	}
	// Ubuntu may start sshd only on the first connection (ssh.socket); then there is nothing to reload.
	if out, err := e.Run(ctx, "systemctl", "try-reload-or-restart", sshService); err != nil {
		return fmt.Errorf("could not reload the SSH server: %s", lastLine(out, err))
	}
	return nil
}

func (e *AppEnv) runLarge(ctx context.Context, name string, args ...string) (string, error) {
	if e.RunLarge != nil {
		return e.RunLarge(ctx, name, args...)
	}
	return e.Run(ctx, name, args...)
}

// sftpSSHPort reads the port sshd listens on (22 unless changed).
func (e *AppEnv) sftpSSHPort(ctx context.Context) int {
	out, err := e.runLarge(ctx, "sshd", "-T")
	if err != nil {
		return 22
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "port" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 && n < 65536 {
				return n
			}
		}
	}
	return 22
}

// hostKeys returns the server's SSH host key fingerprints, so a developer can check them on the first connection.
func (e *AppEnv) hostKeys() []map[string]string {
	var out []map[string]string
	for _, t := range []string{"ed25519", "ecdsa", "rsa"} {
		b, err := os.ReadFile(e.path("/etc/ssh/ssh_host_" + t + "_key.pub"))
		if err != nil || len(b) > 16384 {
			continue
		}
		if pk, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
			out = append(out, map[string]string{"type": pk.Type(), "fingerprint": ssh.FingerprintSHA256(pk)})
		}
	}
	return out
}

type sftpLogin struct {
	At  string `json:"at"`
	IP  string `json:"ip"`
	OK  bool   `json:"ok"`
	Key string `json:"key,omitempty"` // the key's name, when known
}

// sftpLogins reads the last 30 days of SSH logins for the app user from the journal.
func (e *AppEnv) sftpLogins(ctx context.Context, rec appRecord) []sftpLogin {
	args := []string{"-q", "--no-pager", "-o", "json", "--output-fields=MESSAGE", "--since", "-30 days", "-n", "2000",
		"SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sshd-session"}
	out, err := e.runLarge(ctx, "journalctl", append(args, "-g", rec.SystemUser+" ")...)
	if err != nil { // journalctl without pattern support
		if out, err = e.runLarge(ctx, "journalctl", args...); err != nil {
			return nil
		}
	}
	names := map[string]string{}
	if rec.SFTP != nil {
		for _, k := range rec.SFTP.Keys {
			names[k.Fingerprint] = k.Label
		}
	}
	var logins []sftpLogin
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var j struct {
			Msg json.RawMessage `json:"MESSAGE"`
			TS  string          `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(sc.Bytes(), &j) != nil {
			continue
		}
		var msg string
		if json.Unmarshal(j.Msg, &msg) != nil {
			continue
		}
		m := sftpLoginRe.FindStringSubmatch(msg)
		if m == nil || m[2] != rec.SystemUser {
			continue
		}
		us, err := strconv.ParseInt(j.TS, 10, 64)
		if err != nil {
			continue
		}
		l := sftpLogin{At: time.UnixMicro(us).UTC().Format(time.RFC3339), IP: m[3], OK: m[1] == "Accepted publickey"}
		if l.OK {
			if n, ok := names[m[4]]; ok {
				l.Key = n
			} else {
				l.Key = "a key that was removed"
			}
		}
		logins = append(logins, l)
	}
	// Newest first. journalctl's order differs between versions and options, so sort here.
	sort.SliceStable(logins, func(i, j int) bool { return logins[i].At > logins[j].At })
	if len(logins) > sftpMaxLogin {
		logins = logins[:sftpMaxLogin]
	}
	return logins
}

func (e *AppEnv) sftpInfo(ctx context.Context, rec appRecord, withLogins bool) map[string]any {
	keys := []map[string]any{}
	if rec.SFTP != nil {
		for _, k := range rec.SFTP.Keys {
			keys = append(keys, map[string]any{"id": k.ID, "label": k.Label, "type": k.Type, "bits": k.Bits,
				"fingerprint": k.Fingerprint, "added_by": k.AddedBy, "added_at": k.AddedAt})
		}
	}
	m := map[string]any{"name": rec.Name, "user": rec.SystemUser, "folder": "/" + rec.Name, "keys": keys,
		"ssh_server": e.hasSSHD(), "shell": rec.Shell}
	if e.hasSSHD() {
		m["port"] = e.sftpSSHPort(ctx)
		m["host_keys"] = e.hostKeys()
	}
	if withLogins {
		logins := e.sftpLogins(ctx, rec)
		if logins == nil {
			logins = []sftpLogin{}
		}
		m["logins"] = logins
	}
	return m
}

// removeSFTP deletes the app's keys and disconnects its sessions (when the app is deleted).
// The sshd drop-in is rewritten after the app's record is gone.
func (e *AppEnv) removeSFTP(ctx context.Context, rec appRecord) {
	_ = os.Remove(e.path(sftpKeyFile(rec.SystemUser)))
	e.endSFTPSessions(ctx, rec.SystemUser)
	if rec.Shell {
		e.endShell(ctx, rec.SystemUser)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// SSH hardening: turn off password logins and root logins, separately.
//
// ServerNest writes one sshd_config.d file with an early name, because sshd
// keeps the first value it reads for each setting. It is only used when sshd
// itself (sshd -T) reports the wanted value afterwards.
//
// Lockout safety, in order:
//  1. A change is refused unless an account can still log in afterwards:
//     passwords off needs a real login account with an authorized key; root off
//     needs a non-root account with a key and full sudo. A root key alone does
//     not count for root off. App (SFTP) accounts never count, so app keys keep
//     working but are no proof that the owner can still get in.
//  2. The owner must tick that they have tested their key. The agent cannot
//     prove a key works, because only the owner has the private half.
//  3. The undo is armed before any file changes: a root systemd timer restores
//     the previous file unless the agent confirms in time that the gateway is
//     reachable and sshd still answers on its port. The helper also undoes at
//     start-up, so a restart during the check puts the old file back.
//  4. sshd -t runs before every reload, and only a reload is used, so open
//     sessions (including the one the owner may be using) are never dropped.

// Our settings file. sshd uses the first value it reads, so on Rocky it must sort before 01-permitrootlogin.conf.
var sshHardenConf = "/etc/ssh/sshd_config.d/01-servernest-hardening.conf"

const (
	sshMainConf       = "/etc/ssh/sshd_config"
	sshVendorConf     = "/usr/etc/ssh/sshd_config" // openSUSE: used when /etc has no sshd_config
	sshDropDir        = "/etc/ssh/sshd_config.d"
	sshUndoUnit       = "servernest-ssh-undo"
	sshConfirmSeconds = 90
	sshMaxAccounts    = 64
	sshMaxKeyFile     = 256 << 10
)

// Agent subcommands.
const (
	SSHUndoArg     = "ssh-undo"
	SSHAccountsArg = "ssh-accounts"
)

var (
	sshNameRe    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	sshSudoAllRe = regexp.MustCompile(`(?m)^\s*\(ALL(?:\s*:\s*ALL)?\)\s+((?:[A-Z_]+:\s*)*)ALL\s*$`)
	sshManaged   = []string{"passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication", "permitrootlogin"}
)

type sshSettings struct {
	DisablePassword bool `json:"disable_password"`
	DisableRoot     bool `json:"disable_root"`
}

// sshConfig builds the drop-in from the two choices. Empty means no file at all.
func sshHardenConfig(s sshSettings) string {
	if !s.DisablePassword && !s.DisableRoot {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Changes here are overwritten.\n")
	b.WriteString("# sshd uses the first value it reads, so this file has an early name on purpose.\n")
	if s.DisablePassword {
		// Keyboard-interactive is the other way passwords reach PAM.
		b.WriteString("PasswordAuthentication no\nKbdInteractiveAuthentication no\n")
	}
	if s.DisableRoot {
		b.WriteString("PermitRootLogin no\n")
	}
	return b.String()
}

// sshEffective is `sshd -T`: lowercase names, one line per value.
type sshEffective map[string][]string

func sshParseT(out string) sshEffective {
	eff := sshEffective{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok && k != "" {
			eff[strings.ToLower(k)] = append(eff[strings.ToLower(k)], strings.TrimSpace(v))
		}
	}
	return eff
}

func (s sshEffective) one(k string) string {
	if v := s[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s sshEffective) passwordOn() bool {
	return s.one("passwordauthentication") == "yes" || s.one("kbdinteractiveauthentication") == "yes"
}

// sshIncludeState looks at sshd_config: is the drop-in folder included, and which managed values come before it?
func sshIncludeState(main string) (included bool, before []string) {
	for _, l := range strings.Split(main, "\n") {
		f := strings.Fields(strings.ReplaceAll(l, "\t", " "))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		kw := strings.ToLower(f[0])
		if kw == "match" {
			return false, before
		}
		if kw == "include" && len(f) >= 2 {
			for _, inc := range f[1:] {
				inc = strings.Trim(inc, `"`)
				if inc == "/etc/ssh/sshd_config.d/*.conf" || inc == "sshd_config.d/*.conf" {
					return true, before
				}
			}
			continue
		}
		if slices.Contains(sshManaged, kw) {
			before = append(before, f[0])
		}
	}
	return false, before
}

// sshMainFile is the main sshd config that sshd reads. openSUSE ships it in /usr/etc
// and only uses /etc/ssh/sshd_config when the admin creates one.
func (e *AppEnv) sshMainFile() string {
	if _, err := os.Stat(e.path(sshMainConf)); err != nil && errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(e.path(sshVendorConf)); err == nil {
			return e.path(sshVendorConf)
		}
	}
	return e.path(sshMainConf)
}

// sshEarlierFiles lists drop-ins sorted before ours that set a managed value; those would win over ours.
func (e *AppEnv) sshEarlierFiles() []string {
	var out []string
	files, _ := filepath.Glob(e.path(filepath.Join(sshDropDir, "*.conf")))
	slices.Sort(files)
	for _, f := range files {
		if filepath.Base(f) >= filepath.Base(sshHardenConf) {
			break
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			fl := strings.Fields(l)
			if len(fl) > 0 && slices.Contains(sshManaged, strings.ToLower(fl[0])) {
				out = append(out, filepath.Base(f))
				break
			}
		}
	}
	return out
}

// sshAccount is one account that could be a login. Name, HasKey and Sudo may leave the server; the rest is for the checks.
type sshAccount struct {
	Name           string   `json:"name"`
	UID            int      `json:"uid"`
	HasKey         bool     `json:"has_key"`
	Sudo           bool     `json:"sudo"`
	SudoNoPassword bool     `json:"sudo_nopasswd"`
	PasswordUsable bool     `json:"password_usable"`
	Locked         bool     `json:"locked"`
	Groups         []string `json:"groups"`
}

type sshScan struct {
	Accounts []sshAccount `json:"accounts"`
}

func sshShellUsable(shell string) bool {
	if shell == "" {
		return true
	}
	switch filepath.Base(shell) {
	case "nologin", "false", "sync", "halt", "shutdown":
		return false
	}
	return true
}

// sshExpandKeyPath turns an AuthorizedKeysFile token into a path, or "" when it can't be read as one.
func sshExpandKeyPath(tok, name, home string, uid int) string {
	if tok == "none" {
		return ""
	}
	r := strings.NewReplacer("%%", "%", "%h", home, "%u", name, "%U", strconv.Itoa(uid))
	p := r.Replace(tok)
	if strings.Contains(p, "%") {
		return "" // a token we don't expand: don't guess a path
	}
	if !strings.HasPrefix(p, "/") {
		p = home + "/" + p
	}
	return filepath.Clean(p)
}

// sshSafePerms is sshd's StrictModes check: a key file that sshd would ignore does not count.
func (e *AppEnv) sshSafePerms(file, home string, uid int) bool {
	check := func(p string) bool {
		st, err := os.Stat(e.path(p))
		if err != nil {
			return false
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		return ok && st.Mode().Perm()&0o022 == 0 && (int(s.Uid) == uid || s.Uid == 0)
	}
	if !check(file) {
		return false
	}
	if !strings.HasPrefix(file, home+"/") {
		return true
	}
	for dir := filepath.Dir(file); len(dir) >= len(home); dir = filepath.Dir(dir) {
		if !check(dir) {
			return false
		}
		if dir == home {
			break
		}
	}
	return true
}

// sshHasKey reports whether one of the files holds a usable plain key. Keys with options (a forced
// command, a from= limit) don't count, because they may not give a login at all.
func (e *AppEnv) sshHasKey(tokens []string, name, home string, uid int, strict bool) bool {
	for _, tok := range tokens {
		for _, t := range strings.Fields(tok) {
			p := sshExpandKeyPath(t, name, home, uid)
			if p == "" {
				continue
			}
			st, err := os.Stat(e.path(p))
			if err != nil || !st.Mode().IsRegular() || (strict && !e.sshSafePerms(p, home, uid)) {
				continue
			}
			f, err := os.Open(e.path(p))
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(&sizeLimit{r: f, left: sshMaxKeyFile})
			sc.Buffer(make([]byte, 64<<10), 64<<10)
			found := false
			for sc.Scan() {
				l := strings.TrimSpace(sc.Text())
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				if _, err := parseSSHKey(l); err == nil {
					found = true
					break
				}
			}
			f.Close()
			if found {
				return true
			}
		}
	}
	return false
}

type sizeLimit struct {
	r interface {
		Read([]byte) (int, error)
	}
	left int
}

func (s *sizeLimit) Read(p []byte) (int, error) {
	if s.left <= 0 {
		return 0, errors.New("too large")
	}
	if len(p) > s.left {
		p = p[:s.left]
	}
	n, err := s.r.Read(p)
	s.left -= n
	return n, err
}

// sshParseSudo reads `sudo -l -U user`. Only ALL commands count: a user allowed one tool is not an admin.
func sshParseSudo(out string) (sudo, noPassword bool) {
	for _, m := range sshSudoAllRe.FindAllStringSubmatch(out, -1) {
		sudo = true
		if strings.Contains(m[1], "NOPASSWD") {
			noPassword = true
		}
	}
	return sudo, noPassword
}

// ScanSSHAccounts reads local accounts, keys and sudo rights. It runs in a separate root unit,
// because the helper's own sandbox (ProtectHome) can't see home folders.
func (e *AppEnv) ScanSSHAccounts(ctx context.Context) (sshScan, error) {
	res := sshScan{Accounts: []sshAccount{}}
	tOut, err := e.runLarge(ctx, "sshd", "-T")
	if err != nil {
		return res, errors.New("could not read the SSH settings")
	}
	eff := sshParseT(tOut)
	strict := eff.one("strictmodes") != "no"
	keyFiles := eff["authorizedkeysfile"]
	if len(keyFiles) == 0 {
		keyFiles = []string{".ssh/authorized_keys .ssh/authorized_keys2"}
	}
	shadow := map[string][]string{}
	if b, err := os.ReadFile(e.path("/etc/shadow")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Split(l, ":"); len(f) >= 8 {
				shadow[f[0]] = f
			}
		}
	}
	groups := map[string][]string{}
	gidNames := map[string]string{}
	if b, err := os.ReadFile(e.path("/etc/group")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Split(l, ":"); len(f) >= 4 {
				gidNames[f[2]] = f[0]
				for _, m := range strings.Split(f[3], ",") {
					if m != "" {
						groups[m] = append(groups[m], f[0])
					}
				}
			}
		}
	}
	b, err := os.ReadFile(e.path("/etc/passwd"))
	if err != nil {
		return res, errors.New("could not read the accounts on this server")
	}
	today := int(time.Now().Unix() / 86400)
	sudoChecks := 0
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 || !sshNameRe.MatchString(f[0]) {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || !filepath.IsAbs(f[5]) {
			continue
		}
		// Only real logins. App accounts are for SFTP and are never proof the owner can still get in.
		if (uid != 0 && (uid < 1000 || uid >= 65534)) || strings.HasPrefix(f[0], "app-") || !sshShellUsable(f[6]) {
			continue
		}
		if len(res.Accounts) >= sshMaxAccounts {
			break
		}
		a := sshAccount{Name: f[0], UID: uid, Groups: append([]string{}, groups[f[0]]...)}
		if g, ok := gidNames[f[3]]; ok && !slices.Contains(a.Groups, g) {
			a.Groups = append(a.Groups, g)
		}
		if sh, ok := shadow[f[0]]; ok {
			a.Locked = strings.HasPrefix(sh[1], "!") || strings.HasPrefix(sh[1], "*")
			a.PasswordUsable = !a.Locked && sh[1] != "" && sh[1] != "x"
			if exp, err := strconv.Atoi(sh[7]); err == nil && exp > 0 && exp <= today {
				continue // expired accounts can't log in at all
			}
		}
		a.HasKey = e.sshHasKey(keyFiles, f[0], f[5], uid, strict)
		if a.HasKey && uid != 0 && sudoChecks < 20 {
			sudoChecks++
			if out, _ := e.Run(ctx, "sudo", "-n", "-l", "-U", f[0]); out != "" {
				a.Sudo, a.SudoNoPassword = sshParseSudo(out)
			}
		}
		res.Accounts = append(res.Accounts, a)
	}
	return res, nil
}

// sshAccounts runs the scan outside the helper's sandbox.
func (e *AppEnv) sshAccounts(ctx context.Context) (sshScan, error) {
	var r sshScan
	if err := e.rootScan(ctx, "ServerNest: check which accounts can log in over SSH", SSHAccountsArg, "/run/servernest-helper/ssh-accounts.out", nil, &r); err != nil {
		return r, fmt.Errorf("could not check the accounts on this server: %w", err)
	}
	return r, nil
}

// rootScan runs this program with arg in a short root unit outside the helper's sandbox (which can't
// see home folders), and reads the one JSON line it prints into v.
func (e *AppEnv) rootScan(ctx context.Context, desc, arg, resultFile string, props []string, v any) error {
	args := []string{"--wait", "--quiet", "--collect", "--service-type=exec",
		"--description=" + desc, "--property=ProtectSystem=strict", "--property=PrivateTmp=yes",
		"--property=RuntimeMaxSec=60"}
	for _, p := range props {
		args = append(args, "--property="+p)
	}
	// On Rocky, systemd-run --pipe fails when started from a service, so the result goes through a file.
	if rhelLayout {
		args = append(args, "--property=StandardOutput=truncate:"+resultFile)
		defer os.Remove(e.path(resultFile))
	} else {
		args = append([]string{"--pipe"}, args...)
	}
	out, err := e.runLarge(ctx, "systemd-run", append(args, e.self(), arg)...)
	if err == nil && rhelLayout {
		b, readErr := os.ReadFile(e.path(resultFile))
		if readErr != nil {
			return readErr
		}
		out = string(b)
	}
	if err != nil {
		return errors.New(lastLine(out, err))
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "{") && json.Unmarshal([]byte(l), v) == nil {
			return nil
		}
	}
	return errors.New("no result")
}

func sshMatchList(list []string, name string, groups []string, isGroup bool) bool {
	for _, entry := range list {
		for _, pat := range strings.Fields(entry) {
			user, host, hasHost := strings.Cut(pat, "@")
			candidates := []string{name}
			if isGroup {
				candidates = groups
			}
			for _, c := range candidates {
				if ok, _ := path.Match(user, c); ok && (!hasHost || host == "*") {
					return true
				}
			}
		}
	}
	return false
}

// sshAccountAllowed applies AllowUsers, DenyUsers, AllowGroups and DenyGroups.
func sshAccountAllowed(a sshAccount, eff sshEffective) bool {
	deny := func(k string, isGroup bool) bool { return sshMatchList(eff[k], a.Name, a.Groups, isGroup) }
	if deny("denyusers", false) || deny("denygroups", true) {
		return false
	}
	if len(eff["allowusers"]) > 0 && !sshMatchList(eff["allowusers"], a.Name, a.Groups, false) {
		return false
	}
	if len(eff["allowgroups"]) > 0 && !sshMatchList(eff["allowgroups"], a.Name, a.Groups, true) {
		return false
	}
	if eff.one("usepam") == "no" && a.Locked {
		return false
	}
	return true
}

// sshLockoutCheck decides whether the wanted settings leave a way in.
func sshLockoutCheck(want sshSettings, eff sshEffective, accounts []sshAccount) error {
	if !want.DisablePassword && !want.DisableRoot {
		return nil
	}
	if eff.one("pubkeyauthentication") == "no" {
		return errors.New("logins with SSH keys are turned off on this server, so this would lock you out. Nothing was changed")
	}
	if am := eff.one("authenticationmethods"); am != "" && am != "any" {
		keyOnly := false
		for _, m := range strings.Fields(am) {
			if strings.Split(m, ",")[0] == "publickey" && !strings.Contains(m, ",") {
				keyOnly = true
			}
		}
		if !keyOnly {
			return errors.New("this server asks for more than a key to log in, so this could lock you out. Nothing was changed")
		}
	}
	rootKeyOK := false
	if !want.DisableRoot {
		switch eff.one("permitrootlogin") {
		case "yes", "prohibit-password", "without-password":
			rootKeyOK = true
		}
	}
	anyLogin, adminLogin := false, false
	for _, a := range accounts {
		if !a.HasKey || !sshAccountAllowed(a, eff) {
			continue
		}
		if a.Name == "root" {
			if rootKeyOK {
				anyLogin = true
			}
			continue
		}
		anyLogin = true
		if a.Sudo && (a.SudoNoPassword || a.PasswordUsable) {
			adminLogin = true
		}
	}
	if want.DisableRoot && !adminLogin {
		return errors.New("turning off root login would lock you out: no account other than root has both an SSH key and full sudo. Add one and test it first. A key for root does not count. Nothing was changed")
	}
	if want.DisablePassword && !anyLogin {
		return errors.New("turning off password login would lock you out: no login account here has an SSH key (app SFTP keys don't count). Add a key and test it first. Nothing was changed")
	}
	return nil
}

// --- state ------------------------------------------------------------------

type sshPlan struct {
	Operation string      `json:"operation"`
	TokenHash string      `json:"token_hash"`
	Old       string      `json:"old"`
	OldExists bool        `json:"old_exists"`
	Settings  sshSettings `json:"settings"`
	Addrs     []string    `json:"addrs"`
	Deadline  string      `json:"deadline"`
}

func (e *AppEnv) sshDir() string       { return filepath.Join(e.StateDir, "ssh-hardening") }
func (e *AppEnv) sshStateFile() string { return filepath.Join(e.sshDir(), "state.json") }
func (e *AppEnv) sshPlanFile() string  { return filepath.Join(e.sshDir(), "pending.json") }
func (e *AppEnv) sshLastUndo() string  { return filepath.Join(e.sshDir(), "last-undo.json") }

func (e *AppEnv) sshSaved() sshSettings {
	var s sshSettings
	if b, err := os.ReadFile(e.sshStateFile()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func (e *AppEnv) sshSaveState(s sshSettings) error {
	if err := os.MkdirAll(e.sshDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	return writeAtomic(e.sshStateFile(), string(b), 0o600)
}

func (e *AppEnv) sshPlanRead() (*sshPlan, error) {
	b, err := os.ReadFile(e.sshPlanFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p sshPlan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (e *AppEnv) sshWritePlan(p sshPlan) error {
	b, _ := json.Marshal(p)
	return writeAtomic(e.sshPlanFile(), string(b), 0o600)
}

func (e *AppEnv) sshLock() (func(), error) {
	if err := os.MkdirAll(e.sshDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(e.sshDir(), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// sshReload reloads sshd without ever restarting it. On a socket-activated server with no
// sshd running, there is nothing to reload: the next connection reads the new file.
func (e *AppEnv) sshReload(ctx context.Context) error {
	if out, _ := e.Run(ctx, "systemctl", "is-active", sshService); strings.TrimSpace(out) != "active" {
		return nil
	}
	if out, err := e.Run(ctx, "systemctl", "reload", sshService); err != nil {
		return fmt.Errorf("could not reload the SSH server: %s", lastLine(out, err))
	}
	return nil
}

func (e *AppEnv) sshRestoreFile(p *sshPlan) error {
	path := e.path(sshHardenConf)
	if p.OldExists {
		return writeAtomic(path, p.Old, 0o644)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// sshListenAddrs turns sshd -T's addresses into ones this server can connect to.
func sshListenAddrs(eff sshEffective) []string {
	port := eff.one("port")
	if port == "" {
		port = "22"
	}
	var out []string
	add := func(a string) {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, l := range eff["listenaddress"] {
		h, p, err := net.SplitHostPort(strings.Fields(l)[0])
		if err != nil {
			continue
		}
		switch h {
		case "0.0.0.0", "":
			h = "127.0.0.1"
		case "::":
			h = "::1"
		}
		add(net.JoinHostPort(h, p))
	}
	if len(out) == 0 {
		add("127.0.0.1:" + port)
	}
	return out
}

// sshBannerOK connects and reads the SSH greeting.
func (e *AppEnv) sshBannerOK(ctx context.Context, addrs []string) error {
	if e.Dial == nil {
		return errors.New("no connection available")
	}
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1 * time.Second):
			}
		}
		for _, a := range addrs {
			dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			c, err := e.Dial(dctx, "tcp", a)
			cancel()
			if err != nil {
				last = err
				continue
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			c.Close()
			if err == nil && strings.HasPrefix(string(buf[:n]), "SSH-") {
				return nil
			}
			last = errors.New("no SSH greeting")
		}
	}
	return fmt.Errorf("the SSH server did not answer: %v", last)
}

// --- status, set, confirm, undo ---------------------------------------------

func (e *AppEnv) sshStatus(ctx context.Context) map[string]any {
	saved := e.sshSaved()
	res := map[string]any{"installed": e.hasSSHD(), "settings": saved, "password_login": false, "root_login": "",
		"pubkey_login": false, "include_ok": false, "warnings": []string{}, "accounts": []map[string]any{}, "ports": []int{}, "pending": false,
		// Forge and Ploi log in as root: the dashboard warns before root login goes off (servernest.io#569).
		"panel": e.otherPanel()}
	if !e.hasSSHD() {
		return res
	}
	if out, err := e.runLarge(ctx, "sshd", "-T"); err == nil {
		eff := sshParseT(out)
		res["password_login"] = eff.passwordOn()
		res["root_login"] = eff.one("permitrootlogin")
		res["pubkey_login"] = eff.one("pubkeyauthentication") == "yes"
		var ports []int
		for _, p := range eff["port"] {
			if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 && len(ports) < 16 {
				ports = append(ports, n)
			}
		}
		if ports != nil {
			res["ports"] = ports
		}
	}
	var warnings []string
	if b, err := os.ReadFile(e.sshMainFile()); err == nil {
		inc, before := sshIncludeState(string(b))
		res["include_ok"] = inc
		if !inc {
			warnings = append(warnings, "sshd_config does not load the sshd_config.d folder.")
		}
		if len(before) > 0 {
			warnings = append(warnings, "sshd_config sets a value before loading the folder, so that value wins.")
		}
	}
	if f := e.sshEarlierFiles(); len(f) > 0 {
		warnings = append(warnings, "These files have earlier names and win: "+strings.Join(f, ", "))
	}
	if warnings != nil {
		res["warnings"] = warnings
	}
	if scan, err := e.sshAccounts(ctx); err == nil {
		acc := make([]map[string]any, 0, len(scan.Accounts))
		for _, a := range scan.Accounts {
			if len(acc) >= 30 {
				break
			}
			acc = append(acc, map[string]any{"name": a.Name, "has_key": a.HasKey, "sudo": a.Sudo})
		}
		res["accounts"] = acc
	}
	if p, err := e.sshPlanRead(); err == nil && p != nil {
		res["pending"] = true
	}
	if b, err := os.ReadFile(e.sshLastUndo()); err == nil {
		var u map[string]string
		if json.Unmarshal(b, &u) == nil {
			res["last_undo"] = map[string]string{"at": u["at"], "reason": u["reason"]}
		}
	}
	return res
}

func (e *AppEnv) sshSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		DisablePassword bool `json:"disable_password"`
		DisableRoot     bool `json:"disable_root"`
		KeyTested       bool `json:"key_tested"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	want := sshSettings{DisablePassword: p.DisablePassword, DisableRoot: p.DisableRoot}
	if !e.hasSSHD() {
		return nil, errors.New("this server has no SSH server")
	}
	unlock, err := e.sshLock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if pl, err := e.sshPlanRead(); err != nil || pl != nil {
		return nil, errors.New("the last SSH change is still being checked. Try again in two minutes")
	}
	if pl, err := e.fwPlan(); err != nil || pl != nil {
		return nil, errors.New("a firewall change is still being checked. Try again in two minutes")
	}
	previous := e.sshSaved()
	if want == previous {
		return map[string]any{"changed": false, "previous": previous, "settings": want, "status": e.sshStatus(ctx)}, nil
	}
	if (want.DisablePassword || want.DisableRoot) && !p.KeyTested {
		return nil, errors.New("confirm first that you have tested logging in with your SSH key")
	}
	tOut, err := e.runLarge(ctx, "sshd", "-T")
	if err != nil {
		return nil, fmt.Errorf("could not read the SSH settings: %s", lastLine(tOut, err))
	}
	eff := sshParseT(tOut)
	if want.DisablePassword || want.DisableRoot {
		b, err := os.ReadFile(e.sshMainFile())
		if err != nil {
			return nil, errors.New("could not read sshd_config")
		}
		if inc, before := sshIncludeState(string(b)); !inc || len(before) > 0 {
			return nil, errors.New("sshd_config does not load the sshd_config.d folder first, so ServerNest's setting would not apply. Nothing was changed")
		}
		if f := e.sshEarlierFiles(); len(f) > 0 {
			return nil, fmt.Errorf("these files come before ServerNest's and would win: %s. Nothing was changed", strings.Join(f, ", "))
		}
		scan, err := e.sshAccounts(ctx)
		if err != nil {
			return nil, err
		}
		if err := sshLockoutCheck(want, eff, scan.Accounts); err != nil {
			return nil, err
		}
	}
	path := e.path(sshHardenConf)
	oldB, oldErr := os.ReadFile(path)
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return nil, oldErr
	}
	token, hash, err := fwToken()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(sshConfirmSeconds * time.Second).UTC()
	plan := sshPlan{Operation: op.ID, TokenHash: hash, Old: string(oldB), OldExists: oldErr == nil, Settings: want,
		Addrs: sshListenAddrs(eff), Deadline: deadline.Format(time.RFC3339)}
	if err := e.sshWritePlan(plan); err != nil {
		return nil, err
	}
	// Arm the undo before changing anything. If it can't be armed, nothing changes.
	_, _ = e.Run(ctx, "systemctl", "stop", sshUndoUnit+".timer")
	_, _ = e.Run(ctx, "systemctl", "reset-failed", sshUndoUnit+".service", sshUndoUnit+".timer")
	if out, err := e.Run(ctx, "systemd-run", "--unit="+sshUndoUnit, "--description=ServerNest: undo the last SSH change unless it was confirmed",
		"--on-active="+strconv.Itoa(sshConfirmSeconds), "--timer-property=AccuracySec=1s", "--property=Type=oneshot",
		e.self(), SSHUndoArg, "-state-dir", e.StateDir); err != nil {
		_ = os.Remove(e.sshPlanFile())
		return nil, fmt.Errorf("could not set up the automatic undo, so nothing was changed: %s", lastLine(out, err))
	}
	abort := func() {
		_, _ = e.Run(ctx, "systemctl", "stop", sshUndoUnit+".timer")
		_ = e.sshRestoreFile(&plan)
		_ = os.Remove(e.sshPlanFile())
	}
	conf := sshHardenConfig(want)
	if conf == "" {
		err = os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	} else {
		err = writeAtomic(path, conf, 0o644)
	}
	if err != nil {
		abort()
		return nil, err
	}
	if out, err := e.Run(ctx, "sshd", "-t"); err != nil {
		abort()
		return nil, fmt.Errorf("the SSH server rejected the new settings, nothing was changed: %s", lastLine(out, err))
	}
	if out, err := e.runLarge(ctx, "sshd", "-T"); err != nil {
		abort()
		return nil, fmt.Errorf("could not read the SSH settings after the change: %s", lastLine(out, err))
	} else if eff2 := sshParseT(out); (want.DisablePassword && eff2.passwordOn()) || (want.DisableRoot && eff2.one("permitrootlogin") != "no") {
		abort()
		return nil, errors.New("another SSH setting on this server overrides this change, so nothing was changed")
	}
	if err := e.sshReload(ctx); err != nil {
		_ = e.sshUndoLocked(context.WithoutCancel(ctx), "the change could not be applied")
		return nil, err
	}
	return map[string]any{"changed": true, "previous": previous, "settings": want, "confirm_token": token, "confirm_by": plan.Deadline}, nil
}

// SSHConfirm keeps a change once the agent has reached the gateway and sshd still answers here.
func (e *AppEnv) SSHConfirm(ctx context.Context, opID, token string) (any, error) {
	unlock, err := e.sshLock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	p, err := e.sshPlanRead()
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("too late: the change was already undone")
	}
	sum := sha256.Sum256([]byte(token))
	if p.Operation != opID || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.TokenHash)) != 1 {
		return nil, errors.New("this confirmation does not match the pending change")
	}
	if err := e.sshBannerOK(ctx, p.Addrs); err != nil {
		return nil, err // the timer restores the old file
	}
	if out, err := e.Run(ctx, "systemctl", "stop", sshUndoUnit+".timer"); err != nil {
		return nil, fmt.Errorf("could not stop the automatic undo: %s", lastLine(out, err))
	}
	if err := e.sshSaveState(p.Settings); err != nil {
		_ = os.Remove(e.sshPlanFile())
		return nil, fmt.Errorf("the SSH change is kept, but could not be recorded: %v", err)
	}
	_ = os.Remove(e.sshPlanFile())
	_ = os.Remove(e.sshLastUndo())
	return map[string]any{"confirmed": true}, nil
}

// ConfirmChange keeps a pending firewall or SSH change. The caller only supplies a token for an operation it ran.
func (e *AppEnv) ConfirmChange(ctx context.Context, opID, token string) (any, error) {
	if p, err := e.sshPlanRead(); err == nil && p != nil && p.Operation == opID {
		return e.SSHConfirm(ctx, opID, token)
	}
	return e.FirewallConfirm(ctx, opID, token)
}

// SSHUndo puts the previous file back if a change is still unconfirmed. Safe to call any time.
// The timer runs it, and the helper runs it at start-up.
func (e *AppEnv) SSHUndo(ctx context.Context, reason string) error {
	unlock, err := e.sshLock()
	if err != nil {
		return err
	}
	defer unlock()
	return e.sshUndoLocked(ctx, reason)
}

func (e *AppEnv) sshUndoLocked(ctx context.Context, reason string) error {
	p, err := e.sshPlanRead()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		p = &sshPlan{} // unreadable: remove our file, the safe side
	}
	if p == nil {
		return nil
	}
	var errs []string
	_, _ = e.Run(ctx, "systemctl", "stop", sshUndoUnit+".timer")
	if err := e.sshRestoreFile(p); err != nil {
		errs = append(errs, err.Error())
	}
	// The restored file must never keep sshd from starting; without our file sshd falls back to its own settings.
	if out, err := e.Run(ctx, "sshd", "-t"); err != nil {
		_ = os.Remove(e.path(sshHardenConf))
		errs = append(errs, "old settings rejected: "+lastLine(out, err))
	}
	if err := e.sshReload(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	b, _ := json.Marshal(map[string]string{"at": time.Now().UTC().Format(time.RFC3339), "reason": reason, "operation": p.Operation})
	_ = writeAtomic(e.sshLastUndo(), string(b), 0o600)
	if err := os.Remove(e.sshPlanFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// SSHHardeningActions returns the SSH hardening handlers.
func SSHHardeningActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"ssh.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.sshStatus(ctx), nil
		},
		"ssh.set": e.sshSet,
	}
}

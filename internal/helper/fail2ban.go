// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Fail2ban: blocks addresses that keep failing to log in.
//
// ServerNest writes one file, jail.d/servernest.conf, built from validated
// values only, and never edits jail.conf or jail.local. Bans use fail2ban's
// own nftables table, so they work next to the ServerNest firewall (and
// without it). The SSH jail is always on while fail2ban is on; the web jails
// can only be chosen when that web server is installed.

const (
	f2bClient     = "/usr/bin/fail2ban-client"
	f2bConf       = "/etc/fail2ban/jail.d/servernest.conf"
	f2bMaxIgnore  = 50
	f2bMaxBanned  = 100 // per jail, so a full list still fits in one result
	f2bMinBan     = 1
	f2bMaxBan     = 43200 // 30 days, in minutes
	f2bMaxFind    = 1440
	f2bMaxRetries = 20
)

type f2bJail struct {
	Name    string
	Server  string // "" (always), "nginx" or "apache"
	LogPath string // for jails that read web server log files
	Port    string
}

// f2bJails is the allowlist. Order is the order shown.
var f2bJails = []f2bJail{
	{Name: "sshd"},
	{Name: "nginx-http-auth", Server: "nginx", LogPath: "/var/log/nginx/*error.log", Port: "http,https"},
	{Name: "nginx-botsearch", Server: "nginx", LogPath: "/var/log/nginx/*access.log", Port: "http,https"},
	{Name: "apache-auth", Server: "apache", LogPath: "/var/log/apache2/*error.log", Port: "http,https"},
	{Name: "apache-badbots", Server: "apache", LogPath: "/var/log/apache2/*access.log", Port: "http,https"},
}

func f2bJailByName(n string) (f2bJail, bool) {
	for _, j := range f2bJails {
		if j.Name == n {
			return j, true
		}
	}
	return f2bJail{}, false
}

type f2bSettings struct {
	Enabled  bool     `json:"enabled"`
	BanMin   int      `json:"bantime_minutes"`
	FindMin  int      `json:"findtime_minutes"`
	MaxRetry int      `json:"maxretry"`
	Ignore   []string `json:"ignore"`
	Jails    []string `json:"jails"`
}

func f2bDefaults() f2bSettings {
	return f2bSettings{BanMin: 60, FindMin: 10, MaxRetry: 5, Ignore: []string{}, Jails: []string{"sshd"}}
}

// Fail2banActions returns the fail2ban handlers.
func Fail2banActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"fail2ban.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			return e.f2bStatus(ctx), nil
		},
		"fail2ban.set":   e.f2bSet,
		"fail2ban.unban": e.f2bUnban,
	}
}

// f2bAvailable lists the jails this server can use.
func (e *AppEnv) f2bAvailable() []string {
	ws := e.fwWebServer()
	var out []string
	for _, j := range f2bJails {
		if j.Server == "" || (j.Server == "nginx" && stackUsesNginx(ws) && ws != "") || (j.Server == "apache" && stackUsesApache(ws) && ws != "") {
			out = append(out, j.Name)
		}
	}
	return out
}

// f2bValidate checks settings against the allowlist and limits; the result is all the config is built from.
func (e *AppEnv) f2bValidate(s f2bSettings) (f2bSettings, error) {
	if s.BanMin < f2bMinBan || s.BanMin > f2bMaxBan {
		return s, fmt.Errorf("the ban time must be between 1 minute and %d days", f2bMaxBan/1440)
	}
	if s.FindMin < 1 || s.FindMin > f2bMaxFind {
		return s, errors.New("the time window must be between 1 minute and 24 hours")
	}
	if s.MaxRetry < 1 || s.MaxRetry > f2bMaxRetries {
		return s, fmt.Errorf("allowed failures must be between 1 and %d", f2bMaxRetries)
	}
	if len(s.Ignore) > f2bMaxIgnore {
		return s, fmt.Errorf("at most %d addresses that are never blocked", f2bMaxIgnore)
	}
	out := s
	out.Ignore = []string{}
	for _, a := range s.Ignore {
		p, err := fwSource(a)
		if err != nil {
			return s, err
		}
		if !slices.Contains(out.Ignore, p.String()) {
			out.Ignore = append(out.Ignore, p.String())
		}
	}
	avail := e.f2bAvailable()
	out.Jails = []string{"sshd"}
	for _, j := range s.Jails {
		if _, ok := f2bJailByName(j); !ok {
			return s, errors.New("unknown protection")
		}
		if !slices.Contains(avail, j) {
			return s, errors.New("that protection needs a web server this server does not have")
		}
		if !slices.Contains(out.Jails, j) {
			out.Jails = append(out.Jails, j)
		}
	}
	// Keep the allowlist order.
	slices.SortStableFunc(out.Jails, func(a, b string) int { return f2bIndex(a) - f2bIndex(b) })
	return out, nil
}

func f2bIndex(n string) int {
	for i, j := range f2bJails {
		if j.Name == n {
			return i
		}
	}
	return len(f2bJails)
}

// f2bConfig builds jail.d/servernest.conf from validated settings.
func f2bConfig(s f2bSettings, sshPorts []int) string {
	var b strings.Builder
	b.WriteString("# Managed by ServerNest. Changes here are overwritten.\n")
	b.WriteString("# ServerNest never edits jail.conf or jail.local; settings there that are not set here still apply.\n\n")
	b.WriteString("[DEFAULT]\n")
	b.WriteString("bantime = " + strconv.Itoa(s.BanMin*60) + "\n")
	b.WriteString("findtime = " + strconv.Itoa(s.FindMin*60) + "\n")
	b.WriteString("maxretry = " + strconv.Itoa(s.MaxRetry) + "\n")
	b.WriteString("ignoreip = " + strings.Join(append([]string{"127.0.0.1/8", "::1"}, s.Ignore...), " ") + "\n")
	b.WriteString("banaction = nftables-multiport\n")
	b.WriteString("banaction_allports = nftables-allports\n")
	ports := make([]string, 0, len(sshPorts))
	for _, p := range sshPorts {
		ports = append(ports, strconv.Itoa(p))
	}
	for _, j := range f2bJails {
		on := slices.Contains(s.Jails, j.Name)
		if j.Name != "sshd" && !on {
			continue
		}
		b.WriteString("\n[" + j.Name + "]\n")
		b.WriteString("enabled = true\n")
		if j.Name == "sshd" {
			b.WriteString("port = " + strings.Join(ports, ",") + "\n")
			b.WriteString("backend = systemd\n")
			// OpenSSH 9.8+ logs from sshd-session, which fail2ban's default match (_COMM=sshd) never sees.
			b.WriteString("journalmatch = _SYSTEMD_UNIT=" + sshService + "\n")
			continue
		}
		b.WriteString("port = " + j.Port + "\n")
		b.WriteString("backend = auto\n")
		b.WriteString("logpath = " + j.LogPath + "\n")
	}
	return b.String()
}

func (e *AppEnv) f2bStateFile() string { return filepath.Join(e.StateDir, "fail2ban.json") }

func (e *AppEnv) f2bSaved() f2bSettings {
	s := f2bDefaults()
	if b, err := os.ReadFile(e.f2bStateFile()); err == nil {
		var v f2bSettings
		if json.Unmarshal(b, &v) == nil {
			if ok, err := e.f2bValidate(v); err == nil {
				s = ok
			}
		}
	}
	return s
}

func (e *AppEnv) f2bInstalled() bool { _, err := os.Stat(e.path(f2bClient)); return err == nil }

type f2bJailStatus struct {
	Name        string   `json:"name"`
	Banned      []string `json:"banned"`
	BannedCount int      `json:"banned_count"`
	TotalBanned int      `json:"total_banned"`
}

// f2bParseJails reads the jail list from `fail2ban-client status`.
func f2bParseJails(out string) []string {
	var res []string
	for _, l := range strings.Split(out, "\n") {
		if _, rest, ok := strings.Cut(l, "Jail list:"); ok {
			for _, n := range strings.Split(rest, ",") {
				n = strings.TrimSpace(n)
				if _, known := f2bJailByName(n); known && !slices.Contains(res, n) {
					res = append(res, n)
				}
			}
		}
	}
	return res
}

// f2bParseJail reads `fail2ban-client status <jail>`. Only valid IP addresses are kept.
func f2bParseJail(name, out string) f2bJailStatus {
	st := f2bJailStatus{Name: name, Banned: []string{}}
	for _, l := range strings.Split(out, "\n") {
		if _, rest, ok := strings.Cut(l, "Currently banned:"); ok {
			st.BannedCount, _ = strconv.Atoi(strings.TrimSpace(rest))
		}
		if _, rest, ok := strings.Cut(l, "Total banned:"); ok {
			st.TotalBanned, _ = strconv.Atoi(strings.TrimSpace(rest))
		}
		if _, rest, ok := strings.Cut(l, "Banned IP list:"); ok {
			for _, a := range strings.Fields(rest) {
				ip, err := netip.ParseAddr(a)
				if err != nil || ip.Zone() != "" || len(st.Banned) >= f2bMaxBanned {
					continue
				}
				if s := ip.Unmap().String(); !slices.Contains(st.Banned, s) {
					st.Banned = append(st.Banned, s)
				}
			}
		}
	}
	if st.BannedCount < len(st.Banned) {
		st.BannedCount = len(st.Banned)
	}
	return st
}

func (e *AppEnv) f2bStatus(ctx context.Context) map[string]any {
	saved := e.f2bSaved()
	res := map[string]any{
		"installed":       e.f2bInstalled(),
		"running":         false,
		"enabled":         saved.Enabled,
		"settings":        saved,
		"available_jails": e.f2bAvailable(),
		"web_server":      e.fwWebServer(),
		"jails":           []f2bJailStatus{},
	}
	if !e.f2bInstalled() {
		return res
	}
	if out, _ := e.Run(ctx, "systemctl", "is-active", "fail2ban"); strings.TrimSpace(out) == "active" {
		res["running"] = true
		out, _ := e.Run(ctx, "fail2ban-client", "status")
		var jails []f2bJailStatus
		for _, n := range f2bParseJails(out) {
			o, err := e.runLarge(ctx, "fail2ban-client", "status", n)
			if err == nil {
				jails = append(jails, f2bParseJail(n, o))
			}
		}
		if jails != nil {
			res["jails"] = jails
		}
	}
	return res
}

func (e *AppEnv) f2bSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p f2bSettings
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	s, err := e.f2bValidate(p)
	if err != nil {
		return nil, err
	}
	previous := e.f2bSaved()
	save := func() error {
		b, _ := json.Marshal(s)
		return writeAtomic(e.f2bStateFile(), string(b), 0o600)
	}
	if !s.Enabled {
		if e.f2bInstalled() {
			if out, err := e.Run(ctx, "systemctl", "disable", "--now", "fail2ban"); err != nil {
				return nil, fmt.Errorf("could not turn fail2ban off: %s", lastLine(out, err))
			}
		}
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"changed": true, "previous": previous, "settings": s, "status": e.f2bStatus(ctx)}, nil
	}
	installed := false
	if !e.f2bInstalled() {
		if err := aptInstall(ctx, e.Run, "fail2ban", "python3-systemd", "nftables"); err != nil {
			return nil, err
		}
		if !e.f2bInstalled() {
			return nil, errors.New("fail2ban could not be installed")
		}
		installed = true
	}
	listenOut, _ := e.runLarge(ctx, "ss", "-Hlntup")
	conf := f2bConfig(s, e.fwSSHPorts(ctx, fwParseListening(listenOut)))
	path := e.path(f2bConf)
	old, oldErr := os.ReadFile(path)
	putBack := func() {
		if oldErr == nil {
			_ = writeAtomic(path, string(old), 0o644)
		} else {
			_ = os.Remove(path)
		}
	}
	if err := writeAtomic(path, conf, 0o644); err != nil {
		return nil, err
	}
	if out, err := e.Run(ctx, "fail2ban-client", "-t"); err != nil {
		putBack()
		return nil, fmt.Errorf("the fail2ban settings did not pass the check, nothing was changed: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "enable", "fail2ban"); err != nil {
		putBack()
		return nil, fmt.Errorf("could not turn fail2ban on: %s", lastLine(out, err))
	}
	verb := []string{"systemctl", "restart", "fail2ban"}
	if out, _ := e.Run(ctx, "systemctl", "is-active", "fail2ban"); strings.TrimSpace(out) == "active" {
		verb = []string{"fail2ban-client", "reload"}
	}
	if out, err := e.Run(ctx, verb[0], verb[1:]...); err != nil {
		putBack()
		_, _ = e.Run(ctx, "systemctl", "restart", "fail2ban")
		return nil, fmt.Errorf("fail2ban did not start with the new settings, so the old ones were put back: %s", lastLine(out, err))
	}
	if err := save(); err != nil {
		return nil, err
	}
	return map[string]any{"changed": true, "installed": installed, "previous": previous, "settings": s, "status": e.f2bStatus(ctx)}, nil
}

func (e *AppEnv) f2bUnban(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Jail    string `json:"jail"`
		Address string `json:"address"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if _, ok := f2bJailByName(p.Jail); !ok {
		return nil, errors.New("unknown protection")
	}
	ip, err := netip.ParseAddr(p.Address)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return nil, errors.New("that is not an IP address")
	}
	if !e.f2bInstalled() {
		return nil, errors.New("fail2ban is not installed")
	}
	if out, err := e.Run(ctx, "fail2ban-client", "set", p.Jail, "unbanip", ip.String()); err != nil {
		return nil, fmt.Errorf("could not unblock the address: %s", lastLine(out, err))
	}
	return map[string]any{"jail": p.Jail, "address": ip.String(), "status": e.f2bStatus(ctx)}, nil
}

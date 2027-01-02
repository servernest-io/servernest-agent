// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"servernest.io/agent/internal/ops"
)

// Safe additions to a Linux group (servernest.io#437 step 2): a log file to read, a folder to
// watch for changes, a folder to ignore. The customer never writes XML: each value is checked here
// (and by the API) and put into one fixed block after the group's own settings. Wazuh's own check
// runs before the file is used, and a refused file is put back.

const wazuhExtrasConf = wazuhKeepDir + "/group-extras.json"

const wazuhExtrasMax = 20

// wazuhExtraFormats are the log formats offered: plain lines, web access logs, JSON lines.
var wazuhExtraFormats = []string{"syslog", "apache", "json"}

// wazuhExtraPath is an absolute path of plain characters. A "*" is allowed in the last part of a
// log path only (for example /var/log/myapp/*.log).
var wazuhExtraPath = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)+$`)

var wazuhExtraLogPath = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)*/[A-Za-z0-9._@+*-]+$`)

// wazuhExtraBlocked are places that make no sense to read or watch, or would flood the server.
var wazuhExtraBlocked = []string{"/proc", "/sys", "/dev", "/run", "/var/ossec"}

// wazuhSecretHomeSSH matches a user's ssh directory under /home.
var wazuhSecretHomeSSH = regexp.MustCompile(`^/home/[^/]+/\.ssh(/|$)`)

// wazuhExtraSecret refuses paths that would ship local secrets to the Wazuh server. The agent runs
// as root on every machine in the group, so an owner or admin must not be able to name /etc/shadow,
// ssh host/user keys or the server's own credential folders as a watched or logged path
// (servernest.io#507).
func wazuhExtraSecret(p string) bool {
	switch p {
	case "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-":
		return true
	}
	for _, dir := range []string{"/root", "/etc/servernest"} {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return true
		}
	}
	if strings.HasPrefix(p, "/var/lib/servernest") { // the agent's own state, keys and outbox
		return true
	}
	if wazuhSecretHomeSSH.MatchString(p) {
		return true
	}
	// ssh host and user keys (but not sshd_config and the like).
	if strings.HasPrefix(p, "/etc/ssh/") && strings.Contains(p[len("/etc/ssh/"):], "key") {
		return true
	}
	return false
}

// wazuhExtraLogAllowed is the allowlist for log paths (servernest.io#518). The Wazuh agent reads
// these as root on every machine in the group and ships each line to the manager, so a text
// blocklist always misses some secret (an SMTP relay password, migrate or SFTP keys, TLS private
// keys, an app's .env). Only two places pass:
//   - anything under /var/log/, and
//   - an app's log file under /srv/apps/<app>/, whose name ends in ".log".
//
// No part may start with "." (.env, .env.local, .ssh, .git). Shape rules ("*" in the last part
// only, no "..") are checked before this. Symlinks: Wazuh follows them, and the target can't be
// known from the text; this keeps the named file inside log folders (see docs/security/owasp.md).
func wazuhExtraLogAllowed(p string) bool {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for _, part := range parts {
		if part == "" || strings.HasPrefix(part, ".") {
			return false
		}
	}
	last := parts[len(parts)-1]
	switch {
	case len(parts) >= 3 && parts[0] == "var" && parts[1] == "log":
		return true
	case len(parts) >= 4 && parts[0] == "srv" && parts[1] == "apps":
		return strings.HasSuffix(last, ".log")
	}
	return false
}

type wazuhLogExtra struct {
	Path   string `json:"path"`
	Format string `json:"format"`
}

type wazuhGroupExtras struct {
	Logs   []wazuhLogExtra `json:"logs"`
	Watch  []string        `json:"watch"`
	Ignore []string        `json:"ignore"`
}

func wazuhExtraPathOK(p string, log bool) bool {
	// No ".." anywhere, not only as a whole part: no path needs it, and it keeps the rule simple.
	if len(p) > 200 || strings.Contains(p, "//") || strings.Contains(p, "..") {
		return false
	}
	ok := wazuhExtraPath.MatchString(p)
	if log {
		ok = wazuhExtraLogPath.MatchString(p)
	}
	if !ok {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	for _, b := range wazuhExtraBlocked {
		if p == b || strings.HasPrefix(p, b+"/") {
			return false
		}
	}
	if log && !wazuhExtraLogAllowed(p) {
		return false
	}
	return !wazuhExtraSecret(p)
}

// check refuses anything outside the rules, with a plain reason.
func (x wazuhGroupExtras) check() error {
	if len(x.Logs) > wazuhExtrasMax || len(x.Watch) > wazuhExtrasMax || len(x.Ignore) > wazuhExtrasMax {
		return fmt.Errorf("at most %d of each", wazuhExtrasMax)
	}
	for _, l := range x.Logs {
		if !wazuhExtraPathOK(l.Path, true) {
			return fmt.Errorf("the log path %q is not allowed: use a log under /var/log/ or an app log like /srv/apps/shop/storage/logs/laravel.log", l.Path)
		}
		if !slices.Contains(wazuhExtraFormats, l.Format) {
			return fmt.Errorf("unknown log format %q", l.Format)
		}
	}
	for _, p := range append(slices.Clone(x.Watch), x.Ignore...) {
		if !wazuhExtraPathOK(p, false) || p == "/" {
			return fmt.Errorf("the folder %q is not allowed: use a full path like /srv/myapp", p)
		}
	}
	return nil
}

// block is the fixed XML for the additions; "" when there are none. Paths passed check(), so
// they hold no XML characters.
func (x wazuhGroupExtras) block() string {
	if len(x.Logs) == 0 && len(x.Watch) == 0 && len(x.Ignore) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<!-- Added on the ServerNest dashboard (servernest.io#437). -->\n<agent_config os=\"Linux\">\n")
	if len(x.Watch) > 0 || len(x.Ignore) > 0 {
		b.WriteString("  <syscheck>\n")
		for _, p := range x.Watch {
			b.WriteString(`    <directories realtime="yes" report_changes="no">` + p + "</directories>\n")
		}
		for _, p := range x.Ignore {
			b.WriteString("    <ignore>" + p + "</ignore>\n")
		}
		b.WriteString("  </syscheck>\n")
	}
	for _, l := range x.Logs {
		b.WriteString(wazuhLog(l.Format, l.Path))
	}
	b.WriteString("</agent_config>\n")
	return b.String()
}

// wazuhExtrasLoad reads the saved additions; an unreadable or odd file counts as none.
func (e *AppEnv) wazuhExtrasLoad() map[string]wazuhGroupExtras {
	out := map[string]wazuhGroupExtras{}
	b, err := os.ReadFile(e.path(wazuhExtrasConf))
	if err != nil || json.Unmarshal(b, &out) != nil {
		return map[string]wazuhGroupExtras{}
	}
	for g, x := range out {
		if !wazuhLinuxGroupName(g) || x.check() != nil {
			delete(out, g)
		}
	}
	return out
}

func wazuhLinuxGroupName(g string) bool {
	return strings.HasPrefix(g, "linux-") && slices.Contains(WazuhGroupNames(), g)
}

// wazuhGroupConf is a group's settings with the customer's additions after them.
func (e *AppEnv) wazuhGroupConf(g wazuhGroup, extras map[string]wazuhGroupExtras) string {
	return g.Conf + extras[g.Name].block()
}

// wazuhGroupExtrasSet saves one group's additions and writes the group's settings.
func (e *AppEnv) wazuhGroupExtrasSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Group string `json:"group"`
		wazuhGroupExtras
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !wazuhLinuxGroupName(p.Group) {
		return nil, errors.New("additions are for the Linux groups only")
	}
	if err := p.wazuhGroupExtras.check(); err != nil {
		return nil, err
	}
	if !e.wazuhIsServer() {
		return nil, errors.New("this server is not a Wazuh server")
	}
	all := e.wazuhExtrasLoad()
	old, hadOld := all[p.Group]
	x := p.wazuhGroupExtras
	if x.Logs == nil {
		x.Logs = []wazuhLogExtra{}
	}
	if x.Watch == nil {
		x.Watch = []string{}
	}
	if x.Ignore == nil {
		x.Ignore = []string{}
	}
	all[p.Group] = x
	if err := e.wazuhExtrasSave(all); err != nil {
		return nil, err
	}
	if err := e.wazuhGroupsSync(ctx); err != nil {
		// Wazuh refused it: the saved additions go back too, so the next sync doesn't try again.
		if hadOld {
			all[p.Group] = old
		} else {
			delete(all, p.Group)
		}
		_ = e.wazuhExtrasSave(all)
		return nil, err
	}
	return e.wazuhStatus(ctx), nil
}

func (e *AppEnv) wazuhExtrasSave(all map[string]wazuhGroupExtras) error {
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.path(wazuhKeepDir), 0o700); err != nil {
		return err
	}
	return writeAtomic(e.path(wazuhExtrasConf), string(b)+"\n", 0o600)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Exec runs a fixed program with fixed arguments (no shell) and returns combined output.
type Exec func(ctx context.Context, name string, args ...string) (string, error)

// ExecInput runs a command with text on its standard input.
type ExecInput func(ctx context.Context, stdin, name string, args ...string) (string, error)

// SystemExecInput is SystemExec with stdin.
func SystemExecInput(ctx context.Context, stdin, name string, args ...string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive"}
	cmd.Stdin = strings.NewReader(stdin)
	contain(cmd)
	out := &tailBuffer{max: 8 << 10}
	cmd.Stdout, cmd.Stderr = out, out
	err := runContained(ctx, cmd)
	return out.String(), err
}

// SystemExecLarge is SystemExec for reading longer output (journal entries, sshd -T), kept up to 512 KB.
func SystemExecLarge(ctx context.Context, name string, args ...string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	contain(cmd)
	var buf bytes.Buffer
	out := &capped{b: &buf, max: 512 << 10} // the start is kept, the rest is read and dropped
	cmd.Stdout, cmd.Stderr = out, out
	err := runContained(ctx, cmd)
	return buf.String(), err
}

// SystemExec runs commands with a clean environment.
func SystemExec(ctx context.Context, name string, args ...string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- runs a program with an argument list and no shell; callers pass fixed program names
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive"}
	contain(cmd) // whole process group killed on timeout, output capped while read (servernest.io#520)
	out := &tailBuffer{max: 8 << 10}
	cmd.Stdout, cmd.Stderr = out, out
	err := runContained(ctx, cmd)
	return out.String(), err
}

var tzRe = regexp.MustCompile(`^[A-Za-z]{1,20}(/[A-Za-z0-9_+\-]{1,30}){0,2}$|^UTC$`)

// Types lists the privileged operations. Each is typed, validated and uses fixed commands.
var Types = []string{"system.reboot", "system.timesync.enable", "system.timezone.set", "app.create", "app.delete", "db.create", "db.delete", "db.password.rotate", "db.user.create", "db.user.access", "db.user.password", "db.user.delete", "db.settings.status", "db.settings.set", "db.slowqueries.status", "db.export", "db.import", "db.data.tables", "db.data.rows", "db.data.count", "db.data.update",
	"backup.prepare", "backup.configure", "backup.run", "backup.snapshots", "backup.restore", "backup.restore.test", "backup.rekey", "backup.keep", "backup.copy.off", "php.versions", "php.install", "app.php.check", "app.php.set", "app.php.settings", "app.jobs.set", "app.jobs.status",
	"app.composer.run", "app.composer.status", "app.composer.audit", "app.redis.enable", "app.redis.disable",
	"app.varnish.enable", "app.varnish.disable", "app.varnish.purge", "app.memcached.enable", "app.memcached.disable",
	"app.ssl.enable", "app.ssl.disable", "app.ssl.status", "app.ssl.key", "app.ssl.dns", "app.domain.add", "app.domain.remove", "app.rules.apply",
	"app.sftp.key.add", "app.sftp.key.remove", "app.sftp.status", "app.logs.read", "app.shell.enable", "app.shell.disable",
	"app.extdb.key", "app.extdb.set", "app.extdb.remove",
	"selfhosted.key", "selfhosted.set", "selfhosted.remove",
	"web.stack.status", "web.stack.preview", "web.stack.set",
	"app.wordpress.install", "app.wordpress.status", "app.wordpress.update", "app.framework.install",
	"app.git.connect", "app.git.disconnect", "app.git.test", "app.git.deploy", "app.git.rollback", "app.git.status", "app.git.poll",
	"migrate.source.prepare", "migrate.source.send", "migrate.source.close", "migrate.dest.open", "migrate.dest.finish", "migrate.dest.close", "migrate.preview.set", "app.maintenance.set",
	"firewall.status", "firewall.apply", "fail2ban.status", "fail2ban.set", "fail2ban.unban",
	"autoupdates.status", "autoupdates.set", "autoupdates.install", "packages.hold.set", "db.updates.status", "db.updates.apply", "ssh.status", "ssh.set",
	"clamav.status", "clamav.set", "clamav.scan", "imunify.status", "imunify.scan", "security.status", "wazuh.status", "wazuh.agent.install", "wazuh.server.install", "wazuh.server.remove", "wazuh.server.enrol.rotate", "wazuh.server.access.set", "wazuh.server.dashboard.open", "wazuh.server.dashboard.close", "wazuh.server.agent.remove", "wazuh.server.machines", "wazuh.agent.remove", "wazuh.websites.set", "filealerts.status", "filealerts.set", "wazuh.server.agent.add", "wazuh.server.agent.group", "wazuh.server.harden", "wazuh.server.update", "wazuh.server.retention.set", "wazuh.server.group.extras.set", "wazuh.server.mail.set", "wazuh.server.mail.off",
	"app.update.check", "app.update.undo", "tools.status", "tools.install", "app.stage", "app.stage.push",
	"mail.status", "mail.install", "mail.configure", "mail.enable", "mail.disable", "mail.uninstall", "mail.test", "security.patch", "agent.update", "agent.update.status",
	"php.security.status", "php.security.update", "history.read",
	"runtime.create", "runtime.start", "runtime.stop", "runtime.restart", "runtime.delete", "runtime.status", "runtime.logs"}

// Actions returns the handlers. zoneinfo is the tz database root (tests override it).
func Actions(run Exec, zoneinfo string, now func() time.Time) map[string]ops.Handler {
	return map[string]ops.Handler{
		// Restart in one minute, so the result reaches the dashboard first.
		"system.reboot": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			if out, err := run(ctx, "shutdown", "-r", "+1", "ServerNest: restart requested from the dashboard"); err != nil {
				return nil, fmt.Errorf("could not schedule the restart: %s", lastLine(out, err))
			}
			return map[string]any{"restart_at": now().Add(time.Minute).UTC()}, nil
		},

		// Turn on time sync; install systemd-timesyncd if no NTP service exists.
		"system.timesync.enable": func(ctx context.Context, op *ops.Operation) (any, error) {
			if err := emptyPayload(op); err != nil {
				return nil, err
			}
			if out, _ := run(ctx, "systemctl", "is-active", "chrony"); strings.TrimSpace(out) == "active" {
				return map[string]any{"service": "chrony", "changed": false}, nil
			}
			installed := false
			if _, err := run(ctx, "systemctl", "cat", "systemd-timesyncd.service"); err != nil {
				if _, err := run(ctx, "apt-get", "install", "-y", "--no-install-recommends", "systemd-timesyncd"); err != nil {
					if out, err := run(ctx, "apt-get", "update"); err != nil {
						return nil, fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
					}
					if out, err := run(ctx, "apt-get", "install", "-y", "--no-install-recommends", "systemd-timesyncd"); err != nil {
						return nil, fmt.Errorf("could not install systemd-timesyncd: %s", lastLine(out, err))
					}
				}
				installed = true
			}
			if out, err := run(ctx, "timedatectl", "set-ntp", "true"); err != nil {
				return nil, fmt.Errorf("could not turn on time sync: %s", lastLine(out, err))
			}
			return map[string]any{"service": "systemd-timesyncd", "installed": installed, "changed": true}, nil
		},

		"system.timezone.set": func(ctx context.Context, op *ops.Operation) (any, error) {
			var p struct {
				Timezone string `json:"timezone"`
			}
			if err := strictPayload(op, &p); err != nil {
				return nil, err
			}
			if !tzRe.MatchString(p.Timezone) || strings.Contains(p.Timezone, "..") {
				return nil, errors.New("that is not a valid timezone name")
			}
			if fi, err := os.Stat(filepath.Join(zoneinfo, p.Timezone)); err != nil || fi.IsDir() {
				return nil, errors.New("unknown timezone")
			}
			if out, err := run(ctx, "timedatectl", "set-timezone", p.Timezone); err != nil {
				return nil, fmt.Errorf("could not set the timezone: %s", lastLine(out, err))
			}
			return map[string]any{"timezone": p.Timezone}, nil
		},
	}
}

// payloadIsObject reports whether a payload is a JSON object. ops.Verify checks this too, but the
// handlers check again so none of them treats null (which decodes to "no options") as a valid
// request (servernest.io#467).
func payloadIsObject(raw json.RawMessage) bool {
	s := strings.TrimLeft(string(raw), " \t\r\n")
	return strings.HasPrefix(s, "{")
}

func emptyPayload(op *ops.Operation) error {
	var m map[string]any
	if !payloadIsObject(op.Payload) || json.Unmarshal(op.Payload, &m) != nil || len(m) != 0 {
		return errors.New("this action takes no options")
	}
	return nil
}

// strictPayload decodes a payload into v and refuses unknown, repeated or case-variant keys and
// trailing data (strictJSON).
func strictPayload(op *ops.Operation, v any) error {
	if !payloadIsObject(op.Payload) || strictJSON(op.Payload, reflect.TypeOf(v)) != nil {
		return errors.New("invalid options for this action")
	}
	dec := json.NewDecoder(strings.NewReader(string(op.Payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid options for this action")
	}
	return nil
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		if len(l) > 200 {
			l = l[:200]
		}
		return l
	}
	if err == nil {
		return "no details"
	}
	return err.Error()
}

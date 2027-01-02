// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"servernest.io/agent/internal/ops"
)

// Systems without apt are connected in preview: monitoring works, but actions
// are written for Debian and Ubuntu. Only actions that don't depend on the
// package system run; everything else is refused before it can half-finish.
// history.read only reads (servernest.io#622); without apt it leaves package runs out.
var previewActions = map[string]bool{"system.reboot": true, "system.timezone.set": true, "history.read": true,
	"app.create": true, "app.delete": true, "db.create": true, "db.delete": true, "db.password.rotate": true,
	"migrate.source.prepare": true, "migrate.source.send": true, "migrate.source.close": true,
	"migrate.dest.open": true, "migrate.dest.finish": true, "migrate.dest.close": true, "migrate.preview.set": true, "app.maintenance.set": true,
	"db.user.create": true, "db.user.access": true, "db.user.password": true, "db.user.delete": true,
	"db.settings.status": true, "db.settings.set": true, "php.versions": true, "php.install": true, "app.php.check": true, "app.php.set": true,
	"app.php.settings": true, "app.jobs.set": true, "app.jobs.status": true,
	"app.extdb.key": true, "app.extdb.set": true, "app.extdb.remove": true,
	"selfhosted.key": true, "selfhosted.set": true, "selfhosted.remove": true,
	"app.sftp.key.add": true, "app.sftp.key.remove": true, "app.sftp.status": true, "app.logs.read": true,
	"app.shell.enable": true, "app.shell.disable": true,
	"app.composer.run": true, "app.composer.status": true, "app.composer.audit": true, "app.framework.install": true,
	"backup.prepare": true, "backup.configure": true, "backup.run": true, "backup.snapshots": true, "backup.restore": true, "backup.restore.test": true, "backup.rekey": true,
	"backup.keep": true, "backup.copy.off": true,
	// security.status is read-only: the overview page, built from the status checks on these lines.
	"fail2ban.status": true, "fail2ban.set": true, "fail2ban.unban": true, "clamav.status": true, "clamav.set": true, "clamav.scan": true, "imunify.status": true, "imunify.scan": true, "security.status": true,
	"ssh.status": true, "ssh.set": true,
	// Package holds use dnf versionlock here (holds.go, servernest.io#478).
	"autoupdates.status": true, "autoupdates.set": true, "autoupdates.install": true, "db.updates.status": true, "db.updates.apply": true, "packages.hold.set": true,
	"app.redis.enable": true, "app.redis.disable": true,
	"app.memcached.enable": true, "app.memcached.disable": true,
	"firewall.status": true, "firewall.apply": true,
	"app.git.connect": true, "app.git.disconnect": true, "app.git.test": true, "app.git.deploy": true, "app.git.rollback": true, "app.git.status": true, "app.git.poll": true,
	"wazuh.server.install": true, "wazuh.server.remove": true,
	"app.ssl.enable": true, "app.ssl.disable": true, "app.ssl.status": true,
	// Extra domains (servernest.io#284): the web check only; domainAdd refuses the DNS check here.
	"app.domain.add": true, "app.domain.remove": true,
	"app.rules.apply":       true, // own rules per site (servernest.io#327)
	"app.wordpress.install": true, "app.wordpress.status": true, "app.wordpress.update": true, "app.update.check": true, "app.update.undo": true,
	"app.stage": true, "app.stage.push": true,
	"wazuh.status": true, "wazuh.agent.install": true, "wazuh.agent.remove": true, "wazuh.websites.set": true,
	"filealerts.status": true, "filealerts.set": true, // website file alerts: only reads files, the same everywhere
	"tools.status": true, "tools.install": true,
	"mail.status": true, "mail.install": true, "mail.configure": true, "mail.enable": true, "mail.disable": true, "mail.uninstall": true, "mail.test": true,
	// Urgent security fixes (secpatch.go): dnf is handled and was tested on Rocky Linux 9.
	"security.patch": true, "agent.update": true, "agent.update.status": true,
	// PHP security releases (phpsec.go, servernest.io#286): the security.patch engine with dnf, tested on Rocky Linux 9.
	"php.security.status": true, "php.security.update": true,
	"runtime.create": true, "runtime.start": true, "runtime.stop": true, "runtime.restart": true,
	"runtime.delete": true, "runtime.status": true, "runtime.logs": true}

// ErrPreview is what the customer sees for a refused action.
var ErrPreview = errors.New("this is not available on this operating system yet")

// HasAPT reports whether the server uses apt. root is "/" outside tests.
func HasAPT(root string) bool {
	_, err := os.Stat(filepath.Join(root, "usr/bin/apt-get"))
	return err == nil
}

// HasDNF reports whether the server uses dnf. root is "/" outside tests.
func HasDNF(root string) bool {
	_, err := os.Stat(filepath.Join(root, "usr/bin/dnf"))
	return err == nil
}

// HasPacman reports whether the server uses Arch Linux's pacman. root is "/" outside tests.
func HasPacman(root string) bool {
	_, err := os.Stat(filepath.Join(root, "usr/bin/pacman"))
	return err == nil
}

// HasEmerge reports whether the server uses Gentoo's Portage emerge. root is "/" outside tests.
func HasEmerge(root string) bool {
	_, err := os.Stat(filepath.Join(root, "usr/bin/emerge"))
	return err == nil
}

// suseActions are what openSUSE can run so far. Others are added as they are built and tested.
var suseActions = map[string]bool{"system.reboot": true, "system.timezone.set": true, "history.read": true,
	"app.create": true, "app.delete": true, "db.create": true, "db.delete": true, "db.password.rotate": true,
	"db.user.create": true, "db.user.access": true, "db.user.password": true, "db.user.delete": true,
	"db.settings.status": true, "db.settings.set": true,
	"php.versions": true, "php.install": true, "app.php.check": true, "app.php.set": true, "app.php.settings": true,
	"app.jobs.set": true, "app.jobs.status": true,
	"app.extdb.key": true, "app.extdb.set": true, "app.extdb.remove": true,
	"selfhosted.key": true, "selfhosted.set": true, "selfhosted.remove": true,
	"app.sftp.key.add": true, "app.sftp.key.remove": true, "app.sftp.status": true, "app.logs.read": true,
	"app.shell.enable": true, "app.shell.disable": true,
	"app.composer.run": true, "app.composer.status": true, "app.composer.audit": true, "app.framework.install": true, "app.update.check": true, "app.update.undo": true,
	"app.stage": true, "app.stage.push": true,
	"app.git.connect": true, "app.git.disconnect": true, "app.git.test": true, "app.git.deploy": true, "app.git.rollback": true, "app.git.status": true, "app.git.poll": true,
	"app.ssl.enable": true, "app.ssl.disable": true, "app.ssl.status": true,
	"app.domain.add": true, "app.domain.remove": true, // web check only (servernest.io#284)
	"app.rules.apply": true,
	"firewall.status": true, "firewall.apply": true,
	"fail2ban.status": true, "fail2ban.set": true, "fail2ban.unban": true,
	// security.status is read-only: the overview page, built from the status checks in this list.
	"clamav.status": true, "clamav.set": true, "clamav.scan": true, "security.status": true,
	"backup.prepare": true, "backup.configure": true, "backup.run": true, "backup.snapshots": true, "backup.restore": true, "backup.restore.test": true, "backup.rekey": true,
	"backup.keep": true, "backup.copy.off": true,
	// Package holds use zypper addlock here (holds.go, servernest.io#478).
	"autoupdates.status": true, "autoupdates.set": true, "autoupdates.install": true, "db.updates.status": true, "db.updates.apply": true, "packages.hold.set": true,
	"ssh.status": true, "ssh.set": true,
	"app.redis.enable": true, "app.redis.disable": true, // Valkey, as on Rocky
	"app.wordpress.install": true, "app.wordpress.status": true, "app.wordpress.update": true,
	"migrate.source.prepare": true, "migrate.source.send": true, "migrate.source.close": true,
	"migrate.dest.open": true, "migrate.dest.finish": true, "migrate.dest.close": true, "migrate.preview.set": true, "app.maintenance.set": true,
	// Not here: Memcached (openSUSE has no PHP memcached extension), Varnish, changing the web server.
	"wazuh.status": true, "wazuh.agent.install": true, "wazuh.agent.remove": true, "wazuh.websites.set": true,
	"filealerts.status": true, "filealerts.set": true, // website file alerts: only reads files, the same everywhere
	"tools.status": true, "tools.install": true,
	"mail.status": true, "mail.install": true, "mail.configure": true, "mail.enable": true, "mail.disable": true, "mail.uninstall": true, "mail.test": true,
	// Urgent security fixes (secpatch.go): zypper is handled and was tested on openSUSE Leap 16.
	// Not yet here: the PHP security status and update (servernest.io#286). The zypper check was
	// lab-tested on openSUSE Leap 16.0 and 15.6 (servernest.io#293); the owner decides when to turn them on.
	"security.patch": true, "agent.update": true, "agent.update.status": true,
	"runtime.create": true, "runtime.start": true, "runtime.stop": true, "runtime.restart": true,
	"runtime.delete": true, "runtime.status": true, "runtime.logs": true}

// rollingActions are the safe, supported actions on Arch Linux (pacman) and Gentoo (emerge) preview servers (servernest.io#638).
var rollingActions = map[string]bool{
	"system.reboot": true, "system.timezone.set": true, "history.read": true,
	"autoupdates.status": true, "autoupdates.install": true,
	"security.status": true, "ssh.status": true, "ssh.set": true,
	"firewall.status": true, "firewall.apply": true,
	"filealerts.status": true, "filealerts.set": true,
	"agent.update": true, "agent.update.status": true,
	"runtime.create": true, "runtime.start": true, "runtime.stop": true, "runtime.restart": true,
	"runtime.delete": true, "runtime.status": true, "runtime.logs": true,
}

// LimitToRolling keeps only the actions supported on Arch Linux and Gentoo preview servers (servernest.io#638).
func LimitToRolling(h map[string]ops.Handler) {
	for name := range h {
		if !rollingActions[name] {
			h[name] = func(context.Context, *ops.Operation) (any, error) { return nil, ErrPreview }
		}
	}
}

// LimitToSUSE keeps only the actions built for openSUSE.
func LimitToSUSE(h map[string]ops.Handler) {
	for name := range h {
		if !suseActions[name] {
			h[name] = func(context.Context, *ops.Operation) (any, error) { return nil, ErrPreview }
		}
	}
}

// LimitToPreview keeps the safe actions and makes all others refuse.
func LimitToPreview(h map[string]ops.Handler) {
	for name := range h {
		if !previewActions[name] {
			h[name] = func(context.Context, *ops.Operation) (any, error) { return nil, ErrPreview }
		}
	}
}
